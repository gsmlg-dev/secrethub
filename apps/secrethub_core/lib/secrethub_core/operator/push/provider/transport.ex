defmodule SecretHub.Core.Operator.Push.Provider.Transport do
  @moduledoc false
  alias SecretHub.Core.PKI.TrustStores

  @timeout 7_000
  @limit 32_768

  # The APNs URL contains a device credential. Disable fetch telemetry,
  # redirects and automatic replays for all three hosts, including OAuth.
  def post(config, host, path, headers, body) do
    {base, tls} = destination(config, host)
    deadline = System.monotonic_time(:millisecond) + @timeout
    {:ok, controller} = HTTP.AbortController.start_link()

    try do
      (base <> path)
      |> HTTP.fetch(
        method: :post,
        http_version: :http2,
        http2_unprocessed_retry: false,
        headers: headers,
        body: body,
        redirect: :manual,
        telemetry: false,
        timeout: @timeout,
        connect_timeout: 3_000,
        signal: controller,
        decode_body: false,
        stream_response: true,
        ssl: tls
      )
      |> HTTP.Promise.await(@timeout + 500)
      |> consume(deadline)
    after
      HTTP.AbortController.abort(controller)
      GenServer.stop(controller)
    end
  rescue
    _ -> :retry
  catch
    _, _ -> :retry
  end

  # The only transport override is compiled into test builds and restricted
  # to a TLS listener on loopback. No URL comes from a credential document.
  if Mix.env() == :test do
    defp destination(%{test_server: {port, root}}, _) do
      {"https://localhost:#{port}", ssl("localhost", [root])}
    end
  end

  defp destination(_, host) do
    {:ok, roots} = TrustStores.cacerts()
    {"https://" <> host, ssl(host, roots)}
  end

  defp ssl(host, roots) do
    [
      verify: :verify_peer,
      cacerts: roots,
      server_name_indication: String.to_charlist(host),
      customize_hostname_check: [match_fun: :public_key.pkix_verify_hostname_match_fun(:https)]
    ]
  end

  defp consume(%HTTP.Response{status: status, headers: headers, body: body}, deadline) do
    wait = headers |> HTTP.Headers.get("retry-after") |> retry_after()

    with {:ok, data} <- read(body, deadline) do
      decoded =
        case Jason.decode(data) do
          {:ok, map} when is_map(map) -> map
          _ -> %{}
        end

      {:ok, status, wait, decoded}
    end
  end

  defp consume(_, _), do: :retry

  defp read(nil, _), do: {:ok, ""}
  defp read(data, _) when is_binary(data) and byte_size(data) <= @limit, do: {:ok, data}

  defp read(stream, deadline) when is_pid(stream) do
    monitor = Process.monitor(stream)
    send(stream, {:read_chunk, self(), :ack})

    try do
      chunks(stream, monitor, deadline, <<>>)
    after
      Process.demonitor(monitor, [:flush])
    end
  end

  defp read(_, _), do: :retry

  defp chunks(stream, monitor, deadline, acc) do
    receive do
      {:stream_chunk, ^stream, chunk, ack} when byte_size(acc) + byte_size(chunk) <= @limit ->
        send(stream, {:stream_chunk_ack, ack})
        chunks(stream, monitor, deadline, <<acc::binary, chunk::binary>>)

      {:stream_chunk, ^stream, _, _} ->
        :retry

      {:stream_end, ^stream} ->
        {:ok, acc}

      {:stream_error, ^stream, _} ->
        :retry

      {:DOWN, ^monitor, :process, ^stream, _} ->
        :retry
    after
      max(0, deadline - System.monotonic_time(:millisecond)) -> :retry
    end
  end

  defp retry_after(header) when is_binary(header) and byte_size(header) <= 64 do
    case Integer.parse(header) do
      {seconds, ""} when seconds in 0..86_400 -> seconds
      {seconds, ""} when seconds > 86_400 -> 86_400
      _ -> retry_date(header)
    end
  end

  defp retry_after(_), do: 0

  defp retry_date(header) do
    case :httpd_util.convert_request_date(String.to_charlist(header)) do
      :bad_date ->
        0

      date ->
        seconds =
          :calendar.datetime_to_gregorian_seconds(date) -
            :calendar.datetime_to_gregorian_seconds(:calendar.universal_time())

        seconds |> max(0) |> min(86_400)
    end
  rescue
    _ -> 0
  end

  def failure(429, wait), do: {:retry, max(wait, 60)}

  def failure(code, wait) when code == 408 or code in 500..599 do
    if wait > 0, do: {:retry, wait}, else: :retry
  end

  def failure(_, _), do: :permanent
end
