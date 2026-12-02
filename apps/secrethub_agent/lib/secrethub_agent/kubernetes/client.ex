defmodule SecretHub.Agent.Kubernetes.Client do
  @moduledoc false

  alias SecretHub.Agent.Kubernetes.Profile
  alias SecretHub.Shared.Kubernetes.StrictJSON

  @max_body 1024 * 1024

  def request(%Profile{} = profile, method, <<"/", next, _::binary>> = path, payload, deadline)
      when method in [:get, :post] and next != ?/ do
    with_request_guard(deadline, fn signal, guard, tag ->
      case remaining(deadline) do
        0 -> {:error, :kubernetes_unavailable}
        timeout -> fetch(profile, method, path, payload, deadline, timeout, {signal, guard, tag})
      end
    end)
  end

  # A Mount process may be stopped while the HTTP request is waiting for headers.
  # The guard keeps the abort controller alive across request admission and owns
  # the completion handle once available.
  defp with_request_guard(deadline, run) do
    owner = self()
    tag = make_ref()
    {guard, monitor} = spawn_monitor(fn -> guard_request(owner, tag, deadline) end)

    try do
      receive do
        {^tag, signal} -> run.(signal, guard, tag)
        {:DOWN, ^monitor, :process, ^guard, _reason} -> {:error, :kubernetes_unavailable}
      after
        remaining(deadline) -> {:error, :kubernetes_unavailable}
      end
    after
      send(guard, {tag, :done})
      Process.demonitor(monitor, [:flush])
    end
  end

  defp guard_request(owner, tag, deadline) do
    monitor = Process.monitor(owner)
    signal = HTTP.AbortController.new()
    send(owner, {tag, signal})

    try do
      receive do
        {^tag, {:completion, handle}} -> guard_completion(monitor, tag, deadline, handle)
        {^tag, :done} -> :ok
        {:DOWN, ^monitor, :process, ^owner, _reason} -> abort_admission(signal, deadline)
      after
        remaining(deadline) -> abort_admission(signal, deadline)
      end
    after
      Agent.stop(signal)
    end
  end

  defp guard_completion(monitor, tag, deadline, handle) do
    receive do
      {^tag, :done} ->
        :ok

      {:DOWN, ^monitor, :process, _owner, _reason} ->
        HTTP.RequestCompletion.abort_and_await(handle, remaining(deadline))
    after
      remaining(deadline) -> HTTP.RequestCompletion.abort_and_await(handle, 0)
    end
  end

  defp abort_admission(signal, deadline) do
    :ok = HTTP.AbortController.abort(signal)

    # A request already being admitted may still register with the controller.
    receive after: (remaining(deadline) -> :ok)
  end

  defp fetch(profile, method, path, payload, deadline, timeout, {signal, guard, tag}) do
    promise =
      HTTP.fetch(profile.api_url <> path,
        method: method,
        headers: headers(payload),
        body: encode_payload(payload),
        timeout: timeout,
        connect_timeout: min(timeout, 2_000),
        ssl: tls_options(profile),
        redirect: :manual,
        retry: false,
        http1_reuse: false,
        telemetry: false,
        decode_body: false,
        signal: signal,
        stream_response: true
      )

    send(guard, {tag, {:completion, HTTP.Promise.completion(promise)}})

    case HTTP.Promise.await(promise, remaining(deadline)) do
      %HTTP.Response{} = response ->
        case response_body(response, deadline) do
          {:ok, body} -> decode(body)
          {:error, reason} -> cancel(promise, deadline, reason)
        end

      {:error, _reason} ->
        cancel(promise, deadline, :kubernetes_unavailable)
    end
  catch
    :exit, _reason -> {:error, :kubernetes_unavailable}
  end

  defp headers(nil), do: [{"accept", "application/json"}, {"accept-encoding", "identity"}]
  defp headers(_), do: [{"content-type", "application/json"} | headers(nil)]
  defp encode_payload(nil), do: nil
  defp encode_payload(payload), do: Jason.encode!(payload)

  defp tls_options(profile) do
    [
      verify: :verify_peer,
      cacertfile: String.to_charlist(profile.ca_file),
      certfile: String.to_charlist(profile.cert_file),
      keyfile: String.to_charlist(profile.key_file)
    ]
  end

  defp response_body(%HTTP.Response{status: code} = response, deadline) when code in 200..299 do
    with true <- allowed_length?(HTTP.Response.get_header(response, "content-length")),
         true <- HTTP.Response.get_header(response, "content-encoding") in [nil, "identity"] do
      read_body(response.body, deadline)
    else
      _ -> {:error, :kubernetes_unavailable}
    end
  end

  defp response_body(%HTTP.Response{status: code}, _) when code in [401, 403],
    do: {:error, :reviewer_unauthorized}

  defp response_body(%HTTP.Response{status: 404}, _), do: {:error, :not_found}
  defp response_body(_, _), do: {:error, :kubernetes_unavailable}

  defp allowed_length?(nil), do: true

  defp allowed_length?(length) do
    case Integer.parse(length) do
      {size, ""} when size in 0..@max_body -> true
      _ -> false
    end
  end

  defp read_body(bytes, _deadline) when is_binary(bytes) and byte_size(bytes) <= @max_body,
    do: {:ok, bytes}

  defp read_body(stream, deadline) when is_pid(stream) do
    ref = Process.monitor(stream)

    try do
      send(stream, {:read_chunk, self(), :ack})
      read_chunks(stream, ref, deadline, [], 0)
    after
      Process.demonitor(ref, [:flush])
    end
  end

  defp read_body(_body, _deadline), do: {:error, :kubernetes_unavailable}

  defp read_chunks(stream, ref, deadline, parts, size) do
    receive do
      {:stream_chunk, ^stream, bytes, ack} when size + byte_size(bytes) <= @max_body ->
        send(stream, {:stream_chunk_ack, ack})
        read_chunks(stream, ref, deadline, [bytes | parts], size + byte_size(bytes))

      {:stream_chunk, ^stream, _bytes, _ack} ->
        {:error, :kubernetes_unavailable}

      {:stream_trailers, ^stream, _headers} ->
        read_chunks(stream, ref, deadline, parts, size)

      {:stream_end, ^stream} ->
        {:ok, parts |> Enum.reverse() |> IO.iodata_to_binary()}

      {:stream_error, ^stream, _reason} ->
        {:error, :kubernetes_unavailable}

      {:DOWN, ^ref, :process, ^stream, _reason} ->
        {:error, :kubernetes_unavailable}
    after
      remaining(deadline) -> {:error, :kubernetes_unavailable}
    end
  end

  defp decode(body) do
    case StrictJSON.decode(body, @max_body) do
      {:ok, object} when is_map(object) -> {:ok, object}
      _ -> {:error, :kubernetes_unavailable}
    end
  end

  defp cancel(promise, deadline, reason) do
    if handle = HTTP.Promise.completion(promise) do
      HTTP.RequestCompletion.abort_and_await(handle, remaining(deadline))
    end

    {:error, reason}
  end

  defp remaining(deadline), do: max(deadline - System.monotonic_time(:millisecond), 0)
end
