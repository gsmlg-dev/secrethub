defmodule SecretHub.Agent.HostCredentials.Readiness do
  @moduledoc """
  Bounded, credential-free startup probe for systemd credential consumers.

  The local Agent must report a currently connected, negotiated host credential
  runtime and initialized provider listeners. This is an initialization check,
  never authorization to release a credential: every subsequent acquisition
  still goes through Core and the main launcher validates its own copies.
  """

  @default_timeout 10_000
  @max_timeout 60_000
  @probe_timeout 1_000
  @poll_interval 100
  @frame_limit 4_096
  @request_id "credential-readiness"
  @request ~s({"request_id":"#{@request_id}","action":"credential_ready","params":{}}\n)

  @doc false
  @spec main([String.t()]) :: no_return()
  def main(args), do: System.halt(run(args))

  @doc false
  def run(args) do
    with {opts, [], []} <-
           OptionParser.parse(args,
             strict: [socket: [:string, :keep], timeout_ms: [:integer, :keep]]
           ),
         true <- length(Keyword.keys(opts)) == length(Enum.uniq(Keyword.keys(opts))),
         path when is_binary(path) <- opts[:socket],
         true <- String.starts_with?(path, "/") and not String.contains?(path, <<0>>),
         timeout when timeout in 1..@max_timeout <- opts[:timeout_ms] || @default_timeout do
      case wait(path, timeout) do
        :ok ->
          0

        {:error, :timeout} ->
          IO.puts(
            :stderr,
            "SecretHub credential readiness timed out after #{timeout} ms; " <>
              "check Agent enrollment, Core connectivity, host_credentials_v1 negotiation " <>
              "and provider configuration."
          )

          1
      end
    else
      _ ->
        IO.puts(
          :stderr,
          "Usage: secrethub_agent wait-credentials --socket PATH " <>
            "[--timeout-ms 1..#{@max_timeout}]"
        )

        2
    end
  end

  @doc "Waits at most `timeout` milliseconds for current local credential readiness."
  def wait(path, timeout \\ @default_timeout)
      when is_binary(path) and is_integer(timeout) and timeout in 1..@max_timeout do
    await(path, now() + timeout)
  end

  defp await(path, deadline) do
    remaining = deadline - now()

    cond do
      remaining <= 0 ->
        {:error, :timeout}

      probe(path, min(remaining, @probe_timeout)) ->
        :ok

      true ->
        Process.sleep(max(min(deadline - now(), @poll_interval), 0))
        await(path, deadline)
    end
  end

  defp probe(path, timeout) do
    deadline = now() + timeout

    case :gen_tcp.connect(
           {:local, to_charlist(path)},
           0,
           [:binary, active: false, packet: :line, packet_size: @frame_limit],
           timeout
         ) do
      {:ok, socket} ->
        try do
          with remaining when remaining > 0 <- deadline - now(),
               :ok <- :inet.setopts(socket, send_timeout: remaining, send_timeout_close: true),
               :ok <- :gen_tcp.send(socket, @request),
               remaining when remaining > 0 <- deadline - now(),
               {:ok, response} <- :gen_tcp.recv(socket, 0, remaining),
               {:ok,
                %{
                  "request_id" => @request_id,
                  "status" => "ok",
                  "data" => %{"ready" => true}
                }} <- Jason.decode(response) do
            true
          else
            _ -> false
          end
        after
          :gen_tcp.close(socket)
        end

      {:error, _} ->
        false
    end
  end

  defp now, do: System.monotonic_time(:millisecond)
end
