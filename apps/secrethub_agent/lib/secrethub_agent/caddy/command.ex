defmodule SecretHub.Agent.Caddy.Command do
  @moduledoc false

  # Coreutils timeout owns the subprocess group, so timing out a validator or
  # reload also terminates children. Closing an Erlang Port alone cannot do this.
  # Discard output: a validator can include private material in diagnostics.
  def run([executable | args], timeout) do
    case System.find_executable("timeout") do
      nil -> {:error, :command_failed}
      timeout_executable -> execute(timeout_executable, executable, args, timeout)
    end
  end

  defp execute(timeout_executable, executable, args, timeout) do
    port =
      Port.open({:spawn_executable, timeout_executable}, [
        :binary,
        :exit_status,
        :stderr_to_stdout,
        args: ["--signal=TERM", "--kill-after=1s", "#{timeout / 1_000}s", executable | args]
      ])

    deadline = System.monotonic_time(:millisecond) + timeout + 3_000

    try do
      await(port, deadline)
    after
      if Port.info(port), do: Port.close(port)
    end
  rescue
    _ -> {:error, :command_failed}
  end

  defp await(port, deadline) do
    receive do
      {^port, {:data, _}} -> await(port, deadline)
      {^port, {:exit_status, 0}} -> :ok
      {^port, {:exit_status, code}} when code in [124, 137] -> {:error, :command_timeout}
      {^port, {:exit_status, _}} -> {:error, :command_failed}
    after
      max(deadline - System.monotonic_time(:millisecond), 0) -> {:error, :command_timeout}
    end
  end
end
