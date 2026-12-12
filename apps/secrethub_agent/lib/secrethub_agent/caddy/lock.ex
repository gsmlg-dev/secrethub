defmodule SecretHub.Agent.Caddy.Lock do
  @moduledoc false

  def with_lock(config, fun) do
    path = Path.join(config.directory, ".delivery.lock")

    with :ok <- lock_file(path), {:ok, port} <- acquire(config, path) do
      try do
        fun.()
      after
        release(port)
      end
    end
  end

  defp release(port) do
    if Port.info(port) do
      Port.command(port, "\n")

      receive do
        {^port, {:exit_status, _}} -> :ok
      after
        1_000 -> close(port)
      end
    end
  end

  defp close(port) do
    if Port.info(port), do: Port.close(port)
  end

  defp lock_file(path) do
    case File.lstat(path) do
      {:ok, %File.Stat{type: :regular}} ->
        File.chmod(path, 0o600)

      {:error, :enoent} ->
        case File.open(path, [:write, :exclusive]) do
          {:ok, file} ->
            File.close(file)
            File.chmod(path, 0o600)

          {:error, :eexist} ->
            lock_file(path)

          _ ->
            {:error, :lock_failed}
        end

      _ ->
        {:error, :lock_failed}
    end
  end

  defp acquire(config, path) do
    port =
      Port.open({:spawn_executable, config.flock_path}, [
        :binary,
        :exit_status,
        :stderr_to_stdout,
        args: [
          "--exclusive",
          "--timeout",
          to_string(config.timeout_ms / 1_000),
          "--no-fork",
          path,
          config.shell_path,
          "-c",
          "printf 'locked\\n'; IFS= read -r release"
        ]
      ])

    receive do
      {^port, {:data, "locked\n"}} ->
        {:ok, port}

      {^port, {:exit_status, _}} ->
        {:error, :lock_failed}

      {^port, {:data, _}} ->
        Port.close(port)
        {:error, :lock_failed}
    after
      config.timeout_ms + 1_000 ->
        Port.close(port)
        {:error, :lock_failed}
    end
  rescue
    _ -> {:error, :lock_failed}
  end
end
