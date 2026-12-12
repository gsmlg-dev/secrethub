defmodule SecretHub.Agent.Caddy.CLI do
  @moduledoc "Offline entry point for the separate local Caddy certificate delivery service."

  alias SecretHub.Agent.Caddy.{Config, Delivery}

  @spec main([String.t()]) :: no_return()
  def main(args), do: System.halt(run(args))

  def run([mode, "--config", path]) when mode in ["prepare", "sync"] do
    case Config.load(path) do
      {:ok, config} ->
        execute(mode, config)

      {:error, _} ->
        IO.puts(:stderr, "Invalid Caddy delivery configuration.")
        2
    end
  end

  def run(_) do
    IO.puts(:stderr, "Usage: secrethub_agent caddy <prepare|sync> --config <file.json>")
    2
  end

  defp execute(mode, config) do
    outcome = if mode == "prepare", do: Delivery.prepare(config), else: Delivery.sync(config)

    case outcome do
      {:ok, %{status: status}} when status in [:prepared, :prepared_existing] ->
        IO.puts("Caddy certificates prepared; adoption not yet verified.")
        0

      {:ok, %{status: :adopted}} ->
        IO.puts("Caddy certificate adoption verified.")
        0

      {:error, reason} ->
        IO.puts(:stderr, "Caddy certificate delivery failed: #{inspect(reason)}")
        1
    end
  end
end
