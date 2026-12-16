defmodule SecretHub.Agent.Caddy.CLI do
  @moduledoc "Offline entry point for Caddy certificate delivery and authentication setup."

  alias SecretHub.Agent.Caddy.{Config, Delivery}
  alias SecretHub.Agent.HostCredentials.HTTPAuth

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

  def run(["auth-document", "--mode", mode, "--username", username])
      when mode in ["basic", "proxy"] do
    # Read only a bounded pipe. Never accept the password as an argument or
    # echo it to an interactive terminal. A single final LF is optional.
    with true <- HTTPAuth.username?(username),
         {:error, _} <- :io.columns(:standard_io),
         input when is_binary(input) and byte_size(input) <= 1025 <- IO.read(:stdio, 1026),
         password = String.replace_suffix(input, "\n", ""),
         {:ok, verifier} <- HTTPAuth.hash_password(password) do
      IO.puts(Jason.encode!(%{version: 1, mode: mode, users: %{username => verifier}}))
      0
    else
      _ ->
        IO.puts(:stderr, "Invalid Caddy authentication input. Pipe one password on stdin.")
        2
    end
  end

  def run(_) do
    IO.puts(:stderr, "Usage: secrethub_agent caddy <prepare|sync> --config <file.json>")

    IO.puts(
      :stderr,
      "       secrethub_agent caddy auth-document --mode <basic|proxy> --username <name>"
    )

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
