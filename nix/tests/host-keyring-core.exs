# Test-only operator for a disposable machine. No TCP control port, distribution,
# or change to the release's authentication or runtime listener configuration.
defmodule SecretHub.Test.KeyringCore do
  alias SecretHub.Core.PKI.{CA, Issuer}
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Crypto.Shamir

  @dir "/run/keyring-core"
  @socket "/run/secrethub/operator.sock"

  def provision do
    {:ok, _} = Application.ensure_all_started(:secrethub_core)
    :ok = initialize(@dir <> "/shares")
    {:ok, _} = CA.generate_root_ca("Keyring VM CA", "SecretHub Test", key_size: 2048)
    host = System.fetch_env!("SECRET_HUB_AGENT_ENDPOINT_HOST")
    {:ok, material} = Issuer.issue_server_certificate(host, [host])
    File.write!(@dir <> "/server-key.pem", material.private_key_pem, [:exclusive])
    File.write!(@dir <> "/server.pem", material.certificate_pem, [:exclusive])
    File.write!(@dir <> "/ca.pem", material.ca_certificate_pem, [:exclusive])
  end

  def initialize(path) do
    :not_initialized = loaded()
    {:ok, shares} = SealState.initialize(5, 3)
    encoded = Enum.map(Enum.take(shares, 3), &Shamir.encode_share/1)
    File.write!(path, Jason.encode!(encoded), [:exclusive])
    unseal(path)
  end

  def loaded do
    Enum.reduce_while(1..100, nil, fn _, _ ->
      case SealState.status().state do
        state when state in [:not_initialized, :sealed, :unsealed] ->
          {:halt, state}

        _ ->
          Process.sleep(100)
          {:cont, nil}
      end
    end)
  end

  def unseal(path) do
    :sealed = loaded()

    for encoded <- Jason.decode!(File.read!(path)) do
      {:ok, share} = Shamir.decode_share(encoded)
      {:ok, _} = SealState.unseal(share)
    end

    :unsealed = loaded()
    :ok
  end

  # The release uses its normal start.boot. Fail if it didn't start the real
  # applications, if the TLS listener isn't present, or if auto-unseal slipped in.
  def serve do
    :sealed = loaded()
    true = is_pid(Process.whereis(SecretHub.Web.AgentEndpoint))
    false = Node.alive?()
    File.rm(@socket)

    {:ok, socket} =
      :gen_tcp.listen(0, [
        :binary,
        active: false,
        packet: :line,
        packet_size: 2048,
        ifaddr: {:local, String.to_charlist(@socket)}
      ])

    :ok = File.chmod(@socket, 0o600)
    accept(socket)
  end

  defp accept(socket) do
    {:ok, client} = :gen_tcp.accept(socket)

    try do
      with {:ok, line} <- :gen_tcp.recv(client, 0, 5_000),
           {:ok, request} <- Jason.decode(line) do
        reply = dispatch(request)
        :gen_tcp.send(client, [Jason.encode!(reply), "\n"])
      end
    after
      :gen_tcp.close(client)
    end

    accept(socket)
  end

  defp dispatch(%{"action" => "status"}), do: %{ok: true, state: loaded()}

  defp dispatch(%{"action" => "unseal"}) do
    :ok = unseal(@dir <> "/shares")
    %{ok: true, state: loaded()}
  end

  defp dispatch(request) do
    request
    |> SecretHub.Test.HostKeyringOperator.run()
    |> Map.drop(["requests", "summary"])
  end
end
