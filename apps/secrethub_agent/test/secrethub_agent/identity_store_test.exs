defmodule SecretHub.Agent.IdentityStoreTest do
  use ExUnit.Case, async: true

  alias SecretHub.Agent.IdentityStore

  @moduletag :tmp_dir

  test "write and load round trips trusted runtime material", %{tmp_dir: tmp_dir} do
    state_dir = Path.join(tmp_dir, "agent-state")

    material = %{
      agent_id: "agent-1",
      certificate_pem: "-----BEGIN CERTIFICATE-----\nagent\n-----END CERTIFICATE-----\n",
      private_key_pem: "-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----\n",
      ca_chain_pem: "-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----\n",
      connect_info: %{
        "trusted_websocket_endpoint" => "wss://core.example/agent/socket/websocket"
      },
      identity: %{
        "agent_id" => "agent-1",
        "enrollment_id" => "enrollment-1",
        "certificate_fingerprint" => "SHA256:certificate"
      }
    }

    assert :ok = IdentityStore.write(state_dir, material)

    assert {:ok,
            %IdentityStore{
              agent_id: "agent-1",
              certificate_pem: material.certificate_pem,
              private_key_pem: material.private_key_pem,
              ca_chain_pem: material.ca_chain_pem,
              connect_info: material.connect_info,
              identity: material.identity
            }} == IdentityStore.load(state_dir)

    assert mode(state_dir) == 0o700
    assert mode(Path.join(state_dir, "agent-cert.pem")) == 0o644
    assert mode(Path.join(state_dir, "agent-key.pem")) == 0o600
    assert mode(Path.join(state_dir, "ca-chain.pem")) == 0o644
    assert mode(Path.join(state_dir, "connect-info.json")) == 0o644
    assert mode(Path.join(state_dir, "identity.json")) == 0o644
  end

  test "load returns missing trusted material for an empty directory", %{tmp_dir: tmp_dir} do
    assert :ok = File.mkdir_p(tmp_dir)

    assert {:error, :missing_trusted_material} = IdentityStore.load(tmp_dir)
  end

  test "incomplete and orphan state cannot be mistaken for a first boot", %{tmp_dir: dir} do
    for name <- ~w(agent-cert.pem agent-key.pem ca-chain.pem connect-info.json identity.json
                    pending.json agent-certificate-renewal.json renew-certificate) do
      path = Path.join(dir, name)
      File.write!(path, "keep-me")
      assert {:error, :invalid_trusted_material} = IdentityStore.load(dir)
      assert {:error, :invalid_trusted_material} = IdentityStore.write(dir, valid_material())
      assert File.ls!(dir) == [name]
      assert File.read!(path) == "keep-me"
      File.rm!(path)
    end
  end

  test "symlinks including dangling links are refused on load and enrollment", %{tmp_dir: dir} do
    path = Path.join(dir, "agent-key.pem")
    target = Path.join(dir, "outside")
    :ok = File.ln_s(target, path)
    assert {:error, :invalid_trusted_material} = IdentityStore.load(dir)

    assert {:error, :invalid_trusted_material} =
             IdentityStore.write_enrollment(dir, %{}, valid_material())

    refute File.exists?(target)

    File.rm!(path)
    assert :ok = IdentityStore.write(dir, valid_material())
    File.rename!(path, target)
    :ok = File.ln_s(target, path)
    assert {:error, :invalid_trusted_material} = IdentityStore.load(dir)
    assert {:error, :invalid_trusted_material} = IdentityStore.write(dir, valid_material())
    assert File.read_link!(path) == target
    assert File.read!(target) == valid_material().private_key_pem
  end

  test "invalid identities return a bounded reason and cannot be overwritten", %{tmp_dir: dir} do
    assert :ok = IdentityStore.write(dir, valid_material())
    path = Path.join(dir, "identity.json")

    for body <- ["", "{sensitive", "[]", "{}", ~s({"agent_id":""}), ~s({"agent_id":1})] do
      File.write!(path, body)
      assert {:error, :invalid_trusted_material} = IdentityStore.load(dir)
      assert {:error, :invalid_trusted_material} = IdentityStore.write(dir, valid_material())
      assert File.read!(path) == body
    end
  end

  test "a second enrollment cannot replace a completed identity", %{tmp_dir: dir} do
    assert :ok = IdentityStore.write(dir, valid_material())
    replacement = %{valid_material() | private_key_pem: "another-key"}
    assert {:error, :identity_already_exists} = IdentityStore.write(dir, replacement)

    assert {:error, :identity_already_exists} =
             IdentityStore.write_enrollment(dir, %{}, replacement)

    refute File.exists?(Path.join(dir, "pending.json"))
    assert File.read!(Path.join(dir, "agent-key.pem")) == valid_material().private_key_pem
  end

  test "load rejects a non-object connect-info file", %{tmp_dir: tmp_dir} do
    state_dir = Path.join(tmp_dir, "agent-state")
    assert :ok = IdentityStore.write(state_dir, valid_material())
    assert :ok = File.write(Path.join(state_dir, "connect-info.json"), "[]")

    assert {:error, :invalid_trusted_material} = IdentityStore.load(state_dir)
  end

  test "load rejects broad private-key permissions", %{tmp_dir: tmp_dir} do
    state_dir = Path.join(tmp_dir, "agent-state")
    assert :ok = IdentityStore.write(state_dir, valid_material())
    assert :ok = File.chmod(Path.join(state_dir, "agent-key.pem"), 0o644)

    assert {:error, {:insecure_permissions, :private_key_pem}} = IdentityStore.load(state_dir)
  end

  test "load rejects broad state directory permissions", %{tmp_dir: tmp_dir} do
    state_dir = Path.join(tmp_dir, "agent-state")
    assert :ok = IdentityStore.write(state_dir, valid_material())
    assert :ok = File.chmod(state_dir, 0o755)

    assert {:error, {:insecure_permissions, :state_dir}} = IdentityStore.load(state_dir)
  end

  test "write rejects wrong trusted material field types before filesystem writes", %{
    tmp_dir: tmp_dir
  } do
    for invalid_material <- [
          Map.put(valid_material(), :agent_id, %{}),
          Map.put(valid_material(), :certificate_pem, %{})
        ] do
      state_dir = Path.join(tmp_dir, System.unique_integer([:positive]) |> Integer.to_string())

      assert {:error, :invalid_trusted_material} =
               IdentityStore.write(state_dir, invalid_material)

      refute_trusted_files_created(state_dir)
    end
  end

  test "write rejects non-encodable JSON material before filesystem writes", %{
    tmp_dir: tmp_dir
  } do
    state_dir = Path.join(tmp_dir, "invalid-json")

    material =
      Map.put(valid_material(), :identity, %{"agent_id" => "agent-1", "bad" => fn -> :ok end})

    assert {:error, {:invalid_json, :identity}} = IdentityStore.write(state_dir, material)

    refute_trusted_files_created(state_dir)
  end

  test "Core auth floor persists monotonically across writes and reload", %{tmp_dir: tmp_dir} do
    dir = Path.join(tmp_dir, "floor-state")
    assert :ok = IdentityStore.write(dir, valid_material())
    assert {:ok, 2} = IdentityStore.persist_minimum_uds_auth_version(dir, 2)
    assert {:ok, 2} = IdentityStore.persist_minimum_uds_auth_version(dir, 1)
    assert :ok = IdentityStore.write(dir, valid_material())
    assert {:ok, material} = IdentityStore.load(dir)
    assert material.identity["minimum_uds_auth_version"] == 2
    assert {:error, :invalid_auth_floor} = IdentityStore.persist_minimum_uds_auth_version(dir, 0)
  end

  test "damaged floor cannot be overwritten into fresh runtime", %{tmp_dir: tmp_dir} do
    dir = Path.join(tmp_dir, "floor-state")
    assert :ok = IdentityStore.write(dir, valid_material())
    identity_path = Path.join(dir, "identity.json")

    File.write!(
      identity_path,
      Jason.encode!(%{"agent_id" => "agent-1", "minimum_uds_auth_version" => 0})
    )

    assert {:error, :invalid_auth_floor} = IdentityStore.load(dir)
    assert {:error, :invalid_auth_floor} = IdentityStore.persist_minimum_uds_auth_version(dir, 2)
    assert {:error, :invalid_auth_floor} = IdentityStore.write(dir, valid_material())
  end

  defp valid_material do
    %{
      agent_id: "agent-1",
      certificate_pem: "-----BEGIN CERTIFICATE-----\nagent\n-----END CERTIFICATE-----\n",
      private_key_pem: "-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----\n",
      ca_chain_pem: "-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----\n",
      connect_info: %{
        "trusted_websocket_endpoint" => "wss://core.example/agent/socket/websocket"
      },
      identity: %{
        "agent_id" => "agent-1",
        "enrollment_id" => "enrollment-1",
        "certificate_fingerprint" => "SHA256:certificate"
      }
    }
  end

  defp refute_trusted_files_created(state_dir) do
    trusted_files = [
      "agent-cert.pem",
      "agent-key.pem",
      "ca-chain.pem",
      "connect-info.json",
      "identity.json"
    ]

    refute File.exists?(state_dir)

    for file <- trusted_files do
      refute File.exists?(Path.join(state_dir, file))
    end
  end

  defp mode(path) do
    {:ok, stat} = File.stat(path)
    Bitwise.band(stat.mode, 0o777)
  end
end
