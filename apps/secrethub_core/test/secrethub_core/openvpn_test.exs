defmodule SecretHub.Core.OpenVPNTest do
  use ExUnit.Case, async: false
  import SecretHub.Core.VaultTestHelpers
  alias SecretHub.Core.{OpenVPN, Repo, RuntimeDatabaseFixture, Secrets}
  alias SecretHub.Core.OpenVPN.PKI
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Schemas.OpenVPNAuthority
  alias X509.{Certificate, CRL, PrivateKey}

  setup_all do
    RuntimeDatabaseFixture.prepare_template()
  end

  setup tags do
    if pid = Process.whereis(SealState), do: GenServer.stop(pid, :normal)
    RuntimeDatabaseFixture.setup(tags)
    start_supervised!({SealState, repo: RuntimeDatabaseFixture.VaultRepo}, restart: :temporary)
    await_vault_state(:not_initialized)
    {:ok, [a, b | _]} = SealState.initialize(3, 2)
    {:ok, _} = SealState.unseal(a)
    {:ok, _} = SealState.unseal(b)
    ca_key = PrivateKey.new_ec(:secp256r1)
    ca = Certificate.self_signed(ca_key, "/CN=VPN test only", template: :root_ca)
    {:ok, {server, key}} = PKI.issue("vpn.example.test", ca, ca_key, :serverAuth)
    tls = :crypto.strong_rand_bytes(256) |> Base.encode16(case: :lower)
    lines = for <<line::binary-size(32) <- tls>>, do: line

    attrs = %{
      "server_name" => "vpn.example.test",
      "port" => 1294,
      "ca_certificate" => Certificate.to_pem(ca),
      "ca_private_key" => PrivateKey.to_pem(ca_key),
      "server_certificate" => server,
      "server_private_key" => key,
      "tls_crypt_key" =>
        "#\n# synthetic static key\n#\n-----BEGIN OpenVPN Static key V1-----\n" <>
          Enum.join(lines, "\n") <> "\n-----END OpenVPN Static key V1-----\n",
      "crl" =>
        CRL.new([CRL.Entry.new(67, DateTime.utc_now())], ca, ca_key,
          extensions: [crl_number: CRL.Extension.crl_number(19)]
        )
        |> CRL.to_pem()
    }

    %{attrs: attrs, ca: ca, ca_key: ca_key}
  end

  test "imports existing trust, exports inline credentials, and publishes durable revocation", %{
    attrs: attrs,
    ca: ca
  } do
    assert {:ok, :imported} = OpenVPN.import_authority(attrs)
    assert {:error, :already_configured} = OpenVPN.import_authority(attrs)
    assert {:ok, :enabled} = OpenVPN.issue_client("local-device")
    assert {:ok, profile} = OpenVPN.export_client("local-device")

    assert String.contains?(
             profile,
             "remote-cert-tls server\nverify-x509-name vpn.example.test name"
           )

    assert String.contains?(profile, "<tls-crypt>\n-----BEGIN OpenVPN Static key V1-----")
    assert String.contains?(profile, "<key>\n-----BEGIN")
    [_, pem] = Regex.run(~r|<cert>\n(.*?)\n</cert>|s, profile)
    old_serial = Certificate.from_pem!(pem) |> Certificate.serial()

    assert {:ok, :disabled} = OpenVPN.disable_client("local-device")
    assert {:error, :disabled} = OpenVPN.export_client("local-device")
    %{output_secret_id: id, crl: signed} = Repo.get!(OpenVPNAuthority, "openvpn")
    published_crl = CRL.from_pem!(signed)
    assert CRL.valid?(published_crl, ca)

    assert Enum.sort(Enum.map(CRL.list(published_crl), &CRL.Entry.serial/1)) ==
             Enum.sort([67, old_serial])

    {:ok, %{"bundle" => json}, _secret} = Secrets.read_decrypted("pki.openvpn.server")
    bundle = Jason.decode!(json)
    assert bundle["crl"] == signed

    assert Map.keys(bundle) |> Enum.sort() ==
             ~w(ca_certificate certificate crl private_key tls_crypt_key)

    assert {:error, :managed_openvpn_output} = Secrets.update_secret(id, %{"secret_data" => %{}})
    assert {:error, :managed_openvpn_output} = Secrets.delete_secret(id)
    assert {:error, :obsolete_openvpn_bundle} = Secrets.read_exact_material(id, 1)

    assert {:ok, :enabled} = OpenVPN.enable_client("local-device")
    assert {:ok, new_profile} = OpenVPN.export_client("local-device")
    refute new_profile == profile
    assert Repo.get!(OpenVPNAuthority, "openvpn").crl == signed
    stop_supervised!(SealState)
    start_supervised!({SealState, repo: RuntimeDatabaseFixture.VaultRepo}, restart: :temporary)
    await_vault_state(:sealed)
    assert {:error, :vault_sealed} = OpenVPN.export_client("local-device")
  end

  test "checks issuer, endpoint role, port, key and exported profile input", %{attrs: attrs} do
    for invalid <- [
          Map.put(attrs, "server_name", "vpn.example.test\nroute-up injected"),
          Map.put(attrs, "port", 0),
          Map.put(attrs, "tls_crypt_key", attrs["tls_crypt_key"] <> "</tls-crypt>"),
          Map.put(attrs, "ca_private_key", attrs["server_private_key"]),
          Map.put(attrs, "crl", "invalid")
        ] do
      assert {:error, :invalid_authority} = OpenVPN.import_authority(invalid)
    end

    assert {:ok, :imported} = OpenVPN.import_authority(attrs)

    assert {:error, :invalid_client} =
             OpenVPN.import_client(%{"certificate" => attrs["server_certificate"]})

    assert {:error, :invalid_name} = OpenVPN.issue_client("client\nup bad")
  end

  test "imports the inventory with the authority only when the signed CRL covers existing revocations",
       %{
         attrs: attrs,
         ca: ca,
         ca_key: signer
       } do
    {:ok, {certificate, key}} = PKI.issue("office", ca, signer, :clientAuth)
    entry = %{"certificate" => certificate, "private_key" => key}
    attrs = Map.merge(attrs, %{"clients" => [entry], "revoked_serials" => ["0043"]})

    assert {:error, :invalid_authority} =
             OpenVPN.import_authority(%{attrs | "revoked_serials" => ["44"]})

    assert {:error, :invalid_client} =
             OpenVPN.import_authority(%{attrs | "clients" => [entry, entry]})

    refute OpenVPN.status().configured
    assert {:ok, :imported} = OpenVPN.import_authority(attrs)
    assert [%{name: "office", exportable: true}] = OpenVPN.status().clients
    assert {:ok, _profile} = OpenVPN.export_client("office")
  end

  test "scheduled renewal replaces expiring server material and refreshes the existing CRL", %{
    attrs: attrs,
    ca: ca,
    ca_key: signer
  } do
    now = DateTime.utc_now() |> DateTime.truncate(:second)
    key = PrivateKey.from_pem!(attrs["server_private_key"])

    cert =
      Certificate.new(X509.PublicKey.derive(key), "/CN=vpn.example.test", ca, signer,
        template: :server,
        validity:
          X509.Certificate.Validity.new(DateTime.add(now, -1, :day), DateTime.add(now, 2, :day)),
        extensions: [ext_key_usage: X509.Certificate.Extension.ext_key_usage([:serverAuth])]
      )

    old_crl = CRL.from_pem!(attrs["crl"])
    short_crl = CRL.new(CRL.list(old_crl), ca, signer, next_update: DateTime.add(now, 1, :day))

    assert {:ok, :imported} =
             OpenVPN.import_authority(%{
               attrs
               | "server_certificate" => Certificate.to_pem(cert),
                 "crl" => CRL.to_pem(short_crl)
             })

    assert {:ok, :ok} = OpenVPN.reconcile()
    {:ok, %{"bundle" => json}, %{version: 2}} = Secrets.read_decrypted("pki.openvpn.server")
    bundle = Jason.decode!(json)
    renewed = Certificate.from_pem!(bundle["certificate"])
    assert DateTime.compare(PKI.expiry(renewed), PKI.expiry(cert)) == :gt
    assert Certificate.public_key(renewed) != Certificate.public_key(cert)
    crl = CRL.from_pem!(bundle["crl"])
    assert CRL.valid?(crl, ca) and PKI.covers_revocations?(crl, ["43"])
    assert {:ok, :ok} = OpenVPN.reconcile()
    assert {:ok, %{version: 2}} = Secrets.get_secret_by_path("pki.openvpn.server")
  end

  test "imports managed-only and encrypted-key clients without discarding key protection", %{
    attrs: attrs,
    ca: ca,
    ca_key: signer
  } do
    assert {:ok, :imported} = OpenVPN.import_authority(attrs)
    {:ok, {cert, key}} = PKI.issue("existing-client", ca, signer, :clientAuth)
    assert {:ok, :imported} = OpenVPN.import_client(%{"certificate" => cert})
    assert {:error, :no_private_key} = OpenVPN.export_client("existing-client")
    encrypted = key |> PrivateKey.from_pem!() |> PrivateKey.to_pem(password: "test-passphrase")

    assert {:error, :invalid_client} =
             OpenVPN.import_client(%{"certificate" => cert, "private_key" => encrypted})

    assert {:ok, :imported} =
             OpenVPN.import_client(%{
               "certificate" => cert,
               "private_key" => encrypted,
               "password" => "test-passphrase"
             })

    assert {:ok, profile} = OpenVPN.export_client("existing-client")
    assert String.contains?(profile, String.trim(encrypted))
    assert {:ok, :disabled} = OpenVPN.disable_client("existing-client")
    assert {:error, :passphrase_required} = OpenVPN.enable_client("existing-client")
    assert {:ok, :enabled} = OpenVPN.enable_client("existing-client", "new profile passphrase")
    {:ok, renewed} = OpenVPN.export_client("existing-client")
    [_, protected_pem] = Regex.run(~r|<key>\n(.*?)\n</key>|s, renewed)
    assert String.starts_with?(protected_pem, "-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert {:ok, _} = PrivateKey.from_pem(protected_pem, password: "new profile passphrase")
  end
end
