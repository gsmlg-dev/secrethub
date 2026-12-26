defmodule SecretHub.Core.PKI.IssuancePolicyTest do
  use SecretHub.Core.DataCase, async: false

  import SecretHub.Core.ExternalFixtures

  alias SecretHub.Core.Agents
  alias SecretHub.Core.PKI.{CA, ClientAuth, External, IssuancePolicy, Issuer, RootCA}
  alias SecretHub.Core.PKI.External.{Policy, Root}
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Schemas.{Agent, Certificate}
  alias X509.Certificate.Extension

  @moduletag :tmp_dir
  @moduletag :external_issuance

  setup :setup_external

  setup do
    {:ok, %{cert_record: legacy}} =
      CA.generate_root_ca("Legacy", "SecretHub", key_type: :ecdsa)

    %{legacy: legacy}
  end

  test "only activation changes issuer selection and runtime returns the matching TLS chain", c do
    request = candidate(c)
    assert {:ok, ca} = RootCA.active_ca()
    assert ca.id == c.legacy.id
    assert {:ok, [legacy_pem]} = CA.get_ca_chain_pems()
    assert legacy_pem == ca.certificate_pem
    assert {:error, :ca_unavailable} = CA.get_ca_chain_pems(request)

    id = activate!(request)
    assert {:ok, %{id: ^id} = issuer} = RootCA.active_ca()
    root = Repo.get!(Certificate, issuer.issuer_id)
    assert root.private_key_encrypted == nil
    assert {:ok, [intermediate, anchor]} = CA.get_ca_chain_pems(id)
    assert intermediate == issuer.certificate_pem
    assert anchor == root.certificate_pem
    assert {:ok, all} = CA.get_ca_chain_pems()
    assert all == [intermediate, anchor, legacy_pem]
    assert {:ok, server} = Issuer.issue_server_certificate("runtime.example", ["runtime.example"])

    assert [{:Certificate, der, _}, {:Certificate, ca_der, _}] =
             :public_key.pem_decode(server.certificate_pem)

    assert server.ca_certificate_pem == intermediate <> anchor
    assert [{:Certificate, ^ca_der, _}] = :public_key.pem_decode(intermediate)
    assert :public_key.pkix_verify(der, public_key(issuer))
    assert server.ca_fingerprint == issuer.fingerprint
    assert {:ok, agent} = CA.issue_agent_certificate("managed-agent", key_type: :ecdsa)
    assert agent.issuer_id == id
    assert_leaf(agent, issuer)
  end

  test "generic CSR can only produce a client leaf under the exact active issuer", c do
    id = activate!(candidate(c))
    issuer = Repo.get!(Certificate, id)
    csr = client_csr()
    assert {:ok, %{cert_record: admin}} = CA.sign_csr(csr, id, :admin_client)
    assert_leaf(admin, issuer)
    assert {:ok, %{cert_record: agent}} = CA.sign_csr(csr, id, :agent_client)
    assert_leaf(agent, issuer)

    for other <- [nil, c.legacy.id, issuer.issuer_id, Ecto.UUID.generate()] do
      assert {:error, :issuer_not_allowed} = CA.sign_csr(csr, other, :agent_client)
    end

    for type <- [:root_ca, :intermediate_ca, :client_auth_ca, :app_client, :server] do
      assert {:error, :invalid_leaf_request} = CA.sign_csr(csr, id, type)
    end

    assert {:error, :invalid_leaf_request} =
             CA.sign_csr(client_csr([Extension.basic_constraints(true)]), id, :agent_client)

    for subject <- ["/O=Test", "/CN=client/CN=other"] do
      ambiguous =
        X509.PrivateKey.new_ec(:secp256r1)
        |> X509.CSR.new(subject)
        |> X509.CSR.to_pem()

      assert {:error, :invalid_leaf_request} = CA.sign_csr(ambiguous, id, :agent_client)
    end

    assert {:error, :invalid_leaf_request} = CA.sign_csr(csr <> csr, id, :agent_client)

    assert {:error, :invalid_leaf_request} =
             CA.sign_csr(csr, id, :agent_client, validity_days: 366)

    assert {:error, :issuer_not_allowed} = CA.generate_root_ca("Local", "SecretHub")
    assert {:error, :issuer_not_allowed} = CA.generate_intermediate_ca("Child", "SecretHub", id)

    for protected <- [id, issuer.issuer_id] do
      assert {:error, :issuer_not_allowed} = CA.revoke_certificate(protected)
      assert {:error, :issuer_not_allowed} = CA.delete_certificate(protected)
    end

    assert {:ok, %{ca_certificate: dedicated}} = ClientAuth.initialize_authority()
    assert dedicated.cert_type == :client_auth_ca
    assert {:ok, pems} = CA.get_ca_chain_pems()
    refute dedicated.certificate_pem in pems
    assert {:error, :issuer_not_allowed} = CA.sign_csr(csr, dedicated.id, :agent_client)
  end

  test "the AppRole bootstrap grant is consumed only after successful external issuance", c do
    request = candidate(c)
    issuer = activate!(request)
    {:ok, agent} = Agents.register_agent(%{agent_id: "bootstrap-external", name: "Bootstrap"})
    {:ok, role, credential} = Agents.generate_approle_credentials(agent.id)

    assert {:ok, %{revision: revision}} = External.status()
    assert {:ok, %{halted: true}} = External.halt(revision)
    assert {:error, _} = Agents.authenticate_with_approle(role, credential)
    assert %{role_id: ^role, certificate_id: nil} = Repo.get!(Agent, agent.id)

    assert ^issuer = activate!(request)
    assert {:ok, %{certificate: leaf}} = Agents.authenticate_with_approle(role, credential)
    assert leaf.issuer_id == issuer
    assert Repo.get!(Agent, agent.id).certificate_id == leaf.id
    assert {:error, _} = Agents.authenticate_with_approle(role, credential)
  end

  test "a stop freezes issuance without dropping valid trust", c do
    id = activate!(candidate(c))
    assert {:ok, %{revision: revision}} = External.status()
    assert {:ok, %{halted: true}} = External.halt(revision)
    assert_closed(id)
    assert {:ok, [_, _]} = CA.get_ca_chain_pems(id)
  end

  test "disabled, misconfigured and missing checkpoint never select legacy", c do
    id = activate!(candidate(c))
    config = Application.fetch_env!(:secrethub_core, :external_pki)

    for invalid <- [%{config | enabled: false}, %{config | environment_id: "other"}] do
      Application.put_env(:secrethub_core, :external_pki, invalid)
      assert_closed(id)
    end

    Application.put_env(:secrethub_core, :external_pki, config)
    assert {:ok, %{id: ^id}} = RootCA.active_ca()
    File.rm!(Path.join(config.directory, "issuance-v1"))
    assert_closed(id)
  end

  test "a sealed Vault does not use the development fallback secret", c do
    id = activate!(candidate(c))
    # The current Vault contract seals on process restart.
    stop_supervised!(SealState)
    start_supervised!({SealState, operator_node_ref: "isolated", load_timeout: 5_000})
    SecretHub.Core.VaultTestHelpers.await_vault_state(:sealed, 6_000)
    assert_closed(id)
    assert {:ok, [_, _]} = CA.get_ca_chain_pems(id)
  end

  test "a broken CRL closes verification and issuance even while the legacy root is available",
       c do
    id = activate!(candidate(c))
    assert {:ok, leaf} = CA.issue_agent_certificate("managed-agent", key_type: :ecdsa)
    assert IssuancePolicy.trusted_leaf?(leaf)

    Repo.get!(Root, c.root_id)
    |> change(next_update: DateTime.add(DateTime.utc_now(:second), -1, :day))
    |> Repo.update!()

    assert_closed(id)
    refute IssuancePolicy.trusted_leaf?(leaf)
    assert {:error, :ca_unavailable} = CA.get_ca_chain_pems(id)
    assert {:ok, [legacy]} = CA.get_ca_chain_pems()
    assert legacy == c.legacy.certificate_pem
  end

  test "an incompatible policy version stops staging before legacy fallback", c do
    policy = Repo.get!(Policy, 1)
    policy |> change(version: 2, revision: policy.revision + 1) |> Repo.update!()
    assert_closed(c.legacy.id)
    assert {:error, :external_issuer_unavailable} = CA.generate_root_ca("Local", "SecretHub")
  end

  test "a damaged intermediate key cannot be replaced with an available legacy key", c do
    id = activate!(candidate(c))

    Repo.get!(Certificate, id)
    |> change(private_key_encrypted: c.legacy.private_key_encrypted)
    |> Repo.update!()

    assert {:error, :no_active_ca} = Issuer.active_signing_ca()
    assert {:error, :no_active_ca} = Issuer.issue_server_certificate("runtime", ["runtime"])
    assert {:error, :external_issuer_unavailable} = CA.issue_agent_certificate("agent")
    assert {:error, :external_issuer_unavailable} = CA.sign_csr(client_csr(), id, :agent_client)
  end

  defp assert_closed(id) do
    count = Repo.aggregate(Certificate, :count)
    assert {:error, :no_active_ca} = RootCA.active_ca()
    assert {:error, :no_active_ca} = Issuer.active_signing_ca()
    assert {:error, :no_active_ca} = Issuer.issue_server_certificate("runtime", ["runtime"])
    assert {:error, :no_active_ca} = Issuer.issue_agent_certificate_from_csr(nil, nil)

    assert {:error, :ca_unavailable} =
             CA.issue_canonical_app_certificate(nil, Ecto.UUID.generate())

    assert {:error, :external_issuer_unavailable} = CA.issue_agent_certificate("agent")
    assert {:error, :external_issuer_unavailable} = CA.sign_csr(client_csr(), id, :agent_client)
    assert count == Repo.aggregate(Certificate, :count)
  end

  defp client_csr(extensions \\ []) do
    X509.PrivateKey.new_ec(:secp256r1)
    |> X509.CSR.new("/CN=client", extension_request: extensions)
    |> X509.CSR.to_pem()
  end

  defp public_key(issuer) do
    issuer.certificate_pem |> X509.Certificate.from_pem!() |> X509.Certificate.public_key()
  end

  defp assert_leaf(leaf, issuer) do
    assert leaf.issuer_id == issuer.id
    assert leaf.private_key_encrypted == nil
    assert DateTime.compare(leaf.valid_until, issuer.valid_until) != :gt
    cert = X509.Certificate.from_pem!(leaf.certificate_pem)
    assert :public_key.pkix_verify(X509.Certificate.to_der(cert), public_key(issuer))

    assert Extension.basic_constraints(false) ==
             X509.Certificate.extension(cert, :basic_constraints)

    assert Extension.key_usage([:digitalSignature]) ==
             X509.Certificate.extension(cert, :key_usage)

    assert Extension.ext_key_usage([:clientAuth]) ==
             X509.Certificate.extension(cert, :ext_key_usage)
  end
end

defmodule SecretHub.Core.PKI.IssuancePolicyLockTest do
  use ExUnit.Case, async: false

  alias Ecto.Adapters.SQL.Sandbox
  alias SecretHub.Core.PKI.IssuancePolicy
  alias SecretHub.Core.Repo

  @moduletag :external_issuance

  # Use separate database sessions. Nothing is written outside the test sandbox.
  test "activation cannot pass the shared policy lock until the enclosing transaction commits" do
    Sandbox.unboxed_run(Repo, fn ->
      assert {:ok, :ok} =
               Repo.transact(fn ->
                 assert {:ok, nil} = IssuancePolicy.with_issuer(:server, nil, &{:ok, &1})

                 assert {:error, %Postgrex.Error{postgres: %{code: :lock_not_available}}} =
                          try_writer()

                 {:ok, :ok}
               end)

      assert {:ok, %{num_rows: 1}} = try_writer()
    end)
  end

  defp try_writer do
    Task.async(fn ->
      Sandbox.unboxed_run(Repo, fn ->
        Repo.query("SELECT id FROM pki_issuance_policy WHERE id = 1 FOR UPDATE NOWAIT", [])
      end)
    end)
    |> Task.await()
  end
end
