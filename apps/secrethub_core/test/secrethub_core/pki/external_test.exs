defmodule SecretHub.Core.PKI.ExternalTest do
  use SecretHub.Core.DataCase, async: false
  import SecretHub.Core.ExternalFixtures
  alias SecretHub.Core.PKI.{External, Issuer}
  alias SecretHub.Core.PKI.External.{Policy, Request}
  alias SecretHub.Shared.Schemas.Certificate

  @moduletag :tmp_dir
  setup :setup_external

  test "staging is isolated, one active intermediate and current root CRL are required", c do
    id = candidate(c)
    assert Repo.aggregate(Certificate, :count) == 0
    assert {:ok, %{mode: "staging", revision: revision}} = External.status()
    assert {:error, :conflict} = External.activate(id, revision, "wrong")
    issuer_id = activate!(id)
    ca = Repo.get!(Certificate, issuer_id)
    assert ca.private_key_encrypted
    refute Repo.get!(Certificate, ca.issuer_id).private_key_encrypted
    refute Repo.get!(Request, id).key_ciphertext
    assert {:ok, %{id: ^issuer_id}} = Issuer.active_signing_ca()
    assert {:ok, _} = Issuer.issue_server_certificate("node.test", ["node.test"])
    assert {:error, :conflict} = External.update_crl(c.root_id, public_bundle(c, 1))
    serial = String.to_integer(Repo.get!(Request, id).serial)
    assert {:ok, %{halted: true}} = External.update_crl(c.root_id, public_bundle(c, 2, [serial]))
    assert Repo.get!(Certificate, issuer_id).revoked
    refute External.trusted_issuer?(issuer_id)
    assert {:error, _} = Issuer.active_signing_ca()
    assert {:error, :conflict} = External.update_crl(c.root_id, public_bundle(c, 3))
    assert Repo.get!(Policy, 1).mode == "external_required"
  end

  test "frozen bytes and SPKI survive repeated downloads and reject substitution", c do
    {:ok, req} = External.create_request(c.root_id)
    {:ok, first} = External.bundle(req.id)
    assert {:ok, ^first} = External.bundle(req.id)
    assert req.digest == External.Profile.digest(first.bundle)
    {:ok, other} = External.create_request(c.root_id)
    assert req.spki_sha256 != other.spki_sha256
    response = reply(c, first.bundle)
    parsed = Jason.decode!(response)
    refute first.bundle =~ "PRIVATE KEY"
    refute response =~ "PRIVATE KEY"

    for {field, value} <- [
          {"request_id", other.id},
          {"environment_id", "other"},
          {"spki_sha256", other.spki_sha256},
          {"csr_sha256", req.digest},
          {"root_fingerprint", req.digest},
          {"format_version", 2},
          {"key", "forbidden"}
        ] do
      invalid = Map.put(parsed, field, value) |> Jason.encode!()
      assert {:error, :invalid_package} = External.import_reply(req.id, invalid)
    end

    duplicate = String.replace_prefix(response, "{", ~s({"format_version":1,))
    assert {:error, :invalid_package} = External.import_reply(req.id, duplicate)
    assert {:error, :invalid_package} = External.import_reply(other.id, response)

    assert {:error, :invalid_package} =
             External.import_reply(req.id, reply(root_fixture(), first.bundle))

    for opts <- [
          [basic_constraints: X509.Certificate.Extension.basic_constraints(true, 1)],
          [ext_key_usage: X509.Certificate.Extension.ext_key_usage([:serverAuth])],
          [key_usage: X509.Certificate.Extension.key_usage([:digitalSignature])]
        ] do
      assert {:error, :invalid_package} =
               External.import_reply(req.id, reply(c, first.bundle, opts))
    end

    assert {:ok, accepted} = External.import_reply(req.id, response)
    assert {:ok, ^accepted} = External.import_reply(req.id, response)
    assert {:error, :conflict} = External.import_reply(req.id, reply(c, first.bundle))
    assert {:ok, %{state: "cancelled"}} = External.cancel(req.id)
    refute Repo.get!(Request, req.id).key_ciphertext
    assert {:error, :conflict} = External.impact(req.id)
    assert {:error, :conflict} = External.import_reply(req.id, response)
  end

  test "a fresh preview is mandatory after a CRL advance and after rotation", c do
    id = candidate(c)
    {:ok, old} = External.impact(id)
    assert {:ok, _} = External.update_crl(c.root_id, public_bundle(c, 2))
    assert {:error, :conflict} = External.activate(id, old.revision, old.impact_sha256)
    first = activate!(id)
    next_id = candidate(c)
    second = activate!(next_id)
    assert first != second
    assert External.trusted_issuer?(first)
    assert External.trusted_issuer?(second)
    r = Repo.get!(Request, id)
    assert r.state == "superseded"

    assert {:ok, %{halted: false}} =
             External.update_crl(c.root_id, public_bundle(c, 3, [String.to_integer(r.serial)]))

    refute External.trusted_issuer?(first)
    assert External.trusted_issuer?(second)
    assert {:ok, %{id: ^second}} = Issuer.active_signing_ca()
    assert {:ok, :valid} = SecretHub.Core.Audit.verify_chain()
  end

  test "an expired candidate cannot be activated and loses its encrypted private key", c do
    id = candidate(c)
    {:ok, impact} = External.impact(id)

    Repo.update_all(from(r in Request, where: r.id == ^id),
      set: [expires_at: DateTime.add(DateTime.utc_now(:second), -1)]
    )

    assert {:error, :expired} = External.activate(id, impact.revision, impact.impact_sha256)
    assert %Request{state: "expired", key_ciphertext: nil} = Repo.get!(Request, id)
    assert Repo.aggregate(Certificate, :count) == 0
  end

  test "a new certificate cannot disguise a CA key already used online" do
    f = root_fixture()
    old = X509.Certificate.self_signed(f.key, "/CN=Legacy", template: :root_ca)
    {:ok, attrs} = Certificate.from_pem(X509.Certificate.to_pem(old))

    %Certificate{}
    |> Certificate.changeset(Map.merge(attrs, %{cert_type: :root_ca, entity_type: "ca"}))
    |> Repo.insert!()

    assert {:error, :conflict} = External.register_root(public_bundle(f, 1), f.fingerprint)
  end

  test "a sealed Vault permits public review and refuses private operations", c do
    id = candidate(c)
    stop_supervised!(SecretHub.Core.Vault.SealState)

    start_supervised!(
      {SecretHub.Core.Vault.SealState, operator_node_ref: "isolated", load_timeout: 5_000}
    )

    SecretHub.Core.VaultTestHelpers.await_vault_state(:sealed, 6_000)
    assert {:ok, review} = External.impact(id)
    assert {:error, :vault_sealed} = External.create_request(c.root_id)
    assert {:error, :vault_sealed} = External.import_reply(id, "")
    assert {:error, :vault_sealed} = External.activate(id, review.revision, review.impact_sha256)
    assert {:ok, %{mode: "staging"}} = External.status()
    assert {:ok, %{state: "cancelled"}} = External.cancel(id)
  end

  test "a previous witness and a previous policy are both rejected after an activation", c do
    old = Repo.get!(Policy, 1)
    marker = Path.join(c.tmp_dir, "issuance-v1")
    saved = File.read!(marker)
    id = candidate(c)
    issuer = activate!(id)
    refute External.compatible?(old)
    File.write!(marker, saved)
    refute External.trusted_issuer?(issuer)
    assert {:error, :witness_mismatch} = External.status()
    assert {:error, _} = Issuer.active_signing_ca()
  end

  test "external enrollments reject an unconfirmed root, a private attachment or an expired CRL",
       c do
    f = root_fixture()
    data = public_bundle(f, 1)
    assert {:error, :invalid_package} = External.register_root(data, c.fingerprint)
    payload = Jason.decode!(data) |> Map.put("backup", "not accepted") |> Jason.encode!()
    assert {:error, :invalid_package} = External.register_root(payload, f.fingerprint)
    now = DateTime.utc_now(:second)

    old =
      public_bundle(f, 2, [],
        this_update: DateTime.add(now, -10),
        next_update: DateTime.add(now, -1)
      )

    assert {:error, :invalid_package} = External.register_root(old, f.fingerprint)
    assert {:error, :conflict} = External.register_root(public_bundle(c, 2), c.fingerprint)
  end
end
