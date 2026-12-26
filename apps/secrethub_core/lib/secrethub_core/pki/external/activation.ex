defmodule SecretHub.Core.PKI.External.Activation do
  @moduledoc false
  import Ecto.Query, only: [from: 2]
  alias Ecto.Changeset
  alias SecretHub.Core.PKI.External.{Guard, Package, Policy, Profile, Request, Root}
  alias SecretHub.Core.Repo
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Schemas.Certificate

  @closed {:error, :external_issuer_unavailable}

  def active_issuer(%Policy{halted: false} = p) do
    with true <- Guard.configured?(p),
         false <- SealState.sealed?(),
         {:ok, issuer} <- trusted_issuer(p),
         true <- is_binary(issuer.private_key_encrypted) do
      {:ok, issuer}
    else
      _ -> @closed
    end
  catch
    :exit, _ -> @closed
  end

  def active_issuer(_), do: @closed

  def trusted_issuer(%Policy{mode: "external_required", active_request_id: id} = p) do
    case Repo.get(Request, id, log: false) do
      %Request{state: "active"} = r -> verify_record(p, r)
      _ -> @closed
    end
  rescue
    _ -> @closed
  end

  def trusted_issuer(_), do: @closed

  def trusted_issuer?(id) when is_binary(id) do
    with %Request{state: s} = r when s in ["active", "superseded"] <-
           Repo.get_by(Request, [certificate_id: id], log: false),
         %Policy{mode: "external_required"} = p <- Repo.get(Policy, 1),
         {:ok, _} <- verify_record(p, r) do
      true
    else
      _ -> false
    end
  rescue
    _ -> false
  end

  def trusted_issuer?(_), do: false

  defp verify_record(p, r) do
    true = Guard.compatible?(p)
    root = Repo.get!(Root, r.root_id)
    true = root.environment_id == p.environment_id
    Package.verify!(r, root)
    cert!(root.certificate_id, :root_ca, root.der, nil)
    issuer = cert!(r.certificate_id, :intermediate_ca, r.der, root.certificate_id)
    {:ok, issuer}
  end

  defp cert!(id, type, der, parent) do
    %Certificate{
      revoked: false,
      cert_type: ^type,
      issuer_id: ^parent,
      metadata: %{"external_pki" => true}
    } = c = Repo.get!(Certificate, id, log: false)

    true = c.canonical_fingerprint == Profile.digest(der)
    true = c.certificate_pem == pem(der)
    if type == :root_ca, do: true = is_nil(c.private_key_encrypted)
    c
  end

  def impact(policy, req, root) do
    ca = Package.verify!(req, root)

    current =
      from(c in Certificate,
        where:
          not c.revoked and c.valid_until > ^DateTime.utc_now(:second) and
            c.cert_type in [:root_ca, :intermediate_ca, :agent_client, :app_client, :admin_client],
        group_by: [c.cert_type, c.issuer_id],
        order_by: [c.cert_type, c.issuer_id],
        select: %{
          type: c.cert_type,
          issuer: c.issuer_id,
          count: count(),
          earliest_expiry: min(c.valid_until)
        }
      )

    evidence = %{
      environment_id: root.environment_id,
      request_id: req.id,
      revision: policy.revision,
      active_request_id: policy.active_request_id,
      root_fingerprint: root.fingerprint,
      intermediate_fingerprint: Profile.digest(req.der),
      spki_sha256: req.spki_sha256,
      valid_until: ca.until,
      crl_number: root.crl_number,
      next_update: root.next_update,
      current_chains: Repo.all(current),
      mode: policy.mode,
      requires_manual_deployment: true,
      runtime_server_inventory: :manual_required,
      halted: policy.halted
    }

    hash = Profile.digest(:erlang.term_to_binary(evidence, [:deterministic]))
    Map.merge(evidence, %{impact_sha256: hash, chain_pem: pem(req.der) <> pem(root.der)})
  end

  def apply!(p, req, root, master, digest) do
    if impact(p, req, root).impact_sha256 != digest, do: Repo.rollback(:conflict)

    if p.active_request_id && p.active_request_id != req.id do
      Repo.update_all(
        from(r in Request, where: r.id == ^p.active_request_id and r.state == "active"),
        set: [state: "superseded", updated_at: DateTime.utc_now(:second)]
      )
    end

    if req.state == "imported" do
      Package.validate!(req, root, master)
      root_cert = publish_root(root)
      cert = insert!(req.der, :intermediate_ca, root_cert.id, req.key_ciphertext)
      update(req, %{state: "active", certificate_id: cert.id, key_ciphertext: nil})
    else
      {:ok, issuer} = verify_record(p, req)
      Package.validate!(%{req | key_ciphertext: issuer.private_key_encrypted}, root, master)
      update(req, %{state: "active"})
    end
  end

  defp publish_root(%Root{certificate_id: nil} = r) do
    cert = insert!(r.der, :root_ca, nil, nil)
    update(r, %{certificate_id: cert.id})
    cert
  end

  defp publish_root(r), do: cert!(r.certificate_id, :root_ca, r.der, nil)

  defp pem(der), do: :public_key.pem_encode([{:Certificate, der, :not_encrypted}])

  defp insert!(der, type, parent, key) do
    {:ok, attrs} = Certificate.from_pem(pem(der))

    attrs =
      Map.merge(attrs, %{
        cert_type: type,
        entity_type: "ca",
        issuer_id: parent,
        private_key_encrypted: key,
        metadata: %{"external_pki" => true},
        canonical_fingerprint: Profile.digest(der),
        key_usage: ["keyCertSign", "cRLSign"]
      })

    case Repo.insert(Certificate.changeset(%Certificate{}, attrs), log: false) do
      {:ok, c} -> c
      _ -> Repo.rollback(:conflict)
    end
  end

  defp update(r, attrs), do: r |> Changeset.change(attrs) |> Repo.update!(log: false)

  def revoke!(root, revoked, policy) do
    serials = Enum.map(revoked, &Integer.to_string/1)

    rows =
      Repo.all(
        from(r in Request,
          where:
            r.root_id == ^root.id and r.serial in ^serials and
              r.state in ["active", "superseded", "imported"],
          select: {r.id, r.certificate_id}
        )
      )

    ids = for {id, _} <- rows, do: id
    certs = for {_, cert} <- rows, not is_nil(cert), do: cert
    now = DateTime.utc_now(:second)

    Repo.update_all(from(r in Request, where: r.id in ^ids),
      set: [state: "revoked", key_ciphertext: nil, updated_at: now]
    )

    Repo.update_all(
      from(c in Certificate, where: (c.id in ^certs or c.issuer_id in ^certs) and not c.revoked),
      set: [
        revoked: true,
        revoked_at: now,
        revocation_reason: "external_root_crl",
        updated_at: now
      ]
    )

    Repo.update_all(from(c in Certificate, where: c.id in ^certs),
      set: [private_key_encrypted: nil]
    )

    policy.active_request_id in ids
  end
end
