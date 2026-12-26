defmodule SecretHub.Core.PKI.External do
  @moduledoc """
  Administrative lifecycle of external business issuers. A root is public
  material only. Enrollment is additive and never changes a legacy issuer.
  Activation is explicit and the transition to external_required is one-way.
  """
  import Ecto.Query, only: [from: 2]
  alias Ecto.Changeset
  alias SecretHub.Core.{Audit, AuthorizationVersions, Repo}
  alias SecretHub.Core.PKI.External.{Activation, Guard, Package, Policy, Profile, Request, Root}
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Schemas.Certificate

  defdelegate compatible?(policy), to: Guard
  defdelegate configured?(policy), to: Guard
  defdelegate enabled?(), to: Guard
  defdelegate active_issuer(policy), to: Activation
  defdelegate trusted_issuer(policy), to: Activation
  defdelegate trusted_issuer?(id), to: Activation

  def status do
    read(fn policy ->
      roots =
        Repo.all(
          from(r in Root,
            order_by: [desc: r.inserted_at],
            select:
              map(r, [
                :id,
                :environment_id,
                :fingerprint,
                :crl_number,
                :next_update,
                :valid_until,
                :certificate_id
              ])
          )
        )

      requests =
        Repo.all(
          from(r in Request,
            order_by: [desc: r.inserted_at],
            select:
              map(r, [
                :id,
                :root_id,
                :certificate_id,
                :digest,
                :spki_sha256,
                :state,
                :expires_at,
                :serial,
                :validity_limit
              ])
          )
        )

      %{
        mode: policy.mode,
        revision: policy.revision,
        halted: policy.halted,
        active_request_id: policy.active_request_id,
        environment_id: Guard.environment(),
        roots: roots,
        requests: Enum.map(requests, &Map.put(&1, :state, state(&1)))
      }
    end)
  end

  def register_root(bytes, fingerprint) do
    write(fn p ->
      {attrs, _} = Package.public(bytes, Guard.environment(), fingerprint)

      check!(
        not Repo.exists?(
          from(r in Root,
            where: r.fingerprint == ^fingerprint or r.spki_sha256 == ^attrs.spki_sha256
          )
        ),
        :conflict
      )

      check!(
        not Repo.exists?(from(c in Certificate, where: c.canonical_fingerprint == ^fingerprint)),
        :conflict
      )

      check!(not known_ca_key?(attrs.spki_sha256), :conflict)
      root = Repo.insert!(struct!(Root, attrs))
      mode = if p.mode == "legacy", do: "staging", else: p.mode
      change(p, "root", root.id, %{mode: mode, environment_id: root.environment_id}, fingerprint)
      %{id: root.id, fingerprint: root.fingerprint, mode: mode}
    end)
  end

  # Reissuing a certificate with a different serial or subject cannot turn
  # a previously online CA key into an offline-only authority.
  defp known_ca_key?(digest) do
    from(c in Certificate,
      where: c.cert_type in [:root_ca, :intermediate_ca, :client_auth_ca],
      select: c.certificate_pem
    )
    |> Repo.all()
    |> Enum.any?(fn pem ->
      key = pem |> X509.Certificate.from_pem!() |> X509.Certificate.public_key()
      Profile.spki(key) == digest
    end)
  end

  def create_request(root_id) do
    write(fn p ->
      master = master!()
      root = fetch!(Root, root_id)
      Package.root!(root)
      req = Repo.insert!(Package.new(root, master), log: false)
      change(p, "export", req.id, %{}, req.digest)
      Map.take(req, [:id, :state, :digest, :spki_sha256, :expires_at])
    end)
  end

  def bundle(id) do
    read(fn _ ->
      req = fetch!(Request, id)
      valid!(req, ["exported", "imported", "active", "superseded"])
      check!(Profile.digest(req.bundle) == req.digest, :invalid_package)
      %{bundle: req.bundle, digest: req.digest}
    end)
  end

  def import_reply(id, bytes) do
    write(fn p ->
      master = master!()
      req = fetch!(Request, id)

      case state(req) do
        "exported" ->
          root = fetch!(Root, req.root_id)
          attrs = Package.import_reply(req, root, master, bytes)

          check!(
            not Repo.exists?(
              from(r in Request, where: r.root_id == ^root.id and r.serial == ^attrs.serial)
            ),
            :conflict
          )

          imported = update(req, attrs)
          change(p, "import", id, %{}, attrs.response_digest)
          result(imported)

        "expired" ->
          expire(p, req)

        s when s in ["imported", "active", "superseded"] ->
          check!(Profile.digest(bytes) == req.response_digest, :conflict)
          result(req)

        _ ->
          Repo.rollback(:conflict)
      end
    end)
  end

  def cancel(id) do
    write(fn p ->
      req = fetch!(Request, id)
      if req.state == "expired", do: Repo.rollback(:expired)
      valid!(req, ~w(exported imported expired))
      next = if state(req) == "expired", do: "expired", else: "cancelled"
      cancelled = update(req, %{state: next, key_ciphertext: nil})
      change(p, "cancel", id, %{}, next)
      result(cancelled)
    end)
  end

  def impact(id) do
    read(fn p ->
      req = fetch!(Request, id)
      valid!(req, ~w(imported superseded active))
      Activation.impact(p, req, fetch!(Root, req.root_id))
    end)
  end

  def activate(id, revision, digest) do
    write(fn p ->
      master = master!()
      req = fetch!(Request, id)
      check!(p.revision == revision, :conflict)

      if req.state == "expired", do: Repo.rollback(:expired)

      if state(req) == "expired" do
        expire(p, req)
      else
        valid!(req, ["imported", "superseded"] ++ if(p.halted, do: ["active"], else: []))
        active = Activation.apply!(p, req, fetch!(Root, req.root_id), master, digest)

        change(
          p,
          "activate",
          id,
          %{mode: "external_required", active_request_id: id, halted: false},
          digest
        )

        result(active)
      end
    end)
  end

  def halt(revision) do
    write(fn p ->
      check!(p.mode == "external_required" and p.revision == revision and not p.halted, :conflict)
      changed = change(p, "halt", p.active_request_id, %{halted: true}, "halt")
      %{halted: true, revision: changed.revision}
    end)
  end

  def update_crl(root_id, bytes) do
    write(fn p ->
      root = fetch!(Root, root_id)
      {attrs, new} = Package.public(bytes, root.environment_id, root.fingerprint)
      issuer = Profile.root(root.der, root.fingerprint, root.environment_id)
      old = Profile.crl(root.crl, issuer, false)

      check!(
        attrs.der == root.der and new.number > old.number and
          DateTime.compare(new.since, old.since) != :lt and
          MapSet.subset?(old.revoked, new.revoked),
        :conflict
      )

      update(root, Map.take(attrs, [:crl, :crl_number, :next_update]))
      stopped = Activation.revoke!(root, new.revoked, p)

      updated =
        change(p, "crl", root_id, %{halted: p.halted or stopped}, Profile.digest(attrs.crl))

      %{crl_number: new.number, next_update: new.until, halted: updated.halted}
    end)
  end

  defp read(fun), do: transaction(false, fun)
  defp write(fun), do: transaction(true, fun)

  defp transaction(write?, fun) do
    if enabled?() do
      Repo.transaction(
        fn ->
          if write?, do: AuthorizationVersions.lock_global()

          query =
            if write?,
              do: from(p in Policy, lock: "FOR UPDATE"),
              else: from(p in Policy, lock: "FOR SHARE")

          p = Repo.get(query, 1)
          check!(not is_nil(p) and configured?(p), :witness_mismatch)
          fun.(p)
        end,
        log: false
      )
      |> normalize()
    else
      {:error, :disabled}
    end
  rescue
    _ in [DBConnection.ConnectionError, Postgrex.Error, File.Error] -> {:error, :unavailable}
    _ in [Ecto.ConstraintError] -> {:error, :conflict}
    _ -> {:error, :invalid_package}
  catch
    :exit, _ -> {:error, :unavailable}
  end

  defp master! do
    case SealState.get_master_key() do
      {:ok, master} -> master
      _ -> Repo.rollback(:vault_sealed)
    end
  catch
    :exit, _ -> Repo.rollback(:vault_sealed)
  end

  defp expire(p, req) do
    update(req, %{state: "expired", key_ciphertext: nil})
    change(p, "expire", req.id, %{}, req.digest)
    :expired
  end

  defp normalize({:ok, :expired}), do: {:error, :expired}
  defp normalize(value), do: value
  defp update(row, attrs), do: row |> Changeset.change(attrs) |> Repo.update!(log: false)
  defp result(req), do: Map.take(req, [:id, :state, :serial, :certificate_id])

  defp state(%{state: s, expires_at: t}) when s in ["exported", "imported"] do
    if DateTime.compare(t, DateTime.utc_now(:second)) == :gt, do: s, else: "expired"
  end

  defp state(r), do: r.state

  defp valid!(row, allowed) do
    status = state(row)
    check!(status in allowed, if(status == "expired", do: :expired, else: :conflict))
  end

  defp fetch!(module, id) do
    check!(is_binary(id) and Ecto.UUID.cast(id) == {:ok, id}, :not_found)
    Repo.get(module, id, log: false) || Repo.rollback(:not_found)
  end

  defp check!(false, code), do: Repo.rollback(code)
  defp check!(true, _), do: :ok

  defp change(policy, action, id, attrs, evidence) do
    next = Guard.advance(policy, action, attrs, {id, evidence})

    case Audit.log_event(%{
           event_type: "pki.external." <> action,
           hash_version: 2,
           actor_type: "admin",
           correlation_id: Ecto.UUID.generate(),
           access_granted: true,
           event_data: %{
             "subject_id" => id,
             "revision" => next.revision,
             "mode" => next.mode,
             "checkpoint" => next.checkpoint
           }
         }) do
      {:ok, _} -> Guard.publish!(next)
      _ -> Repo.rollback(:audit_unavailable)
    end

    next
  end
end
