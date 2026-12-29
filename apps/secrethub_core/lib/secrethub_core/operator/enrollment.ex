defmodule SecretHub.Core.Operator.Enrollment do
  @moduledoc "Management-only pairing and emergency or signed peer revocation. No anonymous registration."
  import Ecto.Query
  alias Ecto.Changeset
  alias SecretHub.Core.{Audit, Repo}
  alias SecretHub.Core.Operator.{Authorizations, Device, Pair, Proof, Push}

  def invite(%{transactions: true} = config) do
    Repo.transaction(fn ->
      id = Ecto.UUID.generate()
      expires = DateTime.utc_now(:second) |> DateTime.add(900)
      nonce = Proof.url(:crypto.strong_rand_bytes(32))

      source =
        Jason.encode!(%{
          version: 1,
          pair_id: id,
          environment_id: config.environment_id,
          origin: config.origin,
          server_trust: %{ca_sha256: config.root_sha256},
          nonce: nonce,
          expires_at: expires
        })

      hash = Proof.hex(source)

      Repo.insert!(%Pair{
        id: id,
        nonce: nonce,
        environment_id: config.environment_id,
        origin: config.origin,
        root_sha256: config.root_sha256,
        invitation_sha256: hash,
        expires_at: expires,
        state: "open"
      })

      audit!("operator.invited", id)

      %{
        source: source,
        code: String.upcase(binary_part(hash, 0, 8)),
        pair_id: id,
        expires_at: expires
      }
    end)
  end

  def invite(_), do: {:error, :feature_unavailable}

  def list(config) do
    Repo.all(
      from(d in Device,
        where: d.environment_id == ^config.environment_id,
        order_by: [desc: d.inserted_at],
        limit: 200,
        select: map(d, [:id, :label, :state, :not_after, :leaf_sha256, :capabilities])
      )
    )
  end

  def review(config, id, request) do
    with {:ok, ^id} <- Ecto.UUID.cast(id),
         %Pair{} = pair <- Repo.get(Pair, id),
         true <- valid_pair?(config, pair, "open") do
      Proof.pairing(pair, request)
    else
      _ -> {:error, :expired}
    end
  end

  def register(config, id, request, leaf, selection) do
    Repo.transaction(fn ->
      pair = locked_pair(id)
      require!(valid_pair?(config, pair, "open"), :expired)
      keys = take!(Proof.pairing(pair, request))
      require!(selection.kt == keys.kt_sha256 and selection.ka == keys.key_id, :invalid_proof)

      require!(
        selection.allow in [true, false] and (not selection.allow or config.vault_enabled),
        :forbidden
      )

      cert = take!(Proof.leaf(leaf, config.client_ca, keys.kt_sha256))
      caps = if selection.allow, do: ["status.read", "vault.contribute"], else: ["status.read"]

      grants = take!(Authorizations.grants(config, Map.get(selection, :grants, [])))

      device = %Device{
        pair_id: pair.id,
        environment_id: config.environment_id,
        device_version: 1,
        state: "pending",
        label: keys.label,
        capabilities: caps ++ grants,
        key_id: keys.key_id,
        kt_sha256: keys.kt_sha256,
        ka_spki: keys.ka_spki,
        leaf_sha256: cert.leaf_sha256,
        issuer_sha256: config.issuer_sha256,
        not_before: cert.not_before,
        not_after: cert.not_after
      }

      record =
        device
        |> Changeset.change()
        |> Changeset.unique_constraint(:pair_id)
        |> Changeset.unique_constraint(:leaf_sha256)
        |> Changeset.unique_constraint(:key_id)
        |> Changeset.unique_constraint(:kt_sha256)
        |> Repo.insert()

      enrolled =
        case record do
          {:ok, saved} -> saved
          _ -> Repo.rollback(:conflict)
        end

      update!(pair, state: "pending")
      audit!("operator.registered", enrolled.id)

      %{
        version: 1,
        pair_id: pair.id,
        environment_id: config.environment_id,
        device_id: enrolled.id,
        key_id: keys.key_id,
        leaf_sha256: cert.leaf_sha256,
        kt_sha256: keys.kt_sha256,
        ka_sha256: keys.key_id,
        client_leaf_der: leaf,
        capabilities: enrolled.capabilities
      }
    end)
  end

  def cancel(config, id) do
    Repo.transaction(fn ->
      pair = locked_pair(id)
      require!(pair.environment_id == config.environment_id and pair.state == "open", :conflict)
      update!(pair, state: "cancelled")
      audit!("operator.cancelled", id)
    end)
  end

  def revoke(config, id) do
    Repo.transaction(fn ->
      require!(match?({:ok, ^id}, Ecto.UUID.cast(id)), :not_found)

      device =
        Repo.one(
          from(d in Device,
            where: d.id == ^id and d.environment_id == ^config.environment_id,
            lock: "FOR UPDATE"
          )
        )

      require!(device != nil and device.state in ["pending", "active"], :not_found)
      revoke_locked!(device, Ecto.UUID.generate())
    end)
  end

  # The distinct, validated actor remains an active manager. Web Admin alone
  # can remove the last manager or cancel pending pairings.
  def revoke_other!(actor_id, binding, trace) do
    require!(actor_id != binding.id, :forbidden)
    device = Repo.get_by(Device, Map.put(binding, :state, "active"))
    require!(device != nil, :stale_revision)
    revoke_locked!(device, trace)
  end

  defp revoke_locked!(device, trace) do
    update!(device, state: "revoked", device_version: device.device_version + 1)
    if device.state == "pending", do: update!(locked_pair(device.pair_id), state: "cancelled")
    Push.forget(device.id)
    audit!("operator.revoked", device.id, trace)
  end

  def lookup(config, hash) do
    case Repo.get_by(Device, leaf_sha256: hash) do
      nil -> :absent
      device -> if valid_device?(config, device), do: {:ok, device}, else: {:error, :forbidden}
    end
  end

  # Always take both device locks in UUID order, before the operation lock.
  # This also serializes two managers trying to revoke one another. An exact
  # retry may refer to an already revoked peer and still needs its receipt.
  def lock_command!(config, actor, %{"action" => "device.revoke", "target" => %{"id" => id}}) do
    require!(match?({:ok, ^id}, Ecto.UUID.cast(id)), :invalid_request)

    require!(
      id != actor.id and actor.state == "active" and Map.get(config, :authorizations, false) and
        "device.read" in actor.capabilities and "device.revoke" in actor.capabilities,
      :forbidden
    )

    ids = [actor.id, id]

    devices =
      Repo.all(
        from(d in Device,
          where: d.environment_id == ^config.environment_id and d.id in ^ids,
          order_by: d.id,
          lock: "FOR UPDATE"
        )
      )

    actor = validate_actor!(config, actor, Enum.find(devices, &(&1.id == actor.id)))
    require!(length(devices) == 2, :stale_revision)
    actor
  end

  def lock_command!(_config, _actor, %{"action" => "device.revoke"}),
    do: Repo.rollback(:invalid_request)

  def lock_command!(config, actor, _), do: lock!(config, actor)

  def lock!(config, observed) do
    device = Repo.one(from(d in Device, where: d.id == ^observed.id, lock: "FOR UPDATE"))
    validate_actor!(config, observed, device)
  end

  defp validate_actor!(config, observed, device) do
    require!(
      device != nil and device.device_version == observed.device_version and
        device.leaf_sha256 == observed.leaf_sha256 and valid_device?(config, device),
      :forbidden
    )

    device
  end

  def activate!(config, device) do
    pair = locked_pair(device.pair_id)
    require!(device.state == "pending" and valid_pair?(config, pair, "pending"), :expired)
    update!(pair, state: "consumed")
    update!(device, state: "active")
    audit!("operator.activated", device.id)
  end

  defp valid_device?(config, d) do
    now = DateTime.utc_now()

    d.environment_id == config.environment_id and d.issuer_sha256 == config.issuer_sha256 and
      DateTime.compare(d.not_before, now) != :gt and DateTime.before?(now, d.not_after) and
      (d.state == "active" or
         (d.state == "pending" and valid_pair?(config, Repo.get(Pair, d.pair_id), "pending")))
  end

  defp valid_pair?(%{transactions: true} = config, %Pair{} = p, state) do
    p.environment_id == config.environment_id and p.origin == config.origin and
      p.root_sha256 == config.root_sha256 and p.state == state and
      DateTime.before?(DateTime.utc_now(), p.expires_at)
  end

  defp valid_pair?(_, _, _), do: false

  defp locked_pair(id) do
    require!(match?({:ok, ^id}, Ecto.UUID.cast(id)), :not_found)
    Repo.one(from(p in Pair, where: p.id == ^id, lock: "FOR UPDATE")) || Repo.rollback(:not_found)
  end

  defp update!(record, attrs), do: Repo.update!(Changeset.change(record, attrs))
  defp require!(true, _), do: :ok
  defp require!(false, code), do: Repo.rollback(code)
  defp take!({:ok, value}), do: value
  defp take!({:error, error}), do: Repo.rollback(error)

  def audit!(event, subject, trace \\ Ecto.UUID.generate()) do
    case Audit.log_event(%{
           event_type: event,
           hash_version: 2,
           actor_type: "operator_device",
           actor_id: subject,
           correlation_id: trace,
           access_granted: true,
           event_data: %{"request_trace_id" => trace}
         }) do
      {:ok, _} -> :ok
      _ -> Repo.rollback(:audit_unavailable)
    end
  end
end
