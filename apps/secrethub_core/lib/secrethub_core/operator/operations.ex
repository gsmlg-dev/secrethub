defmodule SecretHub.Core.Operator.Operations do
  @moduledoc "Bound, short-lived ES256 challenges and device-scoped operation receipts."
  import Ecto.Query
  alias Ecto.Changeset
  alias SecretHub.Core.Operator.{Authorizations, Enrollment, Operation, Proof, Push}
  alias SecretHub.Core.Repo
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Crypto.Shamir

  def challenge(config, device, params) do
    # SealState can itself perform writes. Never call it inside a row lock.
    status = snapshot(params["action"])

    Repo.transaction(fn ->
      d = Enrollment.lock_command!(config, device, params)
      %{intent: intent} = plan = plan!(config, d, params["action"], params, status)
      id = params["client_operation_id"]
      check!(uuid?(id), :invalid_request)
      input = commitment!(intent.action, params)

      request =
        Map.merge(Map.drop(intent, [:preview]), %{
          client_operation_id: id,
          options: Map.get(intent, :options, %{})
        })

      check!(string_keys(Map.merge(request, input)) === params, :stale_revision)
      issue!(config, d, id, plan, input)
    end)
  end

  defp issue!(config, d, id, %{intent: intent} = plan, input) do
    op = Ecto.UUID.generate()
    now = System.system_time(:second)
    exp = min(now + 90, DateTime.to_unix(d.not_after))
    exp = if plan.expires_at, do: min(exp, DateTime.to_unix(plan.expires_at)), else: exp
    check!(exp > now, :expired)
    header = Proof.segment(header(d))

    payload =
      Map.merge(intent, %{
        v: 1,
        aud: config.origin <> "/operator/v1",
        environment_id: d.environment_id,
        device_id: d.id,
        device_version: d.device_version,
        leaf_sha256: d.leaf_sha256,
        challenge_id: op,
        client_operation_id: id,
        nonce: Proof.url(:crypto.strong_rand_bytes(32)),
        iat: now,
        exp: exp,
        effect_digest: effect(plan)
      })
      |> Map.merge(input)
      |> Proof.segment()

    check!(byte_size(payload) <= 10_923, :preview_unavailable)
    expires = DateTime.from_unix!(exp)

    operation = %Operation{
      id: op,
      device_id: d.id,
      client_operation_id: id,
      device_version: d.device_version,
      action: intent.action,
      state: "pending",
      expires_at: expires,
      signing_hash: Proof.sha(header <> "." <> payload)
    }

    result =
      operation
      |> Changeset.change()
      |> Changeset.unique_constraint([:device_id, :client_operation_id])
      |> Repo.insert()

    check!(match?({:ok, _}, result), :operation_mismatch)
    %{challenge_id: op, protected_b64: header, payload_b64: payload, expires_at: expires}
  end

  def decide(config, d, %{"challenge_id" => op, "compact_jws" => jws} = body) do
    with true <- uuid?(op),
         {:ok, claims, hash} <- Proof.verify(jws, d.ka_spki, header(d)),
         ^op <- claims["challenge_id"],
         true <- is_binary(claims["action"]),
         {:ok, share} <- input(claims, body),
         {:ok, destination} <- Push.prepare(claims, share, d) do
      status = snapshot(claims["action"])

      result =
        Repo.transaction(fn ->
          locked = Enrollment.lock_command!(config, d, claims)

          operation =
            Repo.one(
              from(o in Operation,
                where: o.id == ^op and o.device_id == ^d.id,
                lock: "FOR UPDATE"
              )
            )

          check!(
            operation != nil and operation.signing_hash == hash and
              operation.device_version == locked.device_version,
            :invalid_proof
          )

          accept!(config, locked, operation, claims, status, destination)
        end)

      deliver(result, share, config, d)
    else
      {:error, :vault_sealed} -> {:error, :vault_sealed}
      _ -> {:error, :invalid_proof}
    end
  end

  def decide(_, _, _), do: {:error, :invalid_request}

  # Exact retries return the previous receipt. Only the first commit dispatches.
  defp accept!(_, _, %{state: state} = o, _, _, _) when state != "pending", do: receipt(o)

  defp accept!(config, d, o, claims, status, destination) do
    now = System.system_time(:second)

    check!(
      claims["iat"] <= now and now < claims["exp"] and DateTime.to_unix(o.expires_at) > now,
      :expired
    )

    check!(
      claims["aud"] == config.origin <> "/operator/v1" and
        claims["environment_id"] == config.environment_id,
      :forbidden
    )

    plan = plan!(config, d, o.action, claims, status)
    check!(effect(plan) == claims["effect_digest"], :stale_revision)
    check!(System.system_time(:second) < claims["exp"], :expired)

    case o.action do
      "device.activate" ->
        Enrollment.activate!(config, d)
        finish!(o, "applied", "activated")

      "vault.contribute" ->
        Enrollment.audit!("operator.accepted", d.id, o.id)
        Repo.update!(Changeset.change(o, state: "accepted"))
        binding = Map.take(status, [:node_ref, :epoch, :revision, :share_generation])
        {:dispatch, o, Map.merge(binding, %{operation_id: o.id, device_id: d.id})}

      action when action in ["push.bind", "push.unbind"] ->
        result = Push.apply!(plan, d, destination)
        Enrollment.audit!("operator." <> action, d.id, o.id)
        finish!(o, "applied", result)

      action ->
        {result, notify} = Authorizations.apply!(plan, d.id, o.id)
        Enrollment.audit!("operator." <> action, d.id, o.id)
        {:notify, finish!(o, "applied", result), notify}
    end
  end

  defp deliver({:ok, {:notify, receipt, notify}}, _, _, _) do
    # The receipt and domain change are durable before any SSH broadcast.
    if is_function(notify, 0), do: notify.()
    {:ok, receipt}
  end

  defp deliver({:ok, {:dispatch, o, binding}}, encoded, config, device) do
    # The domain process owns the short persistence transaction and only
    # publishes the resulting key/progress after its commit.
    scope = Map.take(config, [:environment_id, :issuer_sha256])

    SealState.operator_contribute(binding, encoded, fn result ->
      # A revoke committed while this request waited in the domain queue
      # must win. Keep device -> operation -> audit lock order.
      current = Enrollment.lock!(scope, device)
      check!(current.state == "active" and "vault.contribute" in current.capabilities, :forbidden)
      check!(DateTime.before?(DateTime.utc_now(), o.expires_at), :expired)
      row = Repo.one!(from(op in Operation, where: op.id == ^o.id, lock: "FOR UPDATE"))
      check!(row.state == "accepted", :conflict)
      {state, code} = outcome(result)
      finish!(row, state, code)
      Enrollment.audit!("operator.contribution", o.device_id, o.id)
    end)

    {:ok, receipt(Repo.get!(Operation, o.id))}
  rescue
    _ -> {:ok, uncertain(o)}
  catch
    :exit, _ -> {:ok, uncertain(o)}
  end

  defp deliver(result, _, _, _), do: result

  defp outcome({:ok, %{sealed: true}}), do: {"applied", "contributed"}
  defp outcome({:ok, %{sealed: false}}), do: {"applied", "unsealed"}
  defp outcome({:error, :stale}), do: {"rejected", "stale_revision"}
  defp outcome({:error, :invalid_share}), do: {"rejected", "invalid_share"}

  defp outcome({:error, reason})
       when reason in [:duplicate_coordinate, :duplicate_device, :duplicate_operation],
       do: {"rejected", "already_contributed"}

  defp outcome(_), do: {"unknown", "operation_unknown"}

  defp finish!(op, state, code) do
    op |> Changeset.change(state: state, result: code) |> Repo.update!() |> receipt()
  end

  def get(device, id) do
    with true <- uuid?(id),
         %Operation{} = o <-
           Repo.get_by(Operation, device_id: device.id, client_operation_id: id),
         true <- device.state == "active" or o.action == "device.activate" do
      {:ok, receipt(o)}
    else
      _ -> {:error, :not_found}
    end
  end

  defp receipt(o) do
    expired = not DateTime.before?(DateTime.utc_now(), o.expires_at)

    cond do
      o.state == "accepted" and expired -> uncertain(o)
      o.state == "pending" and expired -> public(o, "rejected", "expired")
      true -> public(o, o.state, o.result)
    end
  end

  defp uncertain(o), do: public(o, "unknown", "operation_unknown")

  defp public(o, state, result),
    do: %{
      client_operation_id: o.client_operation_id,
      action: o.action,
      state: state,
      result: result
    }

  defp snapshot("vault.contribute"), do: SealState.operator_status()

  defp snapshot(action),
    do: if(Authorizations.action?(action) or Push.action?(action), do: Authorizations.snapshot())

  defp plan!(config, device, action, params, epoch) when action in ["push.bind", "push.unbind"],
    do: Push.plan!(config, device, action, params, epoch)

  defp plan!(config, device, action, params, status) do
    if Authorizations.action?(action) do
      Authorizations.intent!(config, device, action, params, status)
    else
      %{intent: intent!(config, device, action, status), expires_at: nil}
    end
  end

  defp effect(%{intent: intent, epoch: epoch}), do: digest({epoch, intent})
  defp effect(%{intent: intent}), do: digest(intent)

  defp intent!(_, %{state: "pending"} = d, "device.activate", _) do
    %{
      action: "device.activate",
      target: %{kind: "device", id: d.id},
      expected_revision: %{device_version: d.device_version},
      preview: %{
        pair_id: d.pair_id,
        capabilities: d.capabilities,
        ka_sha256: d.key_id,
        leaf_sha256: d.leaf_sha256
      }
    }
  end

  defp intent!(%{vault_enabled: true} = config, %{state: "active"} = d, "vault.contribute", s) do
    check!("vault.contribute" in d.capabilities, :forbidden)

    check!(
      s.state == :sealed and s.initialized and not s.recovery_required and
        is_binary(s.share_generation) and
        s.node_ref == config.node_ref,
      :stale_revision
    )

    preview =
      Map.take(s, [
        :node_ref,
        :epoch,
        :revision,
        :share_generation,
        :progress,
        :threshold,
        :total_shares
      ])

    %{
      action: "vault.contribute",
      target: %{kind: "vault", id: config.vault_ref},
      expected_revision: Map.take(s, [:epoch, :revision]),
      preview: Map.put(preview, :vault_ref, config.vault_ref)
    }
  end

  defp intent!(_, _, _, _), do: Repo.rollback(:forbidden)

  defp commitment!("device.activate", _), do: %{}

  defp commitment!("vault.contribute", params) do
    hash = params["input_commitment"]
    check!(match?({:ok, <<_::binary-size(32)>>}, Proof.unurl(hash)), :invalid_request)
    %{input_commitment: hash}
  end

  defp commitment!(_, _), do: %{}

  defp input(%{"action" => "push.bind"}, %{"push_token" => token} = body)
       when map_size(body) == 3 and is_binary(token) and byte_size(token) in 16..4096,
       do: {:ok, token}

  defp input(%{"action" => "push.unbind"}, body) when map_size(body) == 2, do: {:ok, nil}

  defp input(%{"action" => action}, body) when map_size(body) == 2 do
    if action == "device.activate" or Authorizations.action?(action), do: {:ok, nil}, else: :error
  end

  defp input(
         %{"action" => "vault.contribute", "input_commitment" => hash},
         %{"secret_input" => %{"salt_b64" => encoded, "value" => value} = secret} = body
       )
       when map_size(secret) == 2 and map_size(body) == 3 and is_binary(value) and
              byte_size(value) <= 512 do
    with {:ok, <<salt::binary-size(32)>>} <- Proof.unurl(encoded),
         ^hash <- Proof.url(Proof.sha("sh-v1/vault.contribute/" <> salt <> value)),
         {:ok, _} <- Shamir.decode_share(value) do
      {:ok, value}
    else
      _ -> :error
    end
  end

  defp input(_, _), do: :error

  defp header(d), do: %{"alg" => "ES256", "typ" => "sh-operator-v1+jws", "kid" => d.key_id}
  defp digest(intent), do: Proof.hex(:erlang.term_to_binary({1, intent}, [:deterministic]))
  defp string_keys(data), do: Jason.decode!(Jason.encode!(data))
  defp check!(true, _), do: :ok
  defp check!(false, reason), do: Repo.rollback(reason)

  defp uuid?(id),
    do:
      is_binary(id) and
        Regex.match?(
          ~r/\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/,
          id
        )
end
