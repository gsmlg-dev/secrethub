defmodule SecretHub.Core.SSH.OperatorTest do
  use ExUnit.Case, async: false
  import Ecto.Query
  alias SecretHub.Core.RuntimeDatabaseFixture

  setup_all do
    RuntimeDatabaseFixture.prepare_template()
  end

  setup tags do
    RuntimeDatabaseFixture.setup(tags)
  end

  alias SecretHub.Core.{Repo, SSH}
  alias SecretHub.Core.Operator.SSH, as: Mobile
  alias SecretHub.Core.SSH.{Identities, OperatorPreview}
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Schemas.{Agent, AuditLog, Certificate}
  alias SecretHub.Shared.SSH.Key

  setup do
    start_supervised!({SealState, repo: RuntimeDatabaseFixture.VaultRepo})
    await_state(:not_initialized)
    {:ok, shares} = SealState.initialize(3, 2)
    Enum.each(Enum.take(shares, 2), &SealState.unseal/1)
    source = agent("source", ["ssh_lookup_v1", "ssh_signing_v1"])
    target = agent("target", ["ssh_lookup_v1"])
    {:ok, host} = Key.generate("ed25519")

    %{
      source: source,
      target: target,
      host: host.public.public_line
    }
  end

  defp enroll(ctx, uid \\ 1000, username \\ "gao") do
    {:ok, key} = Key.generate("ed25519")

    assert {:ok, %{revision: _}} =
             SSH.runtime_operation(principal(ctx.source), "identity_report", %{
               "uid" => uid,
               "username" => username,
               "generation" => 1,
               "public_key" => key.public.public_line
             })

    identity = Enum.find(SSH.snapshot().identities, &(&1.local_uid == uid))
    {key, identity}
  end

  test "Web and Operator apply the same policy and runtime effects without early broadcasts",
       ctx do
    {key, identity} = enroll(ctx)
    id = identity.id
    {:ok, installed} = SSH.apply_changes([endpoint(ctx), rule(id)], SSH.snapshot().revision)
    grant = %{"op" => "identity_approve", "id" => id}
    assert {:ok, %{gained: [edge], lost: []}} = SSH.preview([grant], installed.revision)

    assert {:ok, [%{id: ^id, state: "pending", actions: ["ssh.approve"]} = pending]} =
             Mobile.list("requests", nil, 21)

    assert {:ok, ^pending} = Mobile.fetch("requests", id, false)
    assert fact(pending, "Gained") == "1"
    assert fact(pending, "Gained 1") =~ "app@target (target.example):22"
    assert fact(pending, "Fingerprint") == key.public.fingerprint
    refute inspect(pending) =~ key.public.public_line
    assert lookup(ctx, key) == []

    # Compare the real Web projection, but roll its changes back before
    # committing through the Operator entry point.
    assert {:error, {:web, [^edge], [_]}} =
             Repo.transaction(fn ->
               {:ok, web} = SSH.apply_changes([grant], installed.revision)
               Repo.rollback({:web, web.edges, lookup(ctx, key)})
             end)

    unless Process.whereis(SecretHub.Web.PubSub) do
      start_supervised!({Phoenix.PubSub, name: SecretHub.Web.PubSub})
    end

    Phoenix.PubSub.subscribe(SecretHub.Web.PubSub, "ssh:policy")
    actor = Ecto.UUID.generate()

    assert {:error, :receipt_failed} =
             Repo.transaction(fn ->
               assert {:ok, ^pending} = Mobile.fetch("requests", id, true)
               assert {:ok, notify} = decide(pending, actor)
               assert is_function(notify, 0)
               Repo.rollback(:receipt_failed)
             end)

    refute_receive {:ssh_policy_changed, _}
    assert SSH.snapshot().revision == installed.revision
    refute Repo.exists?(from(a in AuditLog, where: a.actor_id == ^actor))
    assert lookup(ctx, key) == []

    assert {:ok, {:ok, broadcast}} = Repo.transaction(fn -> decide(pending, actor) end)
    refute_received {:ssh_policy_changed, _}
    broadcast.()
    assert_receive {:ssh_policy_changed, revision}
    assert revision == installed.revision + 1

    assert Repo.exists?(
             from(a in AuditLog,
               where: a.actor_id == ^actor and a.event_type == "ssh.configuration"
             )
           )

    assert SSH.snapshot().edges == [edge]
    assert ["no-agent-forwarding " <> line] = lookup(ctx, key)
    assert line == key.public.public_line
    assert {:error, :not_found} = Mobile.fetch("requests", id, false)

    assert {:ok, %{actions: ["ssh.retire"]} = active} = Mobile.fetch("access", id, false)
    assert fact(active, "Lost") == "1"
    assert fact(active, "Lost 1") =~ "app@target"

    assert {:ok, %{lost: [^edge]}} =
             SSH.preview([%{"op" => "identity_revoke", "id" => id}], revision)

    assert {:ok, {:ok, _}} = Repo.transaction(fn -> decide(active, actor) end)
    assert SSH.snapshot().edges == []
    assert lookup(ctx, key) == []
    assert [%{status: "retired"}] = SSH.snapshot().identities
    assert {:error, :not_found} = Mobile.fetch("access", id, false)
    assert {:ok, {:error, :conflict}} = Repo.transaction(fn -> decide(pending, actor) end)
  end

  test "scheduled deny splits group access and crossing the window invalidates the old approval",
       ctx do
    {_, identity} = enroll(ctx)
    start = DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.add(-30)
    stop = DateTime.add(start, 3600)

    allow =
      Map.merge(rule(identity.id), %{
        "source_kind" => "identity_group",
        "source_id" => "team",
        "destination_kind" => "host_group",
        "destination_id" => "hosts"
      })

    deny =
      Map.merge(rule(identity.id), %{
        "id" => "block",
        "effect" => "deny",
        "starts_at" => DateTime.to_iso8601(start),
        "ends_at" => DateTime.to_iso8601(stop)
      })

    changes = [
      endpoint(ctx),
      %{"op" => "group_upsert", "kind" => "identity", "name" => "Team", "id" => "team"},
      %{"op" => "group_members", "group_id" => "team", "member_ids" => [identity.id]},
      %{"op" => "group_upsert", "kind" => "host", "name" => "Hosts", "id" => "hosts"},
      %{"op" => "group_members", "group_id" => "hosts", "member_ids" => ["target"]},
      allow,
      deny
    ]

    {:ok, snapshot} = SSH.apply_changes(changes, SSH.snapshot().revision)
    # Recreate the same inventory preview on either side of the boundary,
    # without a timing-sensitive sleep or any mutable test clock.
    previous = preview_at(snapshot, DateTime.add(start, -1))
    assert fact(previous, "Gained") == "1"
    assert fact(previous, "Gained 1") =~ DateTime.to_iso8601(start)
    assert previous.expires_at == start
    assert fact(previous, "Scheduled") == "1"
    assert fact(previous, "Scheduled 1") =~ DateTime.to_iso8601(stop)

    assert {:ok, current} = Mobile.fetch("requests", identity.id, false)
    assert fact(current, "Gained") == "0"
    assert fact(current, "Scheduled") == "1"
    assert current == preview_at(snapshot, start)
    assert current.expires_at == stop
    assert fact(preview_at(snapshot, stop), "Gained") == "1"
    assert {:ok, {:error, :conflict}} = Repo.transaction(fn -> decide(previous) end)
    assert snapshot.revision == SSH.snapshot().revision
    assert {:ok, {:ok, _}} = Repo.transaction(fn -> decide(current) end)
    assert {:ok, active} = Mobile.fetch("access", identity.id, false)
    assert fact(active, "Scheduled 1") =~ "lost app@target"
  end

  test "key rotation changes the signed effect and retirement covers the grace key too" do
    {:ok, first} = Key.generate("ed25519")
    {:ok, second} = Key.generate("ed25519")

    add = %{
      "op" => "identity_external_add",
      "name" => "deploy",
      "public_key" => first.public.public_line
    }

    assert {:ok, %{identities: [identity], revision: rev}} = SSH.apply_changes([add], 0)
    assert {:ok, original} = Mobile.fetch("access", identity.id, false)

    replace = %{
      "op" => "identity_external_replace",
      "id" => identity.id,
      "public_key" => second.public.public_line
    }

    assert {:ok, _} = SSH.apply_changes([replace], rev)

    assert {:ok, rotated} = Mobile.fetch("access", identity.id, false)
    assert fact(rotated, "Origin") == "external"
    assert fact(rotated, "Generation") == "2"
    assert fact(rotated, "Fingerprint") == second.public.fingerprint
    assert fact(rotated, "Key 1") =~ first.public.fingerprint
    assert fact(rotated, "Key 1") =~ DateTime.to_iso8601(rotated.expires_at)
    assert {:ok, {:error, :conflict}} = Repo.transaction(fn -> decide(original) end)
    assert {:ok, {:ok, _}} = Repo.transaction(fn -> decide(rotated) end)
    assert [%{keys: keys, status: "retired"}] = SSH.snapshot().identities
    assert length(keys) == 2

    assert Enum.all?(
             keys,
             &(&1.not_after && not DateTime.after?(&1.not_after, DateTime.utc_now()))
           )
  end

  test "runtime availability and source trust are bound even if inventory is unchanged", ctx do
    {_, identity} = enroll(ctx)

    {:ok, snapshot} =
      SSH.apply_changes([endpoint(ctx), rule(identity.id)], SSH.snapshot().revision)

    {:ok, first} = Mobile.fetch("requests", identity.id, false)
    Repo.update!(Ecto.Changeset.change(ctx.target, status: :disconnected))
    {:ok, offline} = Mobile.fetch("requests", identity.id, false)
    assert fact(offline, "Gained 1") =~ "lookup unavailable"
    assert {:ok, {:error, :conflict}} = Repo.transaction(fn -> decide(first) end)
    cert = Repo.get!(Certificate, ctx.source.certificate_id)
    Repo.update!(Ecto.Changeset.change(cert, revoked: true))
    assert {:ok, %{actions: []} = untrusted} = Mobile.fetch("requests", identity.id, false)
    assert fact(untrusted, "Source trust") =~ "Untrusted"
    assert {:ok, {:error, :conflict}} = Repo.transaction(fn -> decide(offline) end)
    assert SSH.snapshot().revision == snapshot.revision
  end

  test "keyset pages, closed actions, and oversized previews fail closed", ctx do
    ids =
      for i <- 1..3 do
        {_, identity} = enroll(ctx, 1000 + i, "user#{i}")
        identity.id
      end

    [first, second, third] = Enum.sort(ids)
    assert {:ok, [%{id: ^first} = pending, %{id: ^second}]} = Mobile.list("requests", nil, 2)
    assert {:ok, [%{id: ^third}]} = Mobile.list("requests", second, 2)
    assert {:ok, []} = Mobile.list("access", nil, 21)
    assert {:error, :not_found} = Mobile.fetch("requests", "not-a-uuid", false)
    assert {:error, :conflict} = decide(pending)

    Repo.transaction(fn ->
      for {action, role} <- [{"ssh.retire", nil}, {"ssh.reject", nil}, {"ssh.approve", "admin"}] do
        assert {:error, :conflict} =
                 Mobile.apply_action(action, first, role, "device", pending.binding)
      end
    end)

    many = for i <- 1..60, do: Map.put(rule(first), "id", "grant#{i}")
    assert {:ok, _} = SSH.apply_changes([endpoint(ctx) | many], SSH.snapshot().revision)

    assert {:ok, %{actions: [], state: "unavailable"} = unavailable} =
             Mobile.fetch("requests", first, false)

    assert fact(unavailable, "Review") =~ "Web Admin"
    assert {:ok, {:error, :conflict}} = Repo.transaction(fn -> decide(pending) end)
    assert {:ok, one} = Mobile.fetch("requests", second, false)
    assert {:ok, {:ok, _}} = Repo.transaction(fn -> decide(one) end)
    assert {:ok, [%{id: ^first}, %{id: ^third}]} = Mobile.list("requests", nil, 21)
    assert {:ok, [%{id: ^second}]} = Mobile.list("access", nil, 21)
  end

  defp fact(row, key) do
    [value] = for [^key, value] <- row.facts, do: value
    value
  end

  defp decide(%{id: id, actions: [action], binding: binding}, actor \\ "device"),
    do: Mobile.apply_action(action, id, nil, actor, binding)

  defp preview_at(%{identities: [identity]} = snapshot, at) do
    {:ok, after_change} = Identities.approve([identity], identity.id, at)

    OperatorPreview.build(
      snapshot,
      %{snapshot | identities: after_change},
      identity,
      at,
      true,
      fn _, _ -> true end
    )
  end

  defp lookup(ctx, key) do
    assert {:ok, %{lines: lines}} =
             SSH.runtime_operation(principal(ctx.target), "authorized_keys", %{
               "username" => "app",
               "key" => key.public.encoded
             })

    lines
  end

  defp rule(id) do
    %{
      "op" => "rule_upsert",
      "id" => "grant",
      "effect" => "allow",
      "source_kind" => "identity",
      "source_id" => id,
      "destination_kind" => "endpoint",
      "destination_id" => "target",
      "destination_user" => "app"
    }
  end

  defp endpoint(ctx) do
    %{
      "op" => "endpoint_upsert",
      "agent_id" => "target",
      "aliases" => ["target.example"],
      "port" => 22,
      "host_keys" => [ctx.host],
      "approved" => true
    }
  end

  defp agent(id, capabilities) do
    now = DateTime.utc_now() |> DateTime.truncate(:second)

    cert =
      Repo.insert!(%Certificate{
        serial_number: Ecto.UUID.generate(),
        fingerprint: Ecto.UUID.generate(),
        certificate_pem: "fixture",
        subject: id,
        issuer: "fixture",
        common_name: id,
        cert_type: :agent_client,
        entity_type: "agent",
        entity_id: id,
        valid_from: DateTime.add(now, -60),
        valid_until: DateTime.add(now, 3600)
      })

    Repo.insert!(%Agent{
      agent_id: id,
      name: id,
      status: :trusted_connected,
      certificate_id: cert.id,
      runtime_capabilities: capabilities
    })
  end

  defp principal(agent), do: %{agent_id: agent.agent_id, certificate_id: agent.certificate_id}
  defp await_state(expected, attempts \\ 1000)
  defp await_state(_, 0), do: flunk("Vault not ready")

  defp await_state(expected, attempts) do
    if SealState.status().state != expected do
      Process.sleep(10)
      await_state(expected, attempts - 1)
    end
  end
end
