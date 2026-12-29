defmodule SecretHub.Core.RuntimePolicyWriteTest do
  use SecretHub.Core.DataCase, async: false

  alias SecretHub.Core.{Agents, Audit, Policies, RuntimeAuthorization}
  alias SecretHub.Shared.Schemas.Policy

  @document %{
    "version" => "1.0",
    "allowed_secrets" => ["test.*"],
    "allowed_operations" => ["read"]
  }

  defp attrs do
    %{
      name: "runtime-editor-" <> Ecto.UUID.generate(),
      policy_document: @document,
      entity_bindings: []
    }
  end

  defp agent do
    {:ok, agent} =
      Agents.register_agent(%{
        agent_id: "editor-agent-" <> Ecto.UUID.generate(),
        name: "Editor agent",
        auth_method: "approle"
      })

    agent
  end

  test "empty scope and unknown subjects never yield implicit global access" do
    attrs = attrs()

    for opts <- [[], [scope: :detached], [scope: :bound]] do
      assert {:error, :invalid_scope} = Policies.create_runtime_policy(attrs, opts)
    end

    invalid = %{attrs | entity_bindings: ["agent:" <> Ecto.UUID.generate()]}
    assert {:error, :missing_subject} = Policies.create_runtime_policy(invalid, scope: :bound)
    assert {:error, :invalid_scope} = Policies.create_runtime_policy(invalid, scope: :global)
    refute Repo.get_by(Policy, name: attrs.name)

    assert {:ok, global} = Policies.create_runtime_policy(attrs, scope: :global)
    refute global.bindings_detached

    assert Enum.any?(
             Policies.runtime_policy_inventory(),
             &(&1.id == global.id and &1.scope == :global)
           )
  end

  test "invalid runtime documents do not persist or replace an existing grant" do
    attrs = attrs()

    invalid = %{
      attrs
      | policy_document: Map.put(@document, "allowed_operations", ["read", "rotate"])
    }

    assert {:error, %Ecto.Changeset{valid?: false}} =
             Policies.create_runtime_policy(invalid, scope: :global)

    {:ok, policy} = Policies.create_runtime_policy(attrs, scope: :global)

    assert {:error, %Ecto.Changeset{valid?: false}} =
             Policies.update_runtime_policy(policy.id, invalid,
               scope: :global,
               expected_revision: policy.cli_revision
             )

    assert Repo.get!(Policy, policy.id).policy_document == @document
  end

  test "audit failure rolls back runtime edits, deletion and creation" do
    attrs = attrs()
    {:ok, policy} = Policies.create_runtime_policy(attrs, scope: :global)
    changed = Map.put(attrs, :deny_policy, true)
    opts = [scope: :global, expected_revision: policy.cli_revision]
    other = attrs()
    key = Application.fetch_env(:secrethub_core, :audit_hmac_secret)

    try do
      Application.put_env(:secrethub_core, :audit_hmac_secret, "")
      assert {:error, :audit_unavailable} = Policies.create_runtime_policy(other, scope: :global)

      assert {:error, :audit_unavailable} =
               Policies.update_runtime_policy(policy.id, changed, opts)

      assert {:error, :audit_unavailable} = Policies.delete_runtime_policy(policy.id, opts)
    after
      case key do
        {:ok, old} -> Application.put_env(:secrethub_core, :audit_hmac_secret, old)
        :error -> Application.delete_env(:secrethub_core, :audit_hmac_secret)
      end
    end

    refute Repo.get_by(Policy, name: other.name)
    refute Repo.get!(Policy, policy.id).deny_policy
  end

  test "scope transitions, revision guards and signed audit use the committed row" do
    a = agent()
    b = agent()
    first = "agent:" <> a.id
    second = "agent:" <> b.id

    assert {:ok, policy} =
             Policies.create_runtime_policy(%{attrs() | entity_bindings: [a.agent_id, first]},
               scope: :bound
             )

    id = policy.id
    assert policy.entity_bindings == [first]
    assert Enum.any?(RuntimeAuthorization.subject_policies(first), &(&1.id == id))
    refute Enum.any?(RuntimeAuthorization.subject_policies(second), &(&1.id == id))

    remove = %{entity_bindings: []}

    assert {:error, :invalid_scope} =
             Policies.update_runtime_policy(id, remove,
               scope: :global,
               expected_revision: policy.cli_revision
             )

    assert {:ok, detached} =
             Policies.update_runtime_policy(id, remove,
               scope: :detached,
               expected_revision: policy.cli_revision
             )

    assert detached.bindings_detached
    assert detached.cli_revision == policy.cli_revision + 1
    refute Enum.any?(RuntimeAuthorization.subject_policies(first), &(&1.id == id))

    assert {:error, :stale_policy} =
             Policies.update_runtime_policy(id, remove,
               scope: :detached,
               expected_revision: policy.cli_revision
             )

    assert {:error, :stale_policy} =
             Policies.delete_runtime_policy(id, expected_revision: policy.cli_revision)

    assert {:ok, rebound} =
             Policies.update_runtime_policy(id, %{entity_bindings: [second]},
               scope: :bound,
               expected_revision: detached.cli_revision
             )

    refute rebound.bindings_detached
    assert Enum.any?(RuntimeAuthorization.subject_policies(second), &(&1.id == id))
    assert {:ok, _} = Policies.delete_runtime_policy(id, expected_revision: rebound.cli_revision)
    refute Repo.get(Policy, id)

    events =
      Audit.search_logs(%{event_type: "policy.runtime_changed"})
      |> Enum.filter(&(&1.event_data["policy_id"] == id))
      |> Enum.sort_by(& &1.sequence_number)

    assert Enum.map(events, & &1.event_data["action"]) == ~w(created updated updated deleted)
    assert Enum.all?(events, &(&1.hash_version == 2 and is_binary(&1.signature)))
    assert Enum.map(events, & &1.event_data["scope"]) == ~w(bound detached bound bound)
  end
end
