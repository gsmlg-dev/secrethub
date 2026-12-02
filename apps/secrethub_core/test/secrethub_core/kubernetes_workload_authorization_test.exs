defmodule SecretHub.Core.KubernetesWorkloadAuthorizationTest do
  use ExUnit.Case, async: false

  import Ecto.Query

  alias SecretHub.Core.{
    AccessAudit,
    KubernetesBindings,
    Policies,
    Repo,
    RuntimeAuthorization,
    RuntimeDatabaseFixture,
    Secrets,
    UpgradeGates
  }

  alias SecretHub.Core.PKI.CA
  alias SecretHub.Core.RuntimeDatabaseFixture.VaultRepo
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Schemas.{Agent, AuditLog}

  @path "test.kubernetes.password"

  setup_all do
    RuntimeDatabaseFixture.prepare_template()
  end

  setup tags do
    RuntimeDatabaseFixture.setup(tags)
    start_supervised!({SealState, repo: VaultRepo})
    await_vault(:not_initialized)
    {:ok, [first, second | _]} = SealState.initialize(3, 2)
    {:ok, _} = SealState.unseal(first)
    {:ok, _} = SealState.unseal(second)

    {:ok, _} = CA.generate_root_ca("Kubernetes Test Root", "SecretHub", key_size: 2048)
    {:ok, cert} = CA.issue_agent_certificate("kubernetes-agent")

    cert =
      Repo.update!(
        Ecto.Changeset.change(cert, entity_id: "kubernetes-agent", entity_type: "agent")
      )

    agent =
      Repo.insert!(
        Agent.changeset(%Agent{}, %{
          agent_id: "kubernetes-agent",
          name: "Kubernetes test node",
          status: :active,
          certificate_id: cert.id
        })
      )

    {:ok, _} = UpgradeGates.verify_typed_runtime_authorization(actor_id: "operator:test")

    {:ok, cluster} =
      KubernetesBindings.create("clusters", %{"id" => Ecto.UUID.generate(), "name" => "test"})

    {:ok, node} =
      KubernetesBindings.create("nodes", %{
        "cluster_id" => cluster.id,
        "agent_id" => agent.id,
        "node_name" => "test-node",
        "node_uid" => "test-node:uid"
      })

    {:ok, workload} =
      KubernetesBindings.create("workloads", %{
        "cluster_id" => cluster.id,
        "namespace" => "testing",
        "service_account_name" => "app",
        "service_account_uid" => "test-serviceaccount:uid"
      })

    {:ok, agent_policy} = allow_policy("agent-policy", "agent:" <> agent.id)

    {:ok, workload_policy} =
      allow_policy("workload-policy", "kubernetes_workload:" <> workload.id)

    {:ok, secret} =
      Secrets.create_secret(%{
        name: "Workload password",
        secret_path: @path,
        value: "workload-test-secret"
      })

    %{
      identity: %{agent_id: agent.agent_id, certificate_id: cert.id},
      cert: cert,
      node: node,
      workload: workload,
      agent_policy: agent_policy,
      workload_policy: workload_policy,
      secret: secret
    }
  end

  test "a delegated workload read always returns current values with checked v3 evidence", ctx do
    request = request(ctx)

    assert {:ok, result} =
             RuntimeAuthorization.authorize_workload_static_read(ctx.identity, request)

    assert result.value == %{"value" => "workload-test-secret"}
    assert result.value_format == "structured"
    assert result.version == 1
    assert result.revision > 0
    assert result.workload_binding_id == ctx.workload.id
    assert result.workload_binding_revision >= 1
    refute Map.has_key?(result, :not_modified)

    assert {:ok, [decision, access]} = timeline(ctx, request)
    assert decision.event_id == result.audit_event_id
    assert decision.envelope["phase"] == "core_decision"
    assert access.envelope["phase"] == "core_access"

    for event <- [decision, access] do
      assert event.envelope["schema_version"] == 3
      assert event.envelope["principal_type"] == "kubernetes_workload"
      assert event.envelope["attribution"] == "agent_kubernetes"
      assert event.envelope["application_id"] == nil
      assert event.envelope["workload_binding_id"] == ctx.workload.id
      refute event.canonical =~ "workload-test-secret"
    end

    assert {:ok, _} = Secrets.update_secret(ctx.secret.id, %{value: "changed-workload-secret"})

    assert {:ok, fresh} =
             RuntimeAuthorization.authorize_workload_static_read(ctx.identity, request(ctx))

    assert fresh.value == %{"value" => "changed-workload-secret"}
    assert fresh.version == 2
    assert fresh.revision > result.revision
  end

  test "exact live bindings are necessary and failed delegation cannot assert evidence identity",
       ctx do
    for overrides <- [
          %{"node_uid" => "replacement-node"},
          %{"service_account_uid" => "replacement-serviceaccount"},
          %{"namespace" => "same-name-elsewhere"},
          %{"cluster_id" => Ecto.UUID.generate()}
        ] do
      request = request(ctx, overrides)

      assert {:error, :binding_denied} =
               RuntimeAuthorization.authorize_workload_static_read(ctx.identity, request)

      assert {:ok, [event]} = timeline(ctx, request)
      assert event.envelope["identity_status"] == "unverified"
      assert event.envelope["attribution"] == "none"
      assert event.envelope["workload_binding_id"] == nil
      assert event.envelope["pod_uid"] == nil
    end

    assert {:ok, disabled} =
             KubernetesBindings.update("workloads", ctx.workload.id, %{"enabled" => false})

    assert disabled.revision > ctx.workload.revision

    assert {:error, :binding_denied} =
             RuntimeAuthorization.authorize_workload_static_read(ctx.identity, request(ctx))
  end

  test "agent policy and explicit workload policy are independent", ctx do
    assert {:ok, _} = Policies.delete_policy(ctx.agent_policy.id)

    assert {:error, :permission_denied} =
             RuntimeAuthorization.authorize_workload_static_read(ctx.identity, request(ctx))

    assert {:ok, _} = allow_policy("global-agent-allow", nil)
    assert {:ok, _} = Policies.delete_policy(ctx.workload_policy.id)

    assert {:error, :permission_denied} =
             RuntimeAuthorization.authorize_workload_static_read(ctx.identity, request(ctx))

    subject = "kubernetes_workload:" <> ctx.workload.id
    assert {:ok, _} = allow_policy("explicit-workload-allow", subject)

    assert {:ok, _} =
             RuntimeAuthorization.authorize_workload_static_read(ctx.identity, request(ctx))

    assert {:ok, _} = policy("explicit-workload-deny", subject, true)

    assert {:error, :permission_denied} =
             RuntimeAuthorization.authorize_workload_static_read(ctx.identity, request(ctx))
  end

  test "a workload policy does not grant via the legacy evaluator or become global by unbinding",
       ctx do
    subject = "kubernetes_workload:" <> ctx.workload.id

    assert {:error, _} = Policies.evaluate_access(subject, @path, "read")
    assert {:error, _} = Policies.unbind_policy_from_entity(ctx.workload_policy.id, subject)
    assert {:error, _} = Policies.update_policy(ctx.workload_policy.id, %{entity_bindings: []})

    assert_raise Postgrex.Error, ~r/Kubernetes workload policy cannot become global/, fn ->
      Repo.query!("UPDATE policies SET entity_bindings = '{}' WHERE id::text = $1", [
        ctx.workload_policy.id
      ])
    end

    assert {:ok, %{entity_bindings: [^subject]}} = Policies.get_policy(ctx.workload_policy.id)
  end

  test "a reader queued behind a binding revocation observes the committed denial", ctx do
    parent = self()

    writer =
      Task.async(fn ->
        Repo.put_dynamic_repo(:runtime_authorization_fixture)

        Repo.transaction(fn ->
          assert {:ok, _} =
                   KubernetesBindings.update("workloads", ctx.workload.id, %{"enabled" => false})

          send(parent, :revoking_workload)

          receive do
            :commit -> :ok
          after
            4_000 -> flunk("revocation check did not finish")
          end
        end)
      end)

    assert_receive :revoking_workload, 2_000

    reader =
      Task.async(fn ->
        Repo.put_dynamic_repo(:runtime_authorization_fixture)

        Repo.transaction(fn ->
          [[pid]] = Repo.query!("SELECT pg_backend_pid()").rows
          send(parent, {:reader_backend, pid})
          RuntimeAuthorization.authorize_workload_static_read(ctx.identity, request(ctx))
        end)
      end)

    assert_receive {:reader_backend, pid}, 2_000
    assert_lock_wait(pid)
    send(writer.pid, :commit)
    assert {:ok, :ok} = Task.await(writer)
    assert {:ok, {:error, :binding_denied}} = Task.await(reader)
  end

  test "invalid assertions and unsupported parameters cannot authorize a workload read", ctx do
    now = DateTime.utc_now()

    for overrides <- [
          %{"verified_at" => iso(now, -30), "expires_at" => iso(now, -1)},
          %{"verified_at" => iso(now, 6), "expires_at" => iso(now, 10)},
          %{"known_revision" => 1},
          %{"agent_id" => ctx.identity.agent_id}
        ] do
      assert {:error, :invalid_workload} =
               RuntimeAuthorization.authorize_workload_static_read(
                 ctx.identity,
                 request(ctx, overrides)
               )
    end
  end

  test "a revoked Agent certificate, sealed Vault and unavailable audit all fail closed", ctx do
    cert = Repo.update!(Ecto.Changeset.change(ctx.cert, revoked: true))

    assert {:error, :revoked} =
             RuntimeAuthorization.authorize_workload_static_read(ctx.identity, request(ctx))

    Repo.update!(Ecto.Changeset.change(cert, revoked: false))

    stop_supervised!(SealState)
    start_supervised!({SealState, repo: VaultRepo})
    await_vault(:sealed)

    assert {:error, :sealed} =
             RuntimeAuthorization.authorize_workload_static_read(ctx.identity, request(ctx))

    Repo.query!("ALTER TABLE access_audit_events RENAME TO access_audit_events_unavailable")

    assert {:error, :audit_unavailable} =
             RuntimeAuthorization.authorize_workload_static_read(ctx.identity, request(ctx))
  end

  test "binding creation, change and audit admission share one transaction", ctx do
    assert {:ok, %{revision: before}} = KubernetesBindings.fetch("nodes", ctx.node.id)

    assert {:ok, %{revision: after_change}} =
             KubernetesBindings.update("nodes", ctx.node.id, %{"enabled" => false})

    assert after_change > before

    assert Repo.exists?(from(e in AuditLog, where: e.event_type == "kubernetes.binding_changed"))

    assert {:ok, _} = KubernetesBindings.update("nodes", ctx.node.id, %{"enabled" => true})
    Repo.query!("ALTER TABLE audit_logs RENAME TO csi_audit_logs_unavailable")

    assert {:error, :audit_unavailable} =
             KubernetesBindings.update("nodes", ctx.node.id, %{"enabled" => false})

    assert {:ok, %{enabled: true}} = KubernetesBindings.fetch("nodes", ctx.node.id)
  end

  defp timeline(ctx, request),
    do: AccessAudit.timeline("agent:" <> ctx.identity.agent_id, request["audit_request_id"])

  defp request(ctx, overrides \\ %{}) do
    now = DateTime.utc_now()

    Map.merge(
      %{
        "path" => @path,
        "cluster_id" => ctx.node.cluster_id,
        "node_name" => ctx.node.node_name,
        "node_uid" => ctx.node.node_uid,
        "namespace" => ctx.workload.namespace,
        "service_account_name" => ctx.workload.service_account_name,
        "service_account_uid" => ctx.workload.service_account_uid,
        "pod_name" => "test-pod",
        "pod_uid" => "test-pod:opaque-uid",
        "verified_at" => iso(now, 0),
        "expires_at" => iso(now, 30),
        "audit_request_id" => Ecto.UUID.generate(),
        "audit_attempt_id" => Ecto.UUID.generate()
      },
      overrides
    )
  end

  defp iso(now, seconds), do: now |> DateTime.add(seconds, :second) |> DateTime.to_iso8601()

  defp allow_policy(name, subject), do: policy(name, subject, false)

  defp assert_lock_wait(pid, attempts \\ 100)
  defp assert_lock_wait(_, 0), do: flunk("reader never waited for revocation commit")

  defp assert_lock_wait(pid, attempts) do
    sql = "SELECT wait_event_type = 'Lock' FROM pg_stat_activity WHERE pid = $1"

    if Repo.query!(sql, [pid]).rows != [[true]] do
      Process.sleep(10)
      assert_lock_wait(pid, attempts - 1)
    end
  end

  defp policy(name, subject, deny?) do
    Policies.create_policy(%{
      name: name,
      deny_policy: deny?,
      entity_bindings: if(subject, do: [subject], else: []),
      policy_document: %{
        "version" => "1.0",
        "allowed_secrets" => [@path],
        "allowed_operations" => ["read"]
      }
    })
  end

  defp await_vault(expected, attempts \\ 500)
  defp await_vault(_, 0), do: flunk("Vault did not reach expected state")

  defp await_vault(expected, attempts) do
    if SealState.status().state != expected do
      Process.sleep(10)
      await_vault(expected, attempts - 1)
    end
  end
end
