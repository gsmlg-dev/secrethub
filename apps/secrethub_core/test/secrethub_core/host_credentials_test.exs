defmodule SecretHub.Core.HostCredentialsTest do
  use ExUnit.Case, async: false
  import Ecto.Query

  alias SecretHub.Core.{
    AccessAudit,
    Agents,
    Audit,
    CredentialTimings,
    HostCredentials,
    OpenVPN,
    Policies,
    Repo,
    RuntimeAuthorization,
    RuntimePrincipal,
    Secrets,
    UpgradeGates
  }

  alias SecretHub.Core.HostCredentials.Management
  alias SecretHub.Core.PKI.CA
  alias SecretHub.Core.RuntimeDatabaseFixture
  alias SecretHub.Core.RuntimeDatabaseFixture.VaultRepo
  alias SecretHub.Core.Vault.SealState

  alias SecretHub.Shared.Schemas.{
    Agent,
    AuditLog,
    Certificate,
    HostCredentialBinding,
    Policy,
    Secret
  }

  setup_all do
    RuntimeDatabaseFixture.prepare_template()
  end

  setup tags do
    RuntimeDatabaseFixture.setup(tags)
  end

  setup do
    if pid = Process.whereis(SealState), do: GenServer.stop(pid)
    start_supervised!({SealState, repo: VaultRepo})
    await_vault()
    {:ok, shares} = SealState.initialize(3, 2)
    {:ok, _} = SealState.unseal(Enum.at(shares, 0))
    {:ok, _} = SealState.unseal(Enum.at(shares, 1))
    unique = System.unique_integer([:positive])
    {:ok, _} = CA.generate_root_ca("Host Credential Root #{unique}", "SecretHub", key_size: 2048)

    a = agent!("hc-agent-a-#{unique}")
    b = agent!("hc-agent-b-#{unique}")
    assert {:ok, _} = UpgradeGates.verify_typed_runtime_authorization(actor_id: "operator:test")

    {:ok, source} =
      Secrets.create_secret(%{
        name: "Shared registry token",
        secret_path: "shared.registry.token",
        value_format: "structured",
        secret_data: %{"user" => "deploy", "token" => "shared-token-1"}
      })

    %{a: a, b: b, source: source}
  end

  test "Agent removal erases owned entries, preserves reference sources and rolls back on audit failure",
       ctx do
    grant!(ctx.a, ~w(credential_write))
    {:ok, %{"entry_id" => id}} = call(ctx.a, "credential_put", git("alice", "pw"))
    owned = Repo.get!(HostCredentialBinding, id)
    reference = git_reference!(ctx, "deploy")
    agent = Agents.get_agent(ctx.a.public_id)

    assert {:error, :agent_in_use} = Agents.delete_agent(agent.agent_id)
    revoke_all!(ctx.a)
    original = Application.fetch_env(:secrethub_core, :audit_hmac_secret)

    try do
      Application.put_env(:secrethub_core, :audit_hmac_secret, "")
      assert {:error, :audit_unavailable} = Agents.delete_agent(agent.agent_id)
      refute Agents.get_agent(agent.agent_id).certificate.revoked
      assert Repo.get(HostCredentialBinding, id)
      assert Repo.get(HostCredentialBinding, reference.id)
      assert Repo.get(Secret, owned.secret_id)
    after
      case original do
        {:ok, value} -> Application.put_env(:secrethub_core, :audit_hmac_secret, value)
        :error -> Application.delete_env(:secrethub_core, :audit_hmac_secret)
      end
    end

    assert {:ok, _} = Agents.delete_agent(agent.agent_id)
    assert Repo.get!(Certificate, agent.certificate_id).revoked
    refute Repo.get(HostCredentialBinding, id)
    refute Repo.get(HostCredentialBinding, reference.id)
    refute Repo.get(Secret, owned.secret_id)
    assert Repo.get(Secret, ctx.source.id)
    assert [] = SecretHub.Core.AuthorizationVersions.report().findings
    assert {:ok, :valid} = Audit.verify_chain()
  end

  test "timings are opt-in, scoped and count every authenticated read and audit append", ctx do
    grant!(ctx.a, ~w(credential_read credential_write))
    assert {:ok, _} = call(ctx.a, "credential_put", git("alice", "fixture-value"))
    assert CredentialTimings.snapshot() == []
    assert :ok = CredentialTimings.install()
    on_exit(&CredentialTimings.uninstall/0)

    assert {:ok, %{"value" => "fixture-value"}} =
             CredentialTimings.run(:read, fn ->
               AccessAudit.IngestionGate.read(fn ->
                 call(ctx.a, "credential_get", git_lookup("alice"))
               end)
             end)

    first = CredentialTimings.snapshot()
    counts = Map.new(first, fn {stage, count, _, _} -> {stage, count} end)

    assert %{
             read: 1,
             identity: 1,
             policies: 1,
             decision: 1,
             observation: 2,
             effect: 1,
             chain: 2,
             access_lock: 1,
             namespace_lock: 1,
             append_lock: 2,
             read_admission: 1,
             append_window: 1,
             batch: 0
           } = counts

    assert counts.query > 5
    assert counts.queue > 0
    assert Enum.all?(first, fn {_, _, us, slow} -> is_integer(us) and is_integer(slow) end)
    refute inspect(first) =~ "fixture-value"
    assert {:ok, _} = call(ctx.a, "credential_get", git_lookup("alice"))
    assert CredentialTimings.snapshot() == first

    assert_raise RuntimeError, fn ->
      CredentialTimings.run(:batch, fn ->
        Repo.query!("SELECT 1")
        raise "failure"
      end)
    end

    snapshot = CredentialTimings.snapshot()
    assert {:batch_query, 1, _, _} = List.keyfind(snapshot, :batch_query, 0)
    Repo.query!("SELECT 1")
    assert CredentialTimings.snapshot() == snapshot
  end

  describe "owned entries" do
    test "store, get, update, list metadata and erase operate on the intended entry", ctx do
      grant!(ctx.a, ~w(credential_read credential_write credential_delete credential_list))

      assert {:ok, %{"status" => "created", "entry_id" => id, "binding_revision" => 1}} =
               call(ctx.a, "credential_put", git("alice", "pw-1"))

      assert {:ok, %{"username" => "alice", "value" => "pw-1", "entry_id" => ^id}} =
               call(ctx.a, "credential_get", git_lookup("alice"))

      # Identical store is an audited no-op; a different value updates in place.
      assert {:ok, %{"status" => "unchanged"}} =
               call(ctx.a, "credential_put", git("alice", "pw-1"))

      assert {:ok, %{"status" => "updated"}} = call(ctx.a, "credential_put", git("alice", "pw-2"))
      assert {:ok, %{"value" => "pw-2"}} = call(ctx.a, "credential_get", git_lookup(nil))

      assert {:ok, %{"entries" => [entry], "next_cursor" => nil}} =
               call(ctx.a, "credential_list", %{"namespace" => "git"})

      assert entry["entry_id"] == id and entry["username"] == "alice"
      refute Map.has_key?(entry, "value")
      refute inspect(entry) =~ "pw-2"

      # A stale value cannot erase the newer replacement.
      stale = Map.put(git_lookup("alice"), "expected_value", "pw-1")
      assert {:ok, %{"status" => "unchanged"}} = call(ctx.a, "credential_delete", stale)

      assert {:ok, %{"status" => "deleted"}} =
               call(ctx.a, "credential_delete", git_lookup("alice"))

      assert {:ok, %{"status" => "absent"}} =
               call(ctx.a, "credential_delete", git_lookup("alice"))

      assert {:error, :not_found} = call(ctx.a, "credential_get", git_lookup("alice"))
      refute Repo.exists?(from(s in Secret, where: like(s.secret_path, "host-credentials.%")))
    end

    test "empty values are values and remain distinct from missing entries", ctx do
      grant!(ctx.a, ~w(credential_read credential_write))
      assert {:ok, _} = call(ctx.a, "credential_put", generic("svc", "user", ""))

      assert {:ok, %{"value" => ""}} =
               call(ctx.a, "credential_get", generic_lookup("svc", "user"))

      assert {:error, :not_found} = call(ctx.a, "credential_get", generic_lookup("svc", "other"))
    end

    test "Git lookups keep account and path scope and refuse ambiguous erase", ctx do
      grant!(ctx.a, ~w(credential_read credential_write credential_delete))
      {:ok, _} = call(ctx.a, "credential_put", git("alice", "a-pw"))
      {:ok, _} = call(ctx.a, "credential_put", git("bob", "b-pw"))

      assert {:error, :ambiguous} = call(ctx.a, "credential_get", git_lookup(nil))
      assert {:ok, %{"value" => "b-pw"}} = call(ctx.a, "credential_get", git_lookup("bob"))
      assert {:error, :ambiguous} = call(ctx.a, "credential_delete", git_lookup(nil))

      with_path = Map.put(git_lookup("alice"), "context", "org/repo.git")
      assert {:error, :not_found} = call(ctx.a, "credential_get", with_path)

      with_port = Map.put(git_lookup("alice"), "authority", "example.com:8443")
      assert {:error, :not_found} = call(ctx.a, "credential_get", with_port)

      assert {:ok, %{"value" => "a-pw"}} = call(ctx.a, "credential_get", git_lookup("alice"))
    end

    test "Docker keeps one credential per registry key and round-trips <token>", ctx do
      grant!(ctx.a, ~w(credential_read credential_write credential_list))
      registry = %{"namespace" => "docker", "service" => "registry.example.com:5000"}

      {:ok, _} =
        call(ctx.a, "credential_put", Map.merge(registry, %{"username" => "u1", "value" => "s1"}))

      token = Map.merge(registry, %{"username" => "<token>", "value" => "id-token"})
      assert {:ok, %{"status" => "updated"}} = call(ctx.a, "credential_put", token)

      assert {:ok, %{"username" => "<token>", "value" => "id-token"}} =
               call(ctx.a, "credential_get", registry)

      assert {:ok, %{"entries" => [%{"service" => "registry.example.com:5000"} = entry]}} =
               call(ctx.a, "credential_list", %{"namespace" => "docker"})

      assert entry["username"] == "<token>"
    end
  end

  describe "authorization" do
    test "an Agent cannot read, mutate or enumerate another Agent's entries", ctx do
      ops = ~w(credential_read credential_write credential_delete credential_list)
      grant!(ctx.a, ops)
      grant!(ctx.b, ops)
      {:ok, %{"entry_id" => id}} = call(ctx.a, "credential_put", git("alice", "a-secret"))

      assert {:error, :not_found} = call(ctx.b, "credential_get", %{"entry_id" => id})
      assert {:error, :not_found} = call(ctx.b, "credential_get", git_lookup("alice"))

      assert {:ok, %{"status" => "absent"}} =
               call(ctx.b, "credential_delete", %{"entry_id" => id})

      assert {:ok, %{"entries" => []}} = call(ctx.b, "credential_list", %{"namespace" => "git"})

      assert {:ok, %{"status" => "created", "entry_id" => other}} =
               call(ctx.b, "credential_put", git("alice", "b-secret"))

      refute other == id
      assert {:ok, %{"value" => "a-secret"}} = call(ctx.a, "credential_get", %{"entry_id" => id})
    end

    test "read-only grants do not permit put, delete or list", ctx do
      grant!(ctx.a, ~w(credential_read credential_write))
      {:ok, _} = call(ctx.a, "credential_put", git("alice", "pw"))
      revoke_all!(ctx.a)

      # A broad static read grant is not a credential write, delete or list grant.
      grant!(ctx.a, ~w(read credential_read), ["host-credentials.**"])

      assert {:ok, %{"value" => "pw"}} = call(ctx.a, "credential_get", git_lookup("alice"))
      assert {:error, :permission_denied} = call(ctx.a, "credential_put", git("alice", "new"))
      assert {:error, :permission_denied} = call(ctx.a, "credential_put", git("eve", "new"))
      assert {:error, :permission_denied} = call(ctx.a, "credential_delete", git_lookup("alice"))

      assert {:error, :permission_denied} =
               call(ctx.a, "credential_list", %{"namespace" => "git"})
    end

    test "a collection create grant cannot overwrite an existing entry", ctx do
      grant!(ctx.a, ~w(credential_write))
      {:ok, %{"entry_id" => id}} = call(ctx.a, "credential_put", git("alice", "pw"))
      revoke_all!(ctx.a)

      grant!(ctx.a, ~w(credential_write), ["host-credentials.#{ctx.a.id}.git"])
      assert {:error, :permission_denied} = call(ctx.a, "credential_put", git("alice", "pw-2"))
      assert {:ok, %{"status" => "created"}} = call(ctx.a, "credential_put", git("bob", "pw"))

      grant!(ctx.a, ~w(credential_read), ["host-credentials.#{ctx.a.id}.git.#{id}"])
      assert {:ok, %{"value" => "pw"}} = call(ctx.a, "credential_get", %{"entry_id" => id})
    end

    test "cached revisions still require current policy and Vault readiness", ctx do
      grant!(ctx.a, ~w(credential_read credential_write))
      {:ok, _} = call(ctx.a, "credential_put", git("alice", "pw"))

      {:ok, %{"entry_id" => id, "binding_revision" => b, "source_revision" => s}} =
        call(ctx.a, "credential_get", git_lookup("alice"))

      cached = Map.put(git_lookup("alice"), "known", known(id, b, s))
      assert {:ok, %{"not_modified" => true} = hit} = call(ctx.a, "credential_get", cached)
      refute Map.has_key?(hit, "value")

      # A stale revision returns the current value instead of not_modified.
      stale = Map.put(git_lookup("alice"), "known", known(id, b, s + 1))
      assert {:ok, %{"value" => "pw"}} = call(ctx.a, "credential_get", stale)

      deny!(ctx.a, "credential_read")
      assert {:error, :permission_denied} = call(ctx.a, "credential_get", cached)

      Repo.delete_all(from(p in Policy, where: p.deny_policy))
      stop_supervised!(SealState)
      start_supervised!({SealState, repo: VaultRepo})
      await_state(:sealed)
      assert {:error, :sealed} = call(ctx.a, "credential_get", cached)
    end

    test "cached revisions are not acknowledged when audit persistence is unavailable", ctx do
      grant!(ctx.a, ~w(credential_read credential_write))
      {:ok, _} = call(ctx.a, "credential_put", git("alice", "pw"))

      {:ok, %{"entry_id" => id, "binding_revision" => b, "source_revision" => s}} =
        call(ctx.a, "credential_get", git_lookup("alice"))

      Repo.query!("ALTER TABLE access_audit_events RENAME TO access_audit_events_unavailable", [])

      for known <- [known(id, b, s), nil] do
        assert {:error, :audit_unavailable} =
                 call(ctx.a, "credential_get", Map.put(git_lookup("alice"), "known", known))
      end

      assert {:error, :audit_unavailable} = call(ctx.a, "credential_put", git("alice", "new"))
      Repo.query!("ALTER TABLE access_audit_events_unavailable RENAME TO access_audit_events", [])
      assert {:ok, %{"value" => "pw"}} = call(ctx.a, "credential_get", git_lookup("alice"))
    end

    test "final unbind revokes warmed reads without making a wildcard grant global", ctx do
      {:ok, policy} =
        grant!(ctx.a, ~w(credential_read credential_write credential_list), [
          "host-credentials.**"
        ])

      {:ok, _} = call(ctx.a, "credential_put", git("alice", "pw"))
      {:ok, first} = call(ctx.a, "credential_get", git_lookup("alice"))

      cached =
        Map.put(
          git_lookup("alice"),
          "known",
          Map.take(first, ~w(entry_id binding_revision source_revision))
        )

      assert {:ok, %{"not_modified" => true}} = call(ctx.a, "credential_get", cached)
      subject = "agent:" <> ctx.a.id

      assert {:ok, %{entity_bindings: [], bindings_detached: true}} =
               Policies.unbind_policy_from_entity(policy.id, subject)

      assert {:error, :permission_denied} = call(ctx.a, "credential_get", cached)
      assert {:error, :permission_denied} = call(ctx.b, "credential_put", git("alice", "other"))

      assert {:error, :permission_denied} =
               call(ctx.b, "credential_list", %{"namespace" => "git"})

      assert {:ok, %{bindings_detached: true}} =
               Policies.update_policy(policy.id, %{
                 entity_bindings: [],
                 description: "Retain the revoked policy for later rebind"
               })

      assert {:error, :permission_denied} = call(ctx.a, "credential_get", cached)

      assert %{rows: [[true]]} =
               Repo.query!(
                 "UPDATE policies SET entity_bindings = '{}', bindings_detached = false WHERE id = $1 RETURNING bindings_detached",
                 [Ecto.UUID.dump!(policy.id)]
               )

      assert {:error, :permission_denied} = call(ctx.a, "credential_get", cached)
      assert {:error, :permission_denied} = call(ctx.b, "credential_put", git("alice", "other"))

      assert {:ok, %{bindings_detached: false}} =
               Policies.bind_policy_to_entity(policy.id, subject)

      assert {:ok, %{"not_modified" => true}} = call(ctx.a, "credential_get", cached)
      assert {:error, :permission_denied} = call(ctx.b, "credential_put", git("alice", "other"))

      assert %{rows: [[true]]} =
               Repo.query!(
                 "UPDATE policies SET entity_bindings = '{}' WHERE id = $1 RETURNING bindings_detached",
                 [Ecto.UUID.dump!(policy.id)]
               )

      assert {:error, :permission_denied} = call(ctx.a, "credential_get", cached)
      assert {:error, :permission_denied} = call(ctx.b, "credential_put", git("alice", "other"))
    end

    test "detached denies are ignored while explicitly created global policies still apply",
         ctx do
      global = %{
        name: "hc-global-#{System.unique_integer([:positive])}",
        policy_document: %{
          "version" => "1.0",
          "allowed_secrets" => ["host-credentials.**"],
          "allowed_operations" => ~w(credential_read credential_write)
        },
        entity_bindings: []
      }

      assert {:ok, %{entity_bindings: [], bindings_detached: false}} =
               Policies.create_policy(global)

      for agent <- [ctx.a, ctx.b] do
        assert {:ok, _} = call(agent, "credential_put", git("alice", agent.public_id))
      end

      {:ok, deny} = deny!(ctx.a, "credential_read")
      assert {:error, :permission_denied} = call(ctx.a, "credential_get", git_lookup("alice"))
      assert {:ok, _} = call(ctx.b, "credential_get", git_lookup("alice"))

      assert {:ok, %{entity_bindings: [], bindings_detached: true}} =
               Policies.unbind_policy_from_entity(deny.id, "agent:" <> ctx.a.id)

      for agent <- [ctx.a, ctx.b] do
        value = agent.public_id
        assert {:ok, %{"value" => ^value}} = call(agent, "credential_get", git_lookup("alice"))
      end

      assert {:ok, %{entity_bindings: [], bindings_detached: false}} =
               Policies.create_policy(
                 Map.merge(global, %{name: global.name <> "-deny", deny_policy: true})
               )

      for agent <- [ctx.a, ctx.b] do
        assert {:error, :permission_denied} = call(agent, "credential_get", git_lookup("alice"))
      end
    end

    test "revocation commits the Agent, certificate and signed audit evidence together", ctx do
      original = Application.fetch_env(:secrethub_core, :audit_hmac_secret)

      try do
        Application.put_env(:secrethub_core, :audit_hmac_secret, "")
        assert {:error, :audit_unavailable} = Agents.revoke_agent(ctx.a.public_id)
        unchanged = Agents.get_agent(ctx.a.public_id)
        refute unchanged.status == :revoked
        refute unchanged.certificate.revoked
      after
        case original do
          {:ok, value} -> Application.put_env(:secrethub_core, :audit_hmac_secret, value)
          :error -> Application.delete_env(:secrethub_core, :audit_hmac_secret)
        end
      end

      assert {:ok, %{status: :revoked}} = Agents.revoke_agent(ctx.a.public_id, "private detail")
      revoked = Agents.get_agent(ctx.a.public_id)
      assert revoked.certificate.revoked
      assert [log] = Audit.search_logs(%{event_type: "auth.agent_revoked"})

      assert log.event_data == %{
               "agent_id" => ctx.a.public_id,
               "certificate_id" => revoked.certificate_id
             }

      assert {:ok, :valid} = Audit.verify_chain()
    end

    test "revoked Agents cannot use previously granted credentials", ctx do
      grant!(ctx.a, ~w(credential_read credential_write))
      {:ok, _} = call(ctx.a, "credential_put", git("alice", "pw"))
      Repo.update_all(from(a in Agent, where: a.id == ^ctx.a.id), set: [status: :revoked])
      assert {:error, reason} = call(ctx.a, "credential_get", git_lookup("alice"))
      assert reason in [:invalid_agent, :revoked]
    end

    test "invalid and identity-bearing requests are rejected with committed evidence", ctx do
      grant!(ctx.a, ~w(credential_read credential_write))

      assert {:error, :invalid_request} =
               call(ctx.a, "credential_get", Map.put(git_lookup("alice"), "agent_id", ctx.b.id))

      assert {:error, :invalid_request} =
               call(
                 ctx.a,
                 "credential_put",
                 Map.put(git("alice", "pw"), "authority", "bad\nhost")
               )

      assert [%{"operation" => "credential_write", "reason_code" => "invalid_request"} | _] =
               observations(ctx.a)
    end

    test "static runtime reads cannot release Agent-owned payloads", ctx do
      grant!(ctx.a, ~w(read credential_write credential_read), ["host-credentials.**"])
      {:ok, _} = call(ctx.a, "credential_put", git("alice", "pw"))

      path =
        Repo.one!(
          from(s in Secret,
            where: like(s.secret_path, "host-credentials.%"),
            select: s.secret_path
          )
        )

      assert {:error, :not_found} =
               RuntimeAuthorization.authorize_agent_static_read(ctx.a.principal, path)
    end
  end

  test "the VPN gateway binding delivers the new CRL even with a cached bundle", ctx do
    assert {:ok, :initialized} = OpenVPN.initialize("vpn.example.test", 1294)
    assert {:ok, :enabled} = OpenVPN.issue_client("test-device")
    [%{serial: serial}] = OpenVPN.status().clients
    {:ok, source} = Secrets.get_secret_by_path("pki.openvpn.server")

    {:ok, binding} =
      Management.bind_reference(
        ctx.a.id,
        %{
          namespace: "generic",
          service: "openvpn",
          account: "gateway",
          secret_id: source.id,
          value_field: "bundle"
        },
        "operator:test"
      )

    entry = %{"entry_id" => binding.id}
    grant!(ctx.a, ~w(credential_read), ["host-credentials.#{ctx.a.id}.generic.#{binding.id}"])
    assert {:error, :permission_denied} = call(ctx.a, "credential_get", entry)
    grant!(ctx.a, ~w(read), [source.secret_path])
    grant!(ctx.b, ~w(credential_read))
    assert {:error, :not_found} = call(ctx.b, "credential_get", entry)

    {:ok, first} = call(ctx.a, "credential_get", entry)

    cached =
      Map.put(entry, "known", Map.take(first, ~w(entry_id binding_revision source_revision)))

    assert {:ok, refreshed} = call(ctx.a, "credential_get", cached)
    assert refreshed["value"] == first["value"]
    refute Map.has_key?(refreshed, "not_modified")
    assert {:ok, :disabled} = OpenVPN.disable_client("test-device")
    {:ok, updated} = call(ctx.a, "credential_get", cached)
    assert updated["secret_version"] == first["secret_version"] + 1
    assert updated["source_revision"] > first["source_revision"]
    bundle = Jason.decode!(Map.fetch!(updated, "value"))
    crl = X509.CRL.from_pem!(bundle["crl"])
    assert X509.CRL.valid?(crl, X509.Certificate.from_pem!(bundle["ca_certificate"]))
    assert OpenVPN.PKI.covers_revocations?(crl, [serial])
    refute inspect(observations(ctx.a), limit: :infinity) =~ "PRIVATE KEY"
  end

  describe "managed references" do
    setup ctx do
      grant!(ctx.a, ~w(credential_read credential_write credential_delete credential_list))
      grant!(ctx.a, ~w(read), ["shared.registry.token"])

      {:ok, binding} =
        Management.bind_reference(
          ctx.a.id,
          %{
            namespace: "docker",
            service: "https://index.docker.io/v1/",
            username: "deploy",
            secret_id: ctx.source.id,
            username_field: "user",
            value_field: "token"
          },
          "operator:test"
        )

      %{
        binding: binding,
        registry: %{"namespace" => "docker", "service" => "https://index.docker.io/v1/"}
      }
    end

    test "reads authorize the binding and the source; stores never replace it", ctx do
      assert {:ok, %{"username" => "deploy", "value" => "shared-token-1"} = read} =
               call(ctx.a, "credential_get", ctx.registry)

      assert read["source_kind"] == "reference"

      store = Map.merge(ctx.registry, %{"username" => "deploy", "value" => "shared-token-1"})
      assert {:ok, %{"status" => "unchanged"}} = call(ctx.a, "credential_put", store)
      assert {:error, :read_only} = call(ctx.a, "credential_put", %{store | "value" => "other"})

      # Without a current source read grant the binding grant alone is insufficient.
      Repo.delete_all(from(p in Policy, where: p.name == ^"hc-#{ctx.a.id}-read"))
      assert {:error, :permission_denied} = call(ctx.a, "credential_get", ctx.registry)
      assert {:error, :permission_denied} = call(ctx.a, "credential_put", store)
    end

    test "equal path revisions after source renames never acknowledge stale cached values", ctx do
      Repo.delete_all(from(p in Policy, where: p.name == ^"hc-#{ctx.a.id}-read"))
      grant!(ctx.a, ~w(read), ["shared.registry.*"])

      {:ok, _} =
        Secrets.update_secret(ctx.source.id, %{
          "secret_path" => "shared.registry.renamed-first",
          "secret_data" => %{"user" => "deploy", "token" => "renamed-token-1"}
        })

      {:ok, first} = call(ctx.a, "credential_get", ctx.registry)
      assert first["source_revision"] == 1

      cached =
        Map.put(
          ctx.registry,
          "known",
          Map.take(first, ~w(entry_id binding_revision source_revision))
        )

      {:ok, _} =
        Secrets.update_secret(ctx.source.id, %{
          "secret_path" => "shared.registry.renamed-second",
          "secret_data" => %{"user" => "deploy", "token" => "renamed-token-2"}
        })

      assert {:ok, updated} = call(ctx.a, "credential_get", cached)
      assert updated["source_revision"] == first["source_revision"]
      assert updated["binding_revision"] == first["binding_revision"]
      assert updated["secret_version"] == first["secret_version"] + 1
      assert updated["value"] == "renamed-token-2"
      refute Map.has_key?(updated, "not_modified")

      assert Enum.all?(observations(ctx.a), &(&1["cache_status"] != "hit"))
    end

    test "Git references reject a source username outside the binding's account", ctx do
      binding = git_reference!(ctx, "alice")

      for selector <- [git_lookup(nil), git_lookup("alice"), %{"entry_id" => binding.id}] do
        assert {:error, :invalid_value} = call(ctx.a, "credential_get", selector)
      end

      assert {:error, :invalid_value} =
               call(ctx.a, "credential_put", git("alice", "shared-token-1"))

      refute Repo.exists?(
               from(b in HostCredentialBinding,
                 where: b.owner_agent_id == ^ctx.a.id and b.source_kind == "owned"
               )
             )
    end

    test "Git source username rotation is checked before another release or store", ctx do
      binding = git_reference!(ctx, "deploy")
      {:ok, first} = call(ctx.a, "credential_get", git_lookup(nil))

      # Git's automatic approve must resolve to the same managed reference.
      assert {:ok, %{"status" => "unchanged", "source_kind" => "reference"}} =
               call(ctx.a, "credential_put", git(first["username"], first["value"]))

      cached =
        Map.put(
          git_lookup(nil),
          "known",
          Map.take(first, ~w(entry_id binding_revision source_revision))
        )

      {:ok, _} =
        Secrets.update_secret(ctx.source.id, %{
          "secret_data" => %{"user" => "other", "token" => "rotated-token"}
        })

      assert {:error, :invalid_value} = call(ctx.a, "credential_get", cached)

      assert {:error, :invalid_value} =
               call(ctx.a, "credential_get", %{"entry_id" => binding.id})

      assert {:error, :invalid_value} =
               call(ctx.a, "credential_put", git("deploy", "rotated-token"))

      # A mismatched source cannot escape the reference lifecycle via an owned copy.
      assert {:ok, %{"status" => "disabled"}} =
               call(ctx.a, "credential_delete", git_lookup("deploy"))

      assert {:error, :not_found} = call(ctx.a, "credential_get", cached)

      refute Repo.exists?(
               from(b in HostCredentialBinding,
                 where: b.owner_agent_id == ^ctx.a.id and b.source_kind == "owned"
               )
             )
    end

    test "erase disables the binding, keeps the source, and only explicit enable restores it",
         ctx do
      assert {:ok, %{"status" => "disabled"}} = call(ctx.a, "credential_delete", ctx.registry)
      assert {:ok, %{"status" => "disabled"}} = call(ctx.a, "credential_delete", ctx.registry)
      assert {:error, :not_found} = call(ctx.a, "credential_get", ctx.registry)
      assert {:ok, %Secret{}} = Secrets.get_secret(ctx.source.id)

      # Neither an ordinary store nor source rotation reactivates it.
      store = Map.merge(ctx.registry, %{"username" => "deploy", "value" => "shared-token-1"})
      assert {:error, :read_only} = call(ctx.a, "credential_put", store)

      {:ok, _} =
        Secrets.update_secret(ctx.source.id, %{
          "secret_data" => %{"user" => "deploy", "token" => "shared-token-2"},
          "value_format" => "structured"
        })

      assert {:error, :not_found} = call(ctx.a, "credential_get", ctx.registry)

      assert {:ok, %{"entries" => []}} =
               call(ctx.a, "credential_list", %{"namespace" => "docker"})

      assert {:ok, %HostCredentialBinding{state: "active"}} =
               Management.enable_reference(ctx.binding.id, "operator:test")

      assert {:ok, %{"value" => "shared-token-2"}} = call(ctx.a, "credential_get", ctx.registry)
    end

    test "source deletion and same-path recreation never retarget the binding", ctx do
      {:ok, _} = Secrets.delete_secret(ctx.source.id)

      {:ok, recreated} =
        Secrets.create_secret(%{
          name: "Recreated token",
          secret_path: "shared.registry.token",
          value_format: "structured",
          secret_data: %{"user" => "other", "token" => "recreated"}
        })

      assert %HostCredentialBinding{state: "active", secret_id: nil} =
               Repo.get!(HostCredentialBinding, ctx.binding.id)

      assert {:error, :secret_not_found} = call(ctx.a, "credential_get", ctx.registry)

      assert {:error, :source_unavailable} =
               Management.enable_reference(ctx.binding.id, "operator:test")

      assert {:ok, %HostCredentialBinding{username_field: "user", value_field: "token"}} =
               Management.rebind_reference(
                 ctx.binding.id,
                 %{secret_id: recreated.id},
                 "operator:test"
               )

      assert {:ok, %{"username" => "other", "value" => "recreated"}} =
               call(ctx.a, "credential_get", ctx.registry)

      {:ok, _} =
        Secrets.update_secret(recreated.id, %{
          "secret_data" => %{"user" => "rotated", "token" => "recreated-rotated"}
        })

      assert {:ok, %{"username" => "rotated", "value" => "recreated-rotated"}} =
               call(ctx.a, "credential_get", ctx.registry)
    end

    test "rebind can explicitly clear the username selector", ctx do
      {:ok, _} =
        Secrets.update_secret(ctx.source.id, %{
          "secret_data" => %{"user" => "other", "token" => "new-token"}
        })

      assert {:ok, %HostCredentialBinding{username_field: nil, value_field: "token"}} =
               Management.rebind_reference(
                 ctx.binding.id,
                 %{secret_id: ctx.source.id, username_field: nil},
                 "operator:test"
               )

      assert {:ok, %{"username" => "deploy", "value" => "new-token"}} =
               call(ctx.a, "credential_get", ctx.registry)
    end
  end

  test "two read attempts project their grants and accesses once per request", ctx do
    grant!(ctx.a, ~w(credential_read credential_write))
    {:ok, _} = call(ctx.a, "credential_put", git("alice", "fixture-value"))
    ns = "agent:" <> ctx.a.public_id
    before = Repo.get_by!(AccessAudit.Producer, namespace: ns)
    request = Ecto.UUID.generate()

    for _ <- 1..2 do
      correlation = %{request_id: request, attempt_id: Ecto.UUID.generate()}

      assert {:ok, %{"audit_event_id" => decision_id}} =
               HostCredentials.execute(
                 ctx.a.principal,
                 "credential_get",
                 git_lookup("alice"),
                 correlation
               )

      [access, decision | _] = observations(ctx.a)
      assert decision["event_id"] == decision_id
      assert access["core_event_id"] == decision_id
      assert access["producer_sequence"] == decision["producer_sequence"] + 1
    end

    producer = Repo.get!(AccessAudit.Producer, before.id)
    assert producer.event_count == before.event_count + 4
    assert producer.last_sequence == before.last_sequence + 4
    projection = Repo.get_by!(AccessAudit.Request, namespace: ns, request_id: request)
    assert projection.attempts == 2
    assert projection.core_outcome == "success"
    assert projection.incomplete
    refute projection.contradictory
    assert {:ok, :valid} = Audit.verify_chain()
  end

  test "a failed final signed read rolls back the decision, projection and producer", ctx do
    grant!(ctx.a, ~w(credential_read credential_write))
    assert {:ok, _} = call(ctx.a, "credential_put", git("alice", "fixture-value"))
    head = Audit.get_last_audit_entry()
    prior = observations(ctx.a)
    producers = Repo.all(AccessAudit.Producer)
    projections = Repo.aggregate(AccessAudit.Request, :count)

    Repo.query!("""
    CREATE FUNCTION skip_read_operation() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF NEW.event_type = 'host_credential.read' THEN RETURN NULL; END IF;
      RETURN NEW;
    END $$
    """)

    Repo.query!("""
    CREATE TRIGGER skip_read_operation BEFORE INSERT ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION skip_read_operation()
    """)

    assert {:error, :audit_unavailable} = call(ctx.a, "credential_get", git_lookup("alice"))
    assert Audit.get_last_audit_entry() == head
    assert observations(ctx.a) == prior
    assert Repo.all(AccessAudit.Producer) == producers
    assert Repo.aggregate(AccessAudit.Request, :count) == projections
    assert {:ok, :valid} = Audit.verify_chain()
  end

  test "credential operations record version 2 observations without values", ctx do
    grant!(ctx.a, ~w(credential_read credential_write))
    {:ok, _} = call(ctx.a, "credential_put", git("alice", "canary-value-7f3a"))
    {:ok, _} = call(ctx.a, "credential_get", git_lookup("alice"))

    events = observations(ctx.a)
    ops = events |> Enum.map(& &1["operation"]) |> Enum.uniq() |> Enum.sort()
    assert ops == ["credential_read", "credential_write"]
    assert Enum.all?(events, &(&1["schema_version"] == 2 and is_nil(&1["application_id"])))
    assert Enum.any?(events, &(&1["phase"] == "core_access"))

    refute Repo.all(AuditLog) |> inspect(limit: :infinity) =~ "canary-value-7f3a"
    refute inspect(events, limit: :infinity) =~ "canary-value-7f3a"
  end

  ## Helpers

  defp agent!(public_id) do
    {:ok, cert} = CA.issue_agent_certificate(public_id)
    cert = Repo.update!(Ecto.Changeset.change(cert, entity_id: public_id, entity_type: "agent"))

    agent =
      Repo.insert!(
        Agent.changeset(%Agent{}, %{
          agent_id: public_id,
          name: public_id,
          status: :active,
          certificate_id: cert.id
        })
      )

    {:ok, principal} =
      RuntimePrincipal.resolve_agent_runtime_principal(%{
        agent_id: public_id,
        certificate_id: cert.id
      })

    %{id: agent.id, public_id: public_id, principal: principal}
  end

  # Explicit grants: the collection root and its entries are listed separately
  # because a descendant pattern does not include the collection root.
  defp grant!(agent, operations, patterns \\ nil) do
    patterns =
      patterns ||
        for ns <- ~w(git docker generic),
            suffix <- ["", ".*"],
            do: "host-credentials.#{agent.id}.#{ns}#{suffix}"

    name =
      if operations == ["read"],
        do: "hc-#{agent.id}-read",
        else: "hc-#{agent.id}-#{System.unique_integer([:positive])}"

    {:ok, _} =
      Policies.create_policy(%{
        name: name,
        policy_document: %{
          "version" => "1.0",
          "allowed_secrets" => patterns,
          "allowed_operations" => operations
        },
        entity_bindings: ["agent:" <> agent.id]
      })
  end

  defp deny!(agent, operation) do
    {:ok, _} =
      Policies.create_policy(%{
        name: "hc-deny-#{System.unique_integer([:positive])}",
        deny_policy: true,
        policy_document: %{
          "version" => "1.0",
          "allowed_secrets" => ["host-credentials.**"],
          "allowed_operations" => [operation]
        },
        entity_bindings: ["agent:" <> agent.id]
      })
  end

  defp revoke_all!(agent) do
    Repo.delete_all(from(p in Policy, where: ^("agent:" <> agent.id) in p.entity_bindings))
  end

  defp call(agent, action, params) do
    correlation = %{request_id: Ecto.UUID.generate(), attempt_id: Ecto.UUID.generate()}
    HostCredentials.execute(agent.principal, action, params, correlation)
  end

  defp observations(agent) do
    Repo.all(
      from(o in AccessAudit.Observation,
        where: o.namespace == ^("agent:" <> agent.public_id),
        order_by: [desc: o.received_at, desc: o.producer_sequence],
        select: o.envelope
      )
    )
  end

  defp known(id, binding, source),
    do: %{"entry_id" => id, "binding_revision" => binding, "source_revision" => source}

  defp git_reference!(ctx, account) do
    attrs =
      Map.merge(git_lookup(account), %{
        "secret_id" => ctx.source.id,
        "username_field" => "user",
        "value_field" => "token"
      })

    {:ok, binding} = Management.bind_reference(ctx.a.id, attrs, "operator:test")
    binding
  end

  defp git(account, value), do: Map.put(git_lookup(account), "value", value)

  defp git_lookup(account) do
    %{
      "namespace" => "git",
      "service" => "https",
      "authority" => "example.com",
      "context" => "",
      "account" => account
    }
  end

  defp generic(service, account, value),
    do: Map.put(generic_lookup(service, account), "value", value)

  defp generic_lookup(service, account),
    do: %{"namespace" => "generic", "service" => service, "account" => account}

  defp await_state(expected, attempts \\ 500)
  defp await_state(_, 0), do: flunk("Vault did not reach expected state")

  defp await_state(expected, attempts) do
    if SealState.status().state == expected do
      :ok
    else
      Process.sleep(10)
      await_state(expected, attempts - 1)
    end
  end

  defp await_vault(attempts \\ 500)
  defp await_vault(0), do: flunk("Vault did not load")

  defp await_vault(attempts) do
    if SealState.status().state == :not_initialized do
      :ok
    else
      Process.sleep(10)
      await_vault(attempts - 1)
    end
  end
end
