defmodule SecretHub.Core.Auth.CliAccessTest do
  use SecretHub.Core.DataCase, async: false

  alias SecretHub.Core.Auth.{AppRole, CliAccess}
  alias SecretHub.Core.Operator.CLI
  alias SecretHub.Core.{Policies, Repo}
  alias SecretHub.Shared.Schemas.{CliAccessRequest, Role}

  setup do
    ensure_current_audit_partition!()
    :ok
  end

  describe "create_request/2" do
    test "creates a pending request with a 6 character user code" do
      assert {:ok, request} =
               CliAccess.create_request(%{"client_name" => "gao-laptop"}, "203.0.113.15")

      assert request.status == :pending
      assert request.user_code =~ ~r/^[A-Z2-7]{6}$/
      assert request.source_ip == "203.0.113.15"
      assert request.metadata["client_name"] == "gao-laptop"
      assert DateTime.compare(request.expires_at, DateTime.utc_now()) == :gt

      assert [pending] = CliAccess.list_pending()
      assert pending.id == request.id
      assert pending.user_code == request.user_code
    end
  end

  describe "approve_request/3 and poll_request/1" do
    test "approves a pending CLI request with an AppRole and returns a token once" do
      {:ok, role} =
        AppRole.create_role("cli-access-role",
          policies: ["secret-read"],
          secret_id_num_uses: 0
        )

      {:ok, request} = CliAccess.create_request(%{"client_name" => "secrethub-cli"}, "127.0.0.1")

      assert {:pending, pending} = CliAccess.poll_request(request.request_id)
      assert pending.user_code == request.user_code

      assert {:ok, approved} = CliAccess.approve_request(request.id, role.role_id, "admin")
      assert approved.status == :approved
      assert approved.role_id == role.role_id
      assert approved.approved_by == "admin"

      assert {:approved, token_response} = CliAccess.poll_request(request.request_id)
      assert token_response.role_name == "cli-access-role"
      assert token_response.policies == ["secret-read"]
      assert token_response.ttl == AppRole.token_ttl_seconds()
      assert {:ok, payload} = AppRole.verify_token(token_response.token)
      assert payload.role_id == role.role_id
      assert payload.cli_access_request_id == request.id

      assert {:error, :already_consumed} = CliAccess.poll_request(request.request_id)

      delivered = Repo.get!(CliAccessRequest, request.id)
      assert delivered.status == :approved
      assert delivered.consumed_at

      assert [visible] = CliAccess.list_visible()
      assert visible.id == request.id
      assert visible.status == :approved
    end

    test "rejects an unknown or non-AppRole role" do
      {:ok, request} = CliAccess.create_request(%{}, "127.0.0.1")

      assert {:error, :role_not_found} =
               CliAccess.approve_request(request.id, Ecto.UUID.generate(), "admin")
    end

    test "revokes delivered CLI access and rejects its issued token" do
      {:ok, role} =
        AppRole.create_role("cli-access-revoked-role",
          policies: ["secret-read"],
          secret_id_num_uses: 0
        )

      {:ok, request} = CliAccess.create_request(%{"client_name" => "revoke-me"}, "127.0.0.1")
      {:ok, _approved} = CliAccess.approve_request(request.id, role.role_id, "admin")
      {:approved, %{token: token}} = CliAccess.poll_request(request.request_id)

      assert {:ok, _payload} = AppRole.verify_token(token)

      assert {:ok, revoked} = CliAccess.revoke_request(request.id, "admin")
      assert revoked.status == :revoked
      assert revoked.revoked_by == "admin"
      assert revoked.revoked_at

      assert {:error, "CLI access has been revoked"} = AppRole.verify_token(token)
      assert {:error, :revoked} = CliAccess.poll_request(request.request_id)
    end
  end

  describe "mobile CLI approval" do
    setup do
      {:ok, policy} =
        Policies.create_policy(%{
          name: "mobile-test",
          policy_document: %{
            "version" => "1.0",
            "allowed_operations" => ["read"],
            "allowed_secrets" => ["secret/data/lab/*"]
          }
        })

      {:ok, login} = AppRole.create_role("mobile-reader", policies: [policy.name])
      role = Repo.get_by!(Role, role_id: login.role_id)

      {:ok, request} =
        CliAccess.create_request(
          %{"client_name" => "workstation", "password" => "not-public"},
          "192.0.2.1"
        )

      %{policy: policy, role: role, request: request}
    end

    test "management sees only public references and complete effective policy", c do
      assert {:ok, [pending]} = CLI.list("requests", nil, 21)
      assert pending.id == c.request.id
      assert pending.actions == ["cli.approve", "cli.reject"]
      assert ["Verification code", c.request.user_code] in pending.facts
      assert ["Source IP", "192.0.2.1"] in pending.facts
      refute inspect(c.request) =~ c.request.request_id
      refute inspect(c.request) =~ "not-public"
      refute inspect(pending) =~ c.request.request_id
      refute inspect(pending) =~ "not-public"
      assert {:error, :not_found} = CLI.fetch("requests", c.request.request_id, false)
      assert {:error, :not_found} = CLI.fetch("roles", c.role.role_id, false)
      assert {:ok, [choice]} = CLI.list("roles", nil, 21)
      assert choice.id == c.role.id
      assert choice.state == "enabled"
      assert ["Scope", "[\"secret/data/lab/*\"]"] in choice.facts
      assert ["Token TTL", "#{AppRole.token_ttl_seconds()} seconds"] in choice.facts
      refute inspect(choice) =~ c.role.role_id
      refute inspect(choice) =~ c.role.secret_id_hash
      assert {:ok, []} = CLI.list("roles", choice.id, 21)
      assert {:ok, []} = CLI.list("requests", pending.id, 21)
    end

    test "claims at most once, shows the actual claim and revokes the entire renewal chain", c do
      assert :ok = mobile("cli.approve", c.request, c.role.id)

      assert {:ok, %{state: "approved", actions: ["cli.revoke"]}} =
               CLI.fetch("access", c.request.id, false)

      assert {:error, :already_approved} = CliAccess.reject_request(c.request.id, "web")
      assert {:approved, login} = CliAccess.poll_request(c.request.request_id)
      assert {:error, :already_consumed} = CliAccess.poll_request(c.request.request_id)

      assert {:ok, %{state: "claimed", expires_at: nil}} =
               CLI.fetch("access", c.request.id, false)

      assert {:ok, next} = AppRole.renew_token(login.token)

      assert {:ok, %{cli_access_request_id: id, cli_approval_digest: digest}} =
               AppRole.verify_token(next.token)

      assert id == c.request.id
      assert digest == Repo.get!(CliAccessRequest, id).approval_digest
      assert :ok = mobile("cli.revoke", c.request)
      assert {:ok, %{state: "revoked", actions: []}} = CLI.fetch("access", id, false)

      for token <- [login.token, next.token] do
        assert {:error, "CLI access has been revoked"} = AppRole.verify_token(token)
        assert {:error, "CLI access has been revoked"} = AppRole.renew_token(token)
      end
    end

    test "audit failure blocks claim and renewal without consuming the pending grant", c do
      assert :ok = mobile("cli.approve", c.request, c.role.id)
      {:ok, next} = CliAccess.create_request(%{}, "127.0.0.1")
      assert :ok = mobile("cli.approve", next, c.role.id)
      assert {:approved, login} = CliAccess.poll_request(next.request_id)
      old = Application.fetch_env(:secrethub_core, :audit_hmac_key_id)
      Application.put_env(:secrethub_core, :audit_hmac_key_id, "invalid/key/id")

      on_exit(fn ->
        case old do
          {:ok, value} -> Application.put_env(:secrethub_core, :audit_hmac_key_id, value)
          :error -> Application.delete_env(:secrethub_core, :audit_hmac_key_id)
        end
      end)

      assert {:error, :audit_unavailable} = CliAccess.poll_request(c.request.request_id)
      refute Repo.get!(CliAccessRequest, c.request.id).consumed_at
      assert {:error, _} = AppRole.renew_token(login.token)
    end

    test "web or mobile rejection and pre-claim revocation cannot be overwritten", c do
      assert :ok = mobile("cli.reject", c.request)
      assert {:error, :rejected} = CliAccess.approve_request(c.request.id, c.role.role_id, "web")
      assert {:error, :rejected} = CliAccess.poll_request(c.request.request_id)
      {:ok, next} = CliAccess.create_request(%{}, "127.0.0.1")
      assert :ok = mobile("cli.approve", next, c.role.id)
      assert {:ok, _} = CliAccess.revoke_request(next.id, "web")
      assert {:error, :revoked} = CliAccess.poll_request(next.request_id)
      assert {:error, :conflict} = mobile("cli.approve", next, c.role.id)
    end

    test "expiry is projected without changing the row and is enforced at approval and claim",
         c do
      expire(c.request)
      assert {:ok, []} = CLI.list("requests", nil, 21)
      assert {:ok, [%{state: "expired", actions: []}]} = CLI.list("access", nil, 21)
      assert Repo.get!(CliAccessRequest, c.request.id).status == :pending
      assert {:error, :conflict} = mobile("cli.approve", c.request, c.role.id)
      assert {:error, :expired} = CliAccess.reject_request(c.request.id, "web")
      assert {:error, :expired} = CliAccess.poll_request(c.request.request_id)
      {:ok, next} = CliAccess.create_request(%{}, "127.0.0.1")
      assert :ok = mobile("cli.approve", next, c.role.id)
      expire(next)
      assert {:error, :expired} = CliAccess.poll_request(next.request_id)
    end

    test "unresolved, unsupported and disabled roles cannot authorize a mobile claim", c do
      {:ok, _} = AppRole.update_role_policies(c.role.role_id, ["missing"])
      assert {:error, :conflict} = mobile("cli.approve", c.request, c.role.id)
      {:ok, _} = AppRole.update_role_policies(c.role.role_id, [c.policy.id])
      doc = Map.put(c.policy.policy_document, "conditions", %{"unsupported" => "ignored"})
      {:ok, _} = Policies.update_policy(c.policy.id, %{policy_document: doc})
      assert {:ok, %{state: "unavailable"}} = CLI.fetch("roles", c.role.id, false)
      assert {:error, :conflict} = mobile("cli.approve", c.request, c.role.id)
      Repo.update!(change(c.role, enabled: false))
      assert {:ok, []} = CLI.list("roles", nil, 21)
      assert {:error, :not_found} = CLI.fetch("roles", c.role.id, false)
    end

    test "follows the actual metadata policy refs including UUIDs; changed rules block claim",
         c do
      attrs = %{
        metadata: Map.put(c.role.metadata, "policies", [c.policy.id]),
        policies: ["missing"]
      }

      Repo.update!(change(c.role, attrs))
      assert :ok = mobile("cli.approve", c.request, c.role.id)
      doc = Map.put(c.policy.policy_document, "allowed_secrets", ["*"])
      {:ok, _} = Policies.update_policy(c.policy.id, %{policy_document: doc})
      assert {:error, :grant_changed} = CliAccess.poll_request(c.request.request_id)
      refute Repo.get!(CliAccessRequest, c.request.id).consumed_at
      {:ok, _} = Policies.update_policy(c.policy.id, %{policy_document: c.policy.policy_document})
      assert {:error, :grant_changed} = CliAccess.poll_request(c.request.request_id)
    end

    test "policy changes affect existing and renewed tokens even if the change is reverted", c do
      assert :ok = mobile("cli.approve", c.request, c.role.id)
      assert {:approved, login} = CliAccess.poll_request(c.request.request_id)
      assert {:ok, renewed} = AppRole.renew_token(login.token)
      {:ok, _} = Policies.update_policy(c.policy.id, %{deny_policy: true})
      {:ok, _} = Policies.update_policy(c.policy.id, %{deny_policy: false})

      for token <- [login.token, renewed.token] do
        assert {:error, _} = AppRole.verify_token(token)
        assert {:error, _} = AppRole.renew_token(token)
      end

      assert :ok = mobile("cli.revoke", c.request)
    end

    test "disabling a role is terminal for the grant; unrelated key rotation is not", c do
      assert :ok = mobile("cli.approve", c.request, c.role.id)
      assert {:approved, login} = CliAccess.poll_request(c.request.request_id)
      {:ok, _} = AppRole.rotate_secret_id(c.role.role_id)
      assert {:ok, _} = AppRole.verify_token(login.token)
      disabled = Repo.update!(change(c.role, enabled: false))
      assert {:error, _} = AppRole.verify_token(login.token)
      Repo.update!(change(disabled, enabled: true))
      assert {:error, _} = AppRole.verify_token(login.token)
      assert {:error, _} = AppRole.renew_token(login.token)
    end
  end

  defp mobile(action, request, role_ref \\ nil) do
    {:ok, result} =
      Repo.transaction(fn -> CLI.apply_action(action, request.id, role_ref, "test-device") end)

    result
  end

  defp expire(request) do
    Repo.update!(change(request, expires_at: DateTime.add(DateTime.utc_now(:second), -5)))
  end

  defp ensure_current_audit_partition! do
    today = Date.utc_today()
    month = String.pad_leading(to_string(today.month), 2, "0")
    partition_name = "audit_logs_y#{today.year}m#{month}"
    from_date = %Date{today | day: 1}
    to_date = Date.add(from_date, Date.days_in_month(from_date))

    Repo.query!("""
    CREATE TABLE IF NOT EXISTS #{partition_name} PARTITION OF audit_logs
    FOR VALUES FROM ('#{Date.to_iso8601(from_date)}') TO ('#{Date.to_iso8601(to_date)}')
    """)
  end
end
