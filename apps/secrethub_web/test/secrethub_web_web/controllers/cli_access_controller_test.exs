defmodule SecretHub.Web.CliAccessControllerTest do
  use SecretHub.Web.ConnCase, async: false

  alias SecretHub.Core.Auth.{AppRole, CliAccess}
  alias SecretHub.Core.Operator.CLI
  alias SecretHub.Core.{Policies, Repo, Secrets}
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Web.MachineEndpoint

  @rate_limiter_table :rate_limiter_table

  setup do
    ensure_current_audit_partition!()

    cleanup_rate_limit_scope(:auth)
    cleanup_rate_limit_scope(:cli_access_poll)

    on_exit(fn ->
      cleanup_rate_limit_scope(:auth)
      cleanup_rate_limit_scope(:cli_access_poll)
    end)

    :ok
  end

  test "creates a CLI access request and polls pending status", %{conn: conn} do
    conn =
      post(conn, "/v1/auth/cli-access", %{
        "client_name" => "gao-laptop",
        "cli_version" => "0.1.0"
      })

    body = json_response(conn, 201)

    assert %{
             "request_id" => request_id,
             "user_code" => user_code,
             "status" => "pending",
             "interval" => interval
           } = body

    assert user_code =~ ~r/^[A-Z2-7]{6}$/
    assert interval > 0

    poll_conn = get(build_conn(), "/v1/auth/cli-access/#{request_id}")
    assert %{"status" => "pending"} = json_response(poll_conn, 202)
  end

  test "pending CLI access polling does not hit the AppRole login rate limit", %{conn: conn} do
    conn =
      post(conn, "/v1/auth/cli-access", %{
        "client_name" => "polling-client",
        "cli_version" => "0.1.0"
      })

    %{"request_id" => request_id} = json_response(conn, 201)

    statuses =
      Enum.map(1..10, fn _index ->
        build_conn()
        |> get("/v1/auth/cli-access/#{request_id}")
        |> Map.fetch!(:status)
      end)

    assert statuses == List.duplicate(202, 10)
  end

  test "poll returns the approved AppRole token", %{conn: conn} do
    {:ok, role} =
      AppRole.create_role("cli-access-api-role",
        policies: ["secret-read"],
        secret_id_num_uses: 0
      )

    {:ok, request} = CliAccess.create_request(%{}, "127.0.0.1")
    {:ok, _approved} = CliAccess.approve_request(request.id, role.role_id, "admin")

    conn = get(conn, "/v1/auth/cli-access/#{request.request_id}")
    body = json_response(conn, 200)

    assert %{
             "auth" => %{
               "client_token" => token,
               "lease_duration" => lease_duration,
               "policies" => ["secret-read"]
             },
             "token" => token,
             "token_type" => "approle",
             "role_name" => "cli-access-api-role"
           } = body

    assert lease_duration == AppRole.token_ttl_seconds()
    assert {:ok, payload} = AppRole.verify_token(token)
    assert payload.role_id == role.role_id
  end

  describe "mobile grants through the public machine routes" do
    setup do
      start_supervised!(SealState)
      wait_for_vault(100)
      {:ok, shares} = SealState.initialize(3, 2)
      Enum.each(Enum.take(shares, 2), &SealState.unseal/1)

      {:ok, policy} =
        Policies.create_policy(%{
          name: "machine-read",
          policy_document: %{
            "version" => "1.0",
            "allowed_operations" => ["read"],
            "allowed_secrets" => [
              "secret/data/lab/*",
              "secret/metadata/lab",
              "secret/metadata/lab/*"
            ]
          }
        })

      {:ok, deny} =
        Policies.create_policy(%{
          name: "machine-deny",
          deny_policy: true,
          policy_document: %{
            "version" => "1.0",
            "allowed_secrets" => ["secret/data/lab/denied", "secret/metadata/lab/denied"]
          }
        })

      {:ok, _} = AppRole.create_role("machine-role", policies: [policy.name, deny.name])

      for path <- ["lab.readable", "lab.denied"] do
        {:ok, _} =
          Secrets.create_secret(%{
            "name" => String.replace(path, ".", "-"),
            "secret_path" => path,
            "secret_data" => %{"value" => "temporary"}
          })
      end

      body =
        build_conn()
        |> put_req_header("x-forwarded-for", "198.51.100.74")
        |> dispatch(MachineEndpoint, :post, "/v1/auth/cli-access", %{"client_name" => "laptop"})
        |> json_response(201)

      assert {:ok, [request]} = CLI.list("requests", nil, 20)
      assert request.id != body["request_id"]
      assert ["Verification code", body["user_code"]] in request.facts
      refute ["Source IP", "198.51.100.74"] in request.facts
      assert {:ok, [role]} = CLI.list("roles", nil, 20)

      assert {:ok, :ok} =
               Repo.transaction(fn ->
                 CLI.apply_action("cli.approve", request.id, role.id, "phone")
               end)

      poll = "/v1/auth/cli-access/" <> body["request_id"]

      token =
        dispatch(build_conn(), MachineEndpoint, :get, poll)
        |> json_response(200)
        |> Map.fetch!("token")

      assert dispatch(build_conn(), MachineEndpoint, :get, poll).status == 410
      %{token: token, request: request, policy: policy}
    end

    test "only approved secret paths and operations survive, and revocation covers renewals",
         ctx do
      renewed =
        machine(ctx.token, :post, "/v1/auth/approle/renew")
        |> json_response(200)
        |> Map.fetch!("token")

      assert %{"data" => %{"value" => "temporary"}} =
               machine(renewed, :get, "/v1/secret/data/lab/readable") |> json_response(200)

      assert %{"keys" => ["readable"]} =
               machine(renewed, :get, "/v1/secret/metadata/lab?list=true") |> json_response(200)

      for {method, path} <- [
            {:get, "/v1/secret/data/lab/denied"},
            {:get, "/v1/secret/data/lab.denied"},
            {:get, "/v1/secret/metadata/lab.denied"},
            {:delete, "/v1/secret/data/lab/readable"},
            {:post, "/v1/secret/data/lab/readable"},
            {:get, "/v1/sys/leases"},
            {:get, "/v1/apps"},
            {:get, "/v1/pki/certificates"},
            {:post, "/v1/secrets/dynamic/test"}
          ] do
        assert machine(renewed, method, path).status == 403
      end

      assert {:ok, :ok} =
               Repo.transaction(fn ->
                 CLI.apply_action("cli.revoke", ctx.request.id, nil, "phone")
               end)

      for token <- [ctx.token, renewed] do
        assert machine(token, :get, "/v1/secret/data/lab/readable").status == 401
        assert machine(token, :post, "/v1/auth/approle/renew").status == 403
      end
    end

    test "an expanded policy fails before the HTTP evaluator can read it", ctx do
      doc = Map.put(ctx.policy.policy_document, "allowed_secrets", ["*"])
      assert {:ok, _} = Policies.update_policy(ctx.policy.id, %{policy_document: doc})
      assert machine(ctx.token, :get, "/v1/secret/data/lab/denied").status == 401
      assert machine(ctx.token, :get, "/v1/secret/data/lab/readable").status == 401
      assert machine(ctx.token, :post, "/v1/auth/approle/renew").status == 401
    end
  end

  defp machine(token, method, path) do
    build_conn()
    |> put_req_header("x-vault-token", token)
    |> dispatch(MachineEndpoint, method, path)
  end

  defp wait_for_vault(0), do: flunk("Vault failed to load")

  defp wait_for_vault(attempts) do
    if SealState.status().state == :loading do
      Process.sleep(5)
      wait_for_vault(attempts - 1)
    end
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

  defp cleanup_rate_limit_scope(scope) do
    case :ets.whereis(@rate_limiter_table) do
      :undefined -> :ok
      _table -> :ets.match_delete(@rate_limiter_table, {{scope, :_}, :_, :_})
    end
  end
end
