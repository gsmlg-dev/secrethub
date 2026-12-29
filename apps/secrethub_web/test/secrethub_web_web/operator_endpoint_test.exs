defmodule SecretHub.Web.OperatorEndpointTest do
  use SecretHub.Web.ConnCase, async: false

  alias SecretHub.Core.Audit
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Schemas.AuditLog
  alias SecretHub.Web.{MachineEndpoint, OperatorEndpoint}
  alias SecretHub.Web.Plugs.RateLimiter

  @moduletag :tmp_dir
  @origin "https://operator.example.test"
  @leaf String.duplicate("a", 64)
  @bootstrap "/operator/v1/bootstrap"
  @status "/operator/v1/status"

  setup %{tmp_dir: dir} do
    path = Path.join(dir, "devices.json")
    token = Base.encode16(:crypto.strong_rand_bytes(32), case: :lower)
    device_id = Ecto.UUID.generate()

    config = %{
      origin: @origin,
      proxy_token_hash: :crypto.hash(:sha256, token),
      devices_file: path,
      environment_id: "lab",
      node_ref: "core-1",
      vault_ref: "vault-1"
    }

    device = %{
      "device_id" => device_id,
      "device_version" => 2,
      "leaf_sha256" => @leaf,
      "state" => "active",
      "not_before" => "2020-01-01T00:00:00Z",
      "not_after" => "2099-01-01T00:00:00Z"
    }

    write_devices(path, [device])
    start_supervised!({OperatorEndpoint, server: false, operator: config})
    %{path: path, token: token, device: device}
  end

  test "registered device receives only the read capability, with a server trace and audit",
       ctx do
    conn =
      request(ctx, @bootstrap)
      |> put_req_header("x-request-id", "untrusted-request-id")
      |> put_req_header("origin", @origin)
      |> dispatch_operator()

    assert get_resp_header(conn, "cache-control") == ["no-store"]
    assert get_resp_header(conn, "set-cookie") == []
    assert get_resp_header(conn, "access-control-allow-origin") == []

    assert %{"request_trace_id" => trace, "data" => data, "server_time" => time} =
             json_response(conn, 200)

    assert {:ok, ^trace} = Ecto.UUID.cast(trace)
    assert {:ok, _, 0} = DateTime.from_iso8601(time)

    assert data == %{
             "environment_id" => "lab",
             "protocol_min" => 1,
             "protocol_max" => 1,
             "device_id" => ctx.device["device_id"],
             "device_version" => 2,
             "capabilities" => ["status.read"],
             "features" => ["status"],
             "server_time" => time
           }

    entry = Audit.get_last_audit_entry()
    assert entry.event_type == "operator.bootstrap"
    assert entry.actor_id == data["device_id"]
    assert entry.hash_version == 2
    assert entry.event_data == %{"request_trace_id" => trace}
    assert {:ok, :valid} = Audit.verify_chain()

    for attrs <- [
          %{hash_version: 1},
          %{event_data: %{"request_trace_id" => Ecto.UUID.generate()}},
          %{event_data: %{"request_trace_id" => trace, "leaf" => @leaf}}
        ] do
      refute AuditLog.changeset(entry, attrs).valid?
    end
  end

  test "status explicitly projects current SealState without shares or configuration", ctx do
    start_supervised!(SealState)
    await_loaded(200)
    assert {:ok, [first | _]} = SealState.initialize(3, 2)
    assert {:ok, _} = SealState.unseal(first)

    conn = dispatch_operator(request(ctx, @status))
    %{"server_time" => time, "data" => data} = json_response(conn, 200)

    assert data == %{
             "environment_id" => "lab",
             "node_ref" => "core-1",
             "vault_ref" => "vault-1",
             "state" => "sealed",
             "sealed" => true,
             "initialized" => true,
             "total_shares" => 3,
             "threshold" => 2,
             "progress" => 1,
             "recovery_required" => false,
             "server_time" => time
           }

    opted =
      request(ctx, @status) |> put_req_header("x-secrethub-status", "2") |> dispatch_operator()

    legacy = json_response(opted, 200)["data"]
    assert Map.delete(legacy, "server_time") == Map.delete(data, "server_time")
    assert Audit.get_last_audit_entry().event_type == "operator.status"
  end

  test "unknown and revoked devices are denied on every request", ctx do
    assert dispatch_operator(request(ctx, @bootstrap)).status == 200
    write_devices(ctx.path, [Map.put(ctx.device, "state", "revoked")])
    assert_forbidden(request(ctx, @bootstrap))
    write_devices(ctx.path, [])
    assert_forbidden(request(ctx, @status))
  end

  test "expired or premature enrollment never reaches the status projection", ctx do
    write_devices(ctx.path, [Map.put(ctx.device, "not_after", "2020-01-02T00:00:00Z")])
    assert_forbidden(request(ctx, @bootstrap))
    write_devices(ctx.path, [Map.put(ctx.device, "not_before", "2098-01-01T00:00:00Z")])
    assert_forbidden(request(ctx, @status))
  end

  test "bad origin, nonlocal TCP peer and forged headers do not identify devices", ctx do
    conn = request(ctx, @bootstrap)

    for bad <- [
          Map.put(conn, :remote_ip, {10, 0, 0, 1}),
          put_req_header(conn, "origin", "https://other.example.test"),
          delete_req_header(conn, "x-sh-verified-leaf"),
          delete_req_header(conn, "x-sh-operator-proxy"),
          put_req_header(conn, "x-sh-operator-proxy", String.duplicate("0", 64)),
          put_req_header(conn, "x-sh-verified-leaf", String.upcase(@leaf)),
          put_req_header(conn, "x-sh-verified-leaf", String.duplicate("b", 64)),
          %{conn | req_headers: [{"x-sh-verified-leaf", @leaf} | conn.req_headers]},
          %{conn | req_headers: [{"x-sh-operator-proxy", ctx.token} | conn.req_headers]},
          %{conn | req_headers: [{"origin", @origin}, {"origin", @origin} | conn.req_headers]}
        ] do
      bad
      |> put_req_header("x-forwarded-for", "127.0.0.1")
      |> put_req_header("x-ssl-client-verify", "SUCCESS")
      |> put_req_header("x-vault-token", "ignored")
      |> assert_forbidden()
    end
  end

  test "invalid registry fails closed and never uses the previous contents", ctx do
    assert dispatch_operator(request(ctx, @bootstrap)).status == 200

    for duplicate <- [
          Map.put(ctx.device, "leaf_sha256", String.duplicate("b", 64)),
          Map.put(ctx.device, "device_id", "other")
        ] do
      write_devices(ctx.path, [ctx.device, duplicate])
      assert_unavailable(ctx)
    end

    for bytes <- [
          Jason.encode!(%{environment_id: "other", devices: [ctx.device]}),
          Jason.encode!(%{environment_id: "lab", devices: [Map.put(ctx.device, "extra", 1)]}),
          ~s({"environment_id":"other","environment_id":"lab","devices":[]}),
          String.duplicate("x", 65_537)
        ] do
      File.write!(ctx.path, bytes)
      assert_unavailable(ctx)
    end

    File.rm!(ctx.path)
    assert_unavailable(ctx)
  end

  test "no methods, browser routes, unrelated resources or aliases are accepted", ctx do
    for {header, value} <- [{"content-length", "12"}, {"transfer-encoding", "chunked"}] do
      conn = request(ctx, @bootstrap) |> put_req_header(header, value)
      assert dispatch_operator(conn).status == 404
    end

    for method <- [:post, :put, :patch, :delete, :options, :head] do
      assert dispatch_operator(request(ctx, @bootstrap, method)).status == 404
    end

    for path <- [
          "/admin",
          "/vault/unseal",
          "/v1/sys/unseal",
          "/v1/sys/seal-status",
          "/live/websocket",
          "/agent/socket/websocket",
          "/human/ui",
          "/operator/v1/decisions",
          "/operator/v1/status/",
          "/operator/v1/status?device_id=other"
        ] do
      assert dispatch_operator(request(ctx, path)).status == 404
    end

    for path <- [@status, @bootstrap] do
      assert dispatch(build_conn(), MachineEndpoint, :get, path, %{}).status == 404
      assert Phoenix.Router.route_info(SecretHub.Web.Router, "GET", path, "localhost") == :error
    end
  end

  test "the quota follows the registered device even with changing forwarding headers", ctx do
    for _ <- 1..60 do
      assert :ok =
               RateLimiter.check_identity(ctx.device["device_id"],
                 scope: :operator_read,
                 max_requests: 60,
                 window_ms: 60_000
               )
    end

    conn =
      request(ctx, @bootstrap)
      |> put_req_header("x-forwarded-for", "192.0.2.1")
      |> dispatch_operator()

    assert %{"error" => %{"code" => "rate_limited", "retryable" => true}} =
             json_response(conn, 429)

    assert [_] = get_resp_header(conn, "retry-after")
  end

  test "a failed audit cannot produce a successful read", ctx do
    old = Application.fetch_env(:secrethub_core, :audit_hmac_key_id)
    Application.put_env(:secrethub_core, :audit_hmac_key_id, "invalid key id")

    on_exit(fn ->
      case old do
        {:ok, value} -> Application.put_env(:secrethub_core, :audit_hmac_key_id, value)
        :error -> Application.delete_env(:secrethub_core, :audit_hmac_key_id)
      end
    end)

    conn = dispatch_operator(request(ctx, @bootstrap))
    assert %{"error" => %{"code" => "audit_unavailable"}} = json_response(conn, 503)
  end

  defp request(ctx, path, method \\ :get) do
    Plug.Test.conn(method, path)
    |> Map.put(:remote_ip, {127, 0, 0, 1})
    |> put_req_header("x-sh-operator-proxy", ctx.token)
    |> put_req_header("x-sh-verified-leaf", @leaf)
  end

  defp dispatch_operator(conn), do: OperatorEndpoint.call(conn, OperatorEndpoint.init([]))

  defp assert_forbidden(conn) do
    response = dispatch_operator(conn)
    assert %{"error" => %{"code" => "forbidden"}} = json_response(response, 403)
    assert get_resp_header(response, "cache-control") == ["no-store"]
  end

  defp assert_unavailable(ctx) do
    conn = dispatch_operator(request(ctx, @bootstrap))
    assert %{"error" => %{"code" => "core_unavailable"}} = json_response(conn, 503)
    refute conn.resp_body =~ ctx.path
  end

  defp write_devices(path, devices) do
    File.write!(path, Jason.encode!(%{environment_id: "lab", devices: devices}))
  end

  defp await_loaded(0), do: flunk("Vault state did not finish loading")

  defp await_loaded(attempts) do
    if SealState.status().state == :loading do
      Process.sleep(5)
      await_loaded(attempts - 1)
    end
  end
end
