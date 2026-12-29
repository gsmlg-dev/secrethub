defmodule SecretHub.Web.AgentControllerTest do
  use SecretHub.Web.ConnCase, async: false

  alias SecretHub.Core.{Agents, Audit}
  alias SecretHub.Core.Agents.ConnectionManager

  setup do
    unless Process.whereis(ConnectionManager), do: start_supervised!(ConnectionManager)

    {:ok, agent} =
      Agents.register_agent(%{
        agent_id: "admin-agent-" <> Ecto.UUID.generate(),
        name: "Management test",
        auth_method: "approle"
      })

    %{id: agent.agent_id}
  end

  test "disconnect acknowledges the actual channel request without claiming completion", %{id: id} do
    path = "/admin/api/agents/#{id}/disconnect"
    assert %{"error" => "not_connected"} = json_response(management_post(path), 409)

    assert %{"error" => "agent_not_found"} =
             json_response(management_post("/admin/api/agents/missing/disconnect"), 404)

    :ok = ConnectionManager.register_connection(id, "serial", self(), %{})
    assert %{"status" => "requested"} = json_response(management_post(path), 202)
    assert_receive {:secrethub_agent_disconnect, :operator_disconnect}
    assert ConnectionManager.connected?(id)

    assert [%{agent_id: ^id, hash_version: 2}] =
             Audit.search_logs(%{agent_id: id, event_type: "auth.agent_disconnect_requested"})

    assert %{"data" => rows} =
             build_conn() |> get("/admin/api/dashboard/agents") |> json_response(200)

    assert Enum.any?(rows, &(&1["id"] == id))
    assert :ok = ConnectionManager.unregister_connection(id)
    assert %{"error" => "not_connected"} = json_response(management_post(path), 409)
  end

  test "unsupported process and maintenance requests do not report success", %{id: id} do
    for path <- [
          "/admin/api/agents/#{id}/restart",
          "/admin/api/agents/#{id}/reconnect",
          "/admin/api/actions/rotate-leases",
          "/admin/api/actions/cleanup-expired"
        ] do
      assert %{"error" => "unsupported_" <> _} = json_response(management_post(path), 501)
    end
  end

  test "audit rows and exports respect typed filters and reject invalid dates", %{id: id} do
    assert {:ok, _} = Agents.suspend_agent(id)
    assert {:ok, _} = Agents.revoke_agent(id)

    path = "/admin/api/dashboard/audit"
    params = %{"event_type" => "auth.agent_revoked", "agent_id" => id}

    assert %{"data" => [%{"agent_id" => ^id, "event_type" => "auth.agent_revoked"}]} =
             build_conn() |> get(path, params) |> json_response(200)

    csv = management_post("/admin/api/export/audit", params) |> response(200)
    assert csv =~ "auth.agent_revoked"
    refute csv =~ "auth.agent_suspended"

    assert %{"error" => "invalid_audit_filter"} =
             management_post("/admin/api/export/audit", %{"from" => "invalid"})
             |> json_response(400)
  end

  defp management_post(path, params \\ %{}) do
    csrf_conn = get(build_conn(), "/v1/sys/csrf-token")
    csrf_token = json_response(csrf_conn, 200)["csrf_token"]

    csrf_conn
    |> recycle()
    |> put_private(:plug_skip_csrf_protection, false)
    |> put_req_header("x-csrf-token", csrf_token)
    |> post(path, params)
  end
end
