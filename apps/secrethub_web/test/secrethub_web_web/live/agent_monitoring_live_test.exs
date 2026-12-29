defmodule SecretHub.Web.AgentMonitoringLiveTest do
  use SecretHub.Web.ConnCase, async: false

  import Phoenix.LiveViewTest

  alias SecretHub.Core.{Agents, Audit, Repo}
  alias SecretHub.Core.Agents.ConnectionManager
  alias SecretHub.Shared.Schemas.Lease

  setup %{conn: conn} do
    conn = init_test_session(conn, %{admin_id: "test-admin"})

    {:ok, conn: conn}
  end

  test "remove agent action deletes the selected agent", %{conn: conn} do
    agent_id = "agent-remove-#{System.unique_integer([:positive])}"

    {:ok, agent} =
      Agents.register_agent(%{
        agent_id: agent_id,
        name: "Remove Agent Test",
        auth_method: "approle"
      })

    {:ok, view, html} = live(conn, "/admin/agents/#{agent.agent_id}")

    assert html =~ "Remove Agent Test"
    assert html =~ "Remove Agent"

    html =
      view
      |> element("#remove-agent-action", "Remove Agent")
      |> render_click()

    assert html =~ "Type this exact text to continue"
    assert html =~ "I know this is dangerous"

    html =
      view
      |> form("form[phx-submit='confirm_remove_agent']", %{
        "remove" => %{"confirmation" => "remove"}
      })
      |> render_submit()

    assert html =~ "Confirmation text does not match"
    assert Agents.get_agent(agent.agent_id)

    view
    |> form("form[phx-submit='confirm_remove_agent']", %{
      "remove" => %{"confirmation" => "I know this is dangerous"}
    })
    |> render_submit()

    # The details component sends the removal request to the parent LiveView.
    refute render(view) =~ "Remove Agent Test"
    assert_patch(view, "/admin/agents")
    assert nil == Agents.get_agent(agent.agent_id)
  end

  test "operator sees only this Agent's real activity and revoke persists", %{conn: conn} do
    id = "revoke-" <> Ecto.UUID.generate()

    {:ok, _} =
      Agents.register_agent(%{agent_id: id, name: "Selected Agent", auth_method: "approle"})

    {:ok, other} =
      Agents.register_agent(%{
        agent_id: "other-" <> id,
        name: "Other Agent",
        auth_method: "approle"
      })

    {:ok, _} = Agents.suspend_agent(other.agent_id, "test")
    {:ok, view, html} = live(conn, "/admin/agents/#{id}")
    refute html =~ "Accessed secret: prod.db.postgres.password"
    refute html =~ "Restart Agent"
    refute html =~ "auth.agent_suspended"
    html = view |> element("#revoke-agent-action") |> render_click()
    assert html =~ "auth.agent_revoked"
    refute has_element?(view, "#revoke-agent-action")
    assert Agents.get_agent(id).status == :revoked

    assert [%{agent_id: ^id}] =
             Audit.search_logs(%{agent_id: id, event_type: "auth.agent_revoked"})
  end

  test "the dashboard follows channel registration independently of the stored Agent", %{
    conn: conn
  } do
    unless Process.whereis(ConnectionManager), do: start_supervised!(ConnectionManager)
    id = "dash-" <> Ecto.UUID.generate()
    {:ok, _} = Agents.register_agent(%{agent_id: id, name: "Dashboard agent"})
    {:ok, view, _} = live(conn, "/admin/dashboard")
    refute has_element?(view, "#connected-agents-grid", "Dashboard agent")

    :ok = ConnectionManager.register_connection(id, "serial", self(), %{})
    send(view.pid, :refresh_dashboard)
    assert has_element?(view, "#connected-agents-grid", "Dashboard agent")

    :ok = ConnectionManager.unregister_connection(id)
    send(view.pid, :refresh_dashboard)
    refute has_element?(view, "#connected-agents-grid", "Dashboard agent")
  end

  test "lease dashboard projects only active lease metadata", %{conn: conn} do
    now = DateTime.utc_now() |> DateTime.truncate(:second)

    [active, expired, revoked] =
      for {seconds, revoked?} <- [{600, false}, {-60, false}, {300, true}] do
        Repo.insert!(%Lease{
          agent_id: "lease-dashboard",
          lease_id: Ecto.UUID.generate(),
          secret_id: "fixture",
          issued_at: DateTime.add(now, -120),
          expires_at: DateTime.add(now, seconds),
          ttl_seconds: seconds + 120,
          revoked: revoked?,
          credentials: %{"fixture" => "lease-private-field"},
          engine_type: "postgresql"
        })
      end

    {:ok, _view, html} = live(conn, "/admin/leases/dashboard")
    assert html =~ active.lease_id
    refute html =~ expired.lease_id
    refute html =~ revoked.lease_id
    refute html =~ "lease-private-field"
  end

  test "list disconnect is available only for a registered live channel", %{conn: conn} do
    unless Process.whereis(ConnectionManager), do: start_supervised!(ConnectionManager)
    id = "live-" <> Ecto.UUID.generate()

    {:ok, _} =
      Agents.register_agent(%{agent_id: id, name: "Live channel test", auth_method: "approle"})

    :ok = ConnectionManager.register_connection(id, "serial", self(), %{})
    {:ok, view, _} = live(conn, "/admin/agents")
    button = "button[phx-click=disconnect_agent][phx-value-id='#{id}']"
    assert view |> element(button) |> render_click() =~ "Disconnect requested"
    assert_receive {:secrethub_agent_disconnect, :operator_disconnect}
    :ok = ConnectionManager.unregister_connection(id)
    assert view |> element(button) |> render_click() =~ "No live connection"
    refute has_element?(view, button)
  end
end
