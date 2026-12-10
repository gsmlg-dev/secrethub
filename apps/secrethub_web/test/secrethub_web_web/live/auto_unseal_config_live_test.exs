defmodule SecretHub.Web.AutoUnsealConfigLiveTest do
  use SecretHub.Web.ConnCase, async: false

  import Phoenix.LiveViewTest

  alias SecretHub.Core.ClusterState
  alias SecretHub.Core.Vault.SealState

  test "reports unavailable services without showing auto-unseal controls", %{conn: conn} do
    {:ok, view, html} = live(conn, "/admin/cluster/auto-unseal")

    assert html =~ "Auto-unseal is unavailable on this node."
    assert html =~ "Cluster node status is unavailable."
    refute has_element?(view, "button[phx-click=trigger_unseal]")
    refute has_element?(view, "button[phx-click=disable_auto_unseal]")
  end

  test "displays cluster node data even while auto-unseal is unavailable", %{conn: conn} do
    start_supervised!(SealState)
    start_supervised!({ClusterState, node_id: "auto-unseal-grid-test-node"})

    {:ok, view, html} = live(conn, "/admin/cluster/auto-unseal")

    assert html =~ "Auto-unseal is unavailable on this node."
    assert has_element?(view, "#auto-unseal-nodes-grid tbody td", "auto-unseal-grid-test-node")

    view |> element("button[phx-click=refresh_now]") |> render_click()
    assert has_element?(view, "#auto-unseal-nodes-grid tbody td", "auto-unseal-grid-test-node")
  end
end
