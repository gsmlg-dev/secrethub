defmodule SecretHub.Web.AdminSidebarLiveTest do
  use SecretHub.Web.ConnCase, async: true

  import Phoenix.LiveViewTest

  alias SecretHub.Web.AdminSidebarLive

  test "the dashboard link keeps its name when the sidebar hides the wordmark", %{conn: conn} do
    {:ok, view, _html} = live_isolated(conn, AdminSidebarLive)
    brand = ".admin-sidebar-brand a[href='/admin/dashboard'][aria-label='SecretHub']"

    assert has_element?(
             view,
             "#{brand} svg[data-icon='brand:secrethub']:not(.admin-sidebar-label)"
           )

    assert has_element?(
             view,
             "#{brand} svg.admin-sidebar-label[data-icon='brand:secrethub-wordmark']"
           )
  end

  test "menu links and both sidebar controls render original icons", %{conn: conn} do
    {:ok, view, html} = live_isolated(conn, AdminSidebarLive)

    for {label, icon} <- [
          {"Secrets", "ui:key"},
          {"Rotators", "ui:key-rotate"},
          {"OpenVPN", "ui:vpn"},
          {"Agents", "brand:secrethub-agent"},
          {"Pending Agents", "ui:server-add"},
          {"CSR Management", "ui:file-edit"}
        ] do
      assert has_element?(
               view,
               "a[aria-label='#{label}'] svg[data-icon='#{icon}'][aria-hidden=true]"
             )
    end

    assert has_element?(view, "#admin-sidebar-toggle svg[data-icon='ui:chevron-left']")
    assert has_element?(view, "#admin-sidebar-toggle svg[data-icon='ui:chevron-right']")
    refute html =~ "data-icon-missing"
    refute html =~ "data-icon-provider"
  end

  test "attaches independent tooltips to the native navigation links", %{conn: conn} do
    {:ok, view, _html} = live_isolated(conn, AdminSidebarLive)

    for {path, id, label} <- [
          {"/admin/dashboard", "sidebar-menu-dashboard-tooltip", "Dashboard"},
          {"/admin/secrets", "sidebar-menu-secrets-tooltip", "Secrets"}
        ] do
      assert has_element?(
               view,
               "a[href='#{path}'][aria-label='#{label}'][aria-describedby='#{id}'][interestfor='#{id}'][data-phx-link='redirect'][style='anchor-name: --anchor-#{id}']"
             )

      assert has_element?(view, "span[id='#{id}'][popover='hint'][role='tooltip']", label)
    end

    refute has_element?(view, "a [role='tooltip']")
  end

  test "selects the initial active link from the session", %{conn: conn} do
    {:ok, view, _html} =
      live_isolated(conn, AdminSidebarLive, session: %{"active_nav" => "secrets"})

    assert has_element?(view, "a[href='/admin/secrets'][aria-current='page']")
    assert has_element?(view, "a[href='/admin/secrets'][class~='active']")
    refute has_element?(view, "a[href='/admin/dashboard'][aria-current='page']")
  end

  test "updates the active link while preserving navigation destinations", %{conn: conn} do
    {:ok, view, _html} = live_isolated(conn, AdminSidebarLive)

    assert has_element?(view, "a[href='/admin/dashboard'][aria-current='page']")

    render_hook(view, "set_active_nav", %{"active_nav" => "secrets"})

    assert has_element?(view, "a[href='/admin/secrets'][aria-current='page']")
    assert has_element?(view, "a[href='/admin/secrets'][class~='active']")
    assert has_element?(view, "a[href='/admin/dashboard']")
    refute has_element?(view, "a[href='/admin/dashboard'][aria-current='page']")
    refute has_element?(view, "a[href='/admin/dashboard'][class~='active']")
  end

  test "ignores unknown active links and malformed payloads", %{conn: conn} do
    {:ok, view, _html} =
      live_isolated(conn, AdminSidebarLive, session: %{"active_nav" => "secrets"})

    for payload <- [
          %{"active_nav" => "unknown"},
          %{"active_nav" => nil},
          %{"active_nav" => ["dashboard"]},
          %{}
        ] do
      render_hook(view, "set_active_nav", payload)

      assert has_element?(view, "a[href='/admin/secrets'][aria-current='page']")
      assert has_element?(view, "a[href='/admin/secrets'][class~='active']")
      refute has_element?(view, "a[href='/admin/dashboard'][aria-current='page']")
    end
  end
end
