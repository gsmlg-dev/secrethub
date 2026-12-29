defmodule SecretHub.Web.PolicyEditorLiveTest do
  use SecretHub.Web.ConnCase, async: false

  import Phoenix.LiveViewTest

  alias SecretHub.Core.{
    Agents,
    Apps,
    AuthorizationVersions,
    Policies,
    PolicyTemplates,
    Repo,
    RuntimeAuthorization
  }

  setup %{conn: conn} do
    ensure_current_audit_partition!()
    {:ok, conn: init_test_session(conn, %{admin_id: "test-admin"})}
  end

  test "adds an allowed secret pattern from the input control", %{conn: conn} do
    {:ok, view, _html} = live(conn, "/admin/policies/new")

    view
    |> element("button[phx-value-tab='secrets']", "Allowed Secrets")
    |> render_click()

    html =
      view
      |> form("#secret-pattern-form", %{"pattern" => "prod.db.*"})
      |> render_submit()

    assert html =~ "prod.db.*"
    assert html =~ "&quot;allowed_secrets&quot;: ["
    refute html =~ "No patterns added yet"
  end

  test "a template starts unconfirmed and grants access to the selected Agent alone", %{
    conn: conn
  } do
    a = register_agent()
    b = register_agent()
    name = unique_name()
    {:ok, view, _html} = live(conn, "/admin/policies/new?template=dev_environment")
    refute has_element?(view, "input[value='write']")
    refute has_element?(view, "input[value='rotate']")

    assert submit(view, %{"name" => name}) =~ "Choose a valid scope"
    assert {:error, _} = Policies.get_policy_by_name(name)

    view |> element("button[phx-value-tab='entities']") |> render_click()
    assert has_element?(view, "input[name='entity_bindings[]'][value='#{a}']")

    view |> submit(%{"name" => name, "entity_bindings" => [a]})
    assert_redirect(view, "/admin/policies")
    {:ok, policy} = Policies.get_policy_by_name(name)
    assert policy.entity_bindings == [a]
    refute policy.bindings_detached
    assert :ok == authorize(a, "dev.example")
    assert {:error, :permission_denied} == authorize(b, "dev.example")
  end

  test "an application grant does not authorize its Agent or a sibling application", %{conn: conn} do
    "agent:" <> id = agent = register_agent()
    {:ok, %{app: app}} = Apps.register_app(%{name: unique_name(), agent_id: id})
    {:ok, %{app: sibling}} = Apps.register_app(%{name: unique_name(), agent_id: id})
    subject = "application:" <> app.id
    name = unique_name()
    {:ok, view, _} = live(conn, "/admin/policies/new?template=dev_environment")

    submit(view, %{"name" => name, "entity_bindings" => [subject]})
    assert_redirect(view, "/admin/policies")
    assert {:ok, %{entity_bindings: [^subject]}} = Policies.get_policy_by_name(name)
    assert :ok = authorize(subject, "dev.example")
    assert {:error, :permission_denied} = authorize(agent, "dev.example")
    assert {:error, :permission_denied} = authorize("application:" <> sibling.id, "dev.example")
    assert {:error, :application_in_use} = Apps.delete_app(app.id)
  end

  test "removal requires explicit detachment and rebind never implies global", %{conn: conn} do
    a = register_agent()
    b = register_agent()
    policy = create_policy(a)
    url = "/admin/policies/#{policy.id}/edit"
    {:ok, view, _} = live(conn, url)

    view |> element("button[phx-value-tab='entities']") |> render_click()
    assert has_element?(view, "input[value='#{a}'][checked]")
    refute has_element?(view, "input[name='empty_scope']")
    fields = %{"entity_bindings" => []}
    view |> form("#policy-form", fields) |> render_change()
    assert has_element?(view, "input[name='empty_scope'][value='detached']")
    refute has_element?(view, "input[name='empty_scope'][value='global']")

    assert submit(view, %{}) =~ "Choose a valid scope"
    assert authorize(a, "dev.example") == :ok
    submit(view, %{"empty_scope" => "detached"})
    assert_redirect(view, "/admin/policies")
    assert {:ok, %{bindings_detached: true, entity_bindings: []}} = Policies.get_policy(policy.id)
    assert {:error, :permission_denied} == authorize(a, "dev.example")

    {:ok, rebind, _} = live(conn, url)
    submit(rebind, %{"entity_bindings" => [b]})
    assert_redirect(rebind, "/admin/policies")
    assert {:error, :permission_denied} == authorize(a, "dev.example")
    assert :ok == authorize(b, "dev.example")
  end

  test "global requires explicit confirmation and is flagged in the inventory", %{conn: conn} do
    name = unique_name()
    {:ok, view, _} = live(conn, "/admin/policies/new?template=read_only")
    submit(view, %{"name" => name, "empty_scope" => "global"})
    assert_redirect(view, "/admin/policies")

    {:ok, policy} = Policies.get_policy_by_name(name)
    assert policy.entity_bindings == []
    refute policy.bindings_detached
    {:ok, list, _} = live(conn, "/admin/policies")
    assert has_element?(list, "#policy-review")
    assert has_element?(list, "#policy-#{policy.id}", "Global")
    assert has_element?(list, "a[href='/admin/policies/#{policy.id}/edit']")
    refute has_element?(list, "[phx-click='bind_entity']")
  end

  test "the UTC controls persist complete windows and incomplete ranges cannot clear a restriction",
       %{conn: conn} do
    a = register_agent()
    name = unique_name()
    {:ok, view, _} = live(conn, "/admin/policies/new?template=dev_environment")
    view |> element("button[phx-value-tab='conditions']") |> render_click()

    fields = %{
      "name" => name,
      "entity_bindings" => [a],
      "start_time" => "12:30",
      "start_date" => "2026-01-01",
      "end_date" => "2026-12-31",
      "days" => ["monday", "tuesday"]
    }

    assert submit(view, fields) =~ "UTC"
    assert {:error, _} = Policies.get_policy_by_name(name)
    submit(view, Map.put(fields, "end_time", "15:00"))
    assert_redirect(view, "/admin/policies")
    {:ok, policy} = Policies.get_policy_by_name(name)

    assert policy.policy_document["conditions"] == %{
             "date_range" => "2026-01-01,2026-12-31",
             "time_of_day" => "12:30-15:00",
             "days_of_week" => ["monday", "tuesday"]
           }
  end

  test "legacy constraints survive until their replacement is confirmed", %{conn: conn} do
    a = register_agent()
    policy = create_policy(a)
    legacy = put_in(policy.policy_document, ["conditions"], %{"ip_ranges" => ["10.1.0.0/16"]})
    {:ok, _} = Policies.update_policy(policy.id, %{policy_document: legacy, max_ttl_seconds: 120})
    {:ok, view, _} = live(conn, "/admin/policies/#{policy.id}/edit")
    assert has_element?(view, "#legacy-review", "ip_ranges")
    assert submit(view, %{}) =~ "Review and confirm"

    assert {:ok, %{policy_document: ^legacy, max_ttl_seconds: 120}} =
             Policies.get_policy(policy.id)

    submit(view, %{"replace_legacy" => "yes"})
    assert_redirect(view, "/admin/policies")
    {:ok, saved} = Policies.get_policy(policy.id)
    assert saved.policy_document["conditions"] == %{}
    assert is_nil(saved.max_ttl_seconds)
  end

  test "neither an editor nor the management list can overwrite a concurrent policy revision",
       %{conn: conn} do
    policy = create_policy(register_agent())
    {:ok, editor, _} = live(conn, "/admin/policies/#{policy.id}/edit")
    {:ok, list, _} = live(conn, "/admin/policies")
    {:ok, _} = Policies.update_policy(policy.id, %{deny_policy: true})

    assert submit(editor, %{"description" => "stale"}) =~ "Policy changed"
    list |> element("#policy-#{policy.id} button[phx-click='delete_policy']") |> render_click()
    assert {:ok, %{deny_policy: true}} = Policies.get_policy(policy.id)
  end

  test "simulator submits a typed subject and checks the whole time window", %{conn: conn} do
    a = register_agent()
    b = register_agent()
    policy = create_policy(a, "business_hours")
    {:ok, view, _} = live(conn, "/admin/policies/#{policy.id}/simulate")

    fields = %{
      "entity_id" => a,
      "operation" => "read",
      "secret_path" => "example",
      "timestamp" => "2026-12-28T10:10"
    }

    assert simulate(view, fields) =~ "Policy allows"
    assert simulate(view, %{fields | "timestamp" => "2026-12-27T10:10"}) =~ "Policy denies"
    assert simulate(view, %{fields | "entity_id" => b}) =~ "Policy denies"

    {:ok, _} = Policies.update_policy(policy.id, %{deny_policy: true})
    assert simulate(view, fields) =~ "Policy changed"
    refute has_element?(view, "#simulation-result")
  end

  defp submit(view, fields), do: view |> form("#policy-form", fields) |> render_submit()
  defp simulate(view, fields), do: view |> form("#simulation", fields) |> render_submit()

  defp unique_name, do: "policy-ui-#{System.unique_integer([:positive])}"

  defp register_agent do
    {:ok, agent} = Agents.register_agent(%{agent_id: unique_name(), name: "Policy test"})
    "agent:" <> agent.id
  end

  defp create_policy(subject, template \\ "dev_environment") do
    {:ok, attrs} =
      PolicyTemplates.create_from_template(template, %{
        name: unique_name(),
        entity_bindings: [subject]
      })

    {:ok, policy} = Policies.create_runtime_policy(attrs, scope: :bound)
    policy
  end

  defp authorize(subject, path) do
    AuthorizationVersions.lock_global()
    RuntimeAuthorization.authorize_subject(subject, path, "read")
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
