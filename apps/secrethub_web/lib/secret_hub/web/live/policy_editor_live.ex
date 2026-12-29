defmodule SecretHub.Web.PolicyEditorLive do
  @moduledoc """
  Runtime policy editor. Empty scopes require an explicit decision. The
  original revision and available empty scope belong to the server.
  """
  use SecretHub.Web, :live_view

  alias SecretHub.Core.{Policies, PolicyEvaluator, PolicyTemplates}
  alias SecretHub.Web.PolicyForm

  @tabs [
    {"basic", "Basic Info"},
    {"secrets", "Allowed Secrets"},
    {"operations", "Operations"},
    {"conditions", "Conditions"},
    {"entities", "Entity Bindings"}
  ]
  @days ~w(monday tuesday wednesday thursday friday saturday sunday)

  @impl true
  def mount(_params, _session, socket) do
    {:ok, assign(socket, tabs: @tabs, days: @days)}
  end

  @impl true
  def handle_params(%{"id" => id}, _url, socket) do
    case PolicyForm.get_policy(id) do
      {:ok, policy} ->
        errors = PolicyEvaluator.runtime_errors(policy.policy_document, policy.max_ttl_seconds)

        socket =
          socket
          |> assign(policy: policy, page_title: "Edit Policy", review: errors)
          |> load_form(policy.policy_document, policy.description)

        {:noreply, socket}

      _ ->
        {:noreply,
         socket |> put_flash(:error, "Policy not found") |> redirect(to: "/admin/policies")}
    end
  end

  def handle_params(%{"template" => name}, _url, socket) do
    case PolicyTemplates.get_template(name) do
      nil ->
        socket =
          socket
          |> put_flash(:error, "This template is unavailable. Select a current template.")
          |> redirect(to: "/admin/policies/templates")

        {:noreply, socket}

      template ->
        new_policy(socket, template.policy_document, template.description)
    end
  end

  def handle_params(_params, _url, socket) do
    new_policy(socket, %{"allowed_operations" => ["read"]}, "")
  end

  defp new_policy(socket, document, description) do
    socket =
      socket
      |> assign(policy: nil, page_title: "Create Policy", review: [])
      |> load_form(document, description)

    {:noreply, socket}
  end

  defp load_form(socket, doc, description) do
    policy = socket.assigns.policy
    bindings = (policy && policy.entity_bindings) || []
    ops = PolicyForm.operations(strings(doc["allowed_operations"]))
    patterns = strings(doc["allowed_secrets"])
    conditions = if is_map(doc["conditions"]), do: doc["conditions"], else: %{}
    [from_time, until_time] = range_parts(conditions["time_of_day"], "-")
    [from_date, until_date] = range_parts(conditions["date_range"], ",")

    fields = %{
      "name" => (policy && policy.name) || "",
      "description" => description || "",
      "deny_policy" => if(policy && policy.deny_policy, do: "true", else: "false"),
      "entity_bindings" => bindings,
      "allowed_operations" => Enum.filter(ops, &(&1 in strings(doc["allowed_operations"]))),
      "days" => strings(conditions["days_of_week"]) |> Enum.filter(&(&1 in @days)),
      "start_time" => from_time,
      "end_time" => until_time,
      "start_date" => from_date,
      "end_date" => until_date
    }

    assign(socket,
      active_tab: "basic",
      errors: [],
      fields: fields,
      patterns: patterns,
      operations: ops,
      subjects: PolicyForm.subjects(bindings),
      empty_scope: empty_scope(policy)
    )
  end

  defp empty_scope(nil), do: :global
  defp empty_scope(%{bindings_detached: false, entity_bindings: []}), do: :global
  defp empty_scope(_), do: :detached

  defp strings(values) when is_list(values), do: Enum.filter(values, &is_binary/1)
  defp strings(_), do: []

  defp range_parts(value, separator) when is_binary(value) do
    case String.split(value, separator) do
      [first, last] -> [first, last]
      _ -> ["", ""]
    end
  end

  defp range_parts(_, _), do: ["", ""]

  @impl true
  def handle_event("switch_tab", %{"tab" => tab}, socket) do
    {:noreply, assign(socket, :active_tab, tab)}
  end

  def handle_event("add_secret_pattern", %{"pattern" => value}, socket) when is_binary(value) do
    pattern = String.trim(value)

    if PolicyEvaluator.valid_runtime_pattern?(pattern) and byte_size(pattern) <= 512 do
      patterns = Enum.uniq(socket.assigns.patterns ++ [pattern])
      {:noreply, assign(socket, patterns: patterns, errors: [])}
    else
      {:noreply,
       assign(socket, errors: ["Use a dot-delimited resource pattern with up to 512 bytes."])}
    end
  end

  def handle_event("remove_secret_pattern", %{"pattern" => value}, socket) do
    {:noreply, assign(socket, patterns: List.delete(socket.assigns.patterns, value))}
  end

  def handle_event("preview", fields, socket) do
    {:noreply, assign(socket, fields: fields, errors: [])}
  end

  def handle_event("save_policy", fields, socket) do
    socket = assign(socket, :fields, fields)
    assigns = socket.assigns

    with :ok <- reviewed?(assigns.review, fields),
         {:ok, scope} <- selected_scope(assigns),
         {:ok, _} <- save(assigns.policy, attributes(fields, assigns.patterns), scope) do
      {:noreply, socket |> put_flash(:info, "Policy saved") |> redirect(to: "/admin/policies")}
    else
      {:error, :review_required} ->
        {:noreply, assign(socket, errors: ["Review and confirm the replacement document."])}

      {:error, reason} ->
        {:noreply, assign(socket, errors: PolicyForm.errors(reason))}
    end
  end

  defp reviewed?([], _fields), do: :ok
  defp reviewed?(_, %{"replace_legacy" => "yes"}), do: :ok
  defp reviewed?(_, _), do: {:error, :review_required}

  defp selected_scope(%{fields: fields, empty_scope: empty, subjects: subjects}) do
    bindings = Map.get(fields, "entity_bindings", [])
    options = Map.new(subjects)

    cond do
      bindings == [] and fields["empty_scope"] == Atom.to_string(empty) -> {:ok, empty}
      fields["empty_scope"] != nil or bindings == [] -> {:error, :invalid_scope}
      is_list(bindings) and Enum.all?(bindings, &Map.has_key?(options, &1)) -> {:ok, :bound}
      true -> {:error, :missing_subject}
    end
  end

  defp save(nil, attrs, scope), do: Policies.create_runtime_policy(attrs, scope: scope)

  defp save(policy, attrs, scope) do
    Policies.update_runtime_policy(policy.id, attrs,
      scope: scope,
      expected_revision: policy.cli_revision
    )
  end

  defp attributes(fields, patterns) do
    %{
      "name" => fields["name"],
      "description" => fields["description"],
      "deny_policy" => Map.get(fields, "deny_policy", "false"),
      "max_ttl_seconds" => nil,
      "entity_bindings" => Map.get(fields, "entity_bindings", []),
      "policy_document" => document(fields, patterns)
    }
  end

  defp document(fields, patterns) do
    conditions =
      %{}
      |> put_range("time_of_day", fields["start_time"], fields["end_time"], "-")
      |> put_range("date_range", fields["start_date"], fields["end_date"], ",")
      |> put_days(fields["days"])

    %{
      "version" => "1.0",
      "allowed_secrets" => patterns,
      "allowed_operations" => Map.get(fields, "allowed_operations", []),
      "conditions" => conditions
    }
  end

  defp put_range(acc, _key, first, last, _) when first in [nil, ""] and last in [nil, ""], do: acc

  # Keep incomplete ranges invalid so clearing one endpoint cannot widen access.
  defp put_range(acc, key, first, last, separator),
    do: Map.put(acc, key, "#{first}#{separator}#{last}")

  defp put_days(acc, days) when days in [nil, []], do: acc
  defp put_days(acc, days), do: Map.put(acc, "days_of_week", days)

  @impl true
  def render(assigns) do
    ~H"""
    <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
      <div class="flex justify-between items-center mb-6">
        <h1 class="text-3xl font-bold text-on-surface">{@page_title}</h1>
        <.link navigate="/admin/policies" class="btn btn-outline">Cancel</.link>
      </div>

      <div :if={@errors != []} role="alert" class="mb-4 rounded-md bg-error/5 p-4 text-error">
        <p :for={error <- @errors}>{error}</p>
      </div>

      <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div class="lg:col-span-2">
          <nav class="flex gap-4 flex-wrap border-b border-outline-variant" aria-label="Policy editor">
            <button
              :for={{tab, label} <- @tabs}
              type="button"
              phx-click="switch_tab"
              phx-value-tab={tab}
              aria-pressed={@active_tab == tab}
              class={[
                "py-3 border-b-2 text-sm font-medium",
                if(@active_tab == tab,
                  do: "border-primary text-primary",
                  else: "border-transparent text-on-surface-variant"
                )
              ]}
            >
              {label}
            </button>
          </nav>

          <form
            :if={@active_tab == "secrets"}
            id="secret-pattern-form"
            phx-submit="add_secret_pattern"
            class="flex flex-wrap items-center gap-3 mt-4"
          >
            <label for="new-pattern-input">Resource pattern</label>
            <input
              type="text"
              name="pattern"
              id="new-pattern-input"
              class="input flex-1"
              placeholder="prod.db.*"
              required
            />
            <button type="submit" class="btn btn-primary">Add Pattern</button>
          </form>

          <%!-- Keep all fields mounted so the submit contains the complete draft, even after changing tabs. --%>
          <form
            id="policy-form"
            phx-change="preview"
            phx-submit="save_policy"
            phx-auto-recover="ignore"
          >
            <div class="bg-surface-container shadow rounded-lg p-6 mt-4">
              <div hidden={@active_tab != "basic"}>
                <label class="block" for="policy-name">Policy Name</label>
                <input
                  id="policy-name"
                  type="text"
                  name="name"
                  value={@fields["name"]}
                  class="input w-full mb-4"
                />
                <label class="block" for="policy-description">Description</label>
                <textarea
                  id="policy-description"
                  rows="3"
                  name="description"
                  class="textarea w-full mb-4"
                >{@fields["description"]}</textarea>
                <label class="flex items-center gap-2">
                  <input
                    type="checkbox"
                    name="deny_policy"
                    value="true"
                    checked={@fields["deny_policy"] == "true"}
                  /> Deny matching requests
                </label>
                <p class="mt-2 text-sm text-on-surface-variant">
                  Explicit denial takes precedence over matching grants.
                </p>
              </div>

              <div hidden={@active_tab != "secrets"}>
                <p class="text-sm text-on-surface-variant mb-3">
                  A single * matches one path segment. Use ** for multiple segments.
                  Add the collection path separately for credential creation and listing.
                </p>
                <p :if={@patterns == []}>No patterns added yet</p>
                <ul>
                  <li :for={pattern <- @patterns} class="flex items-center justify-between gap-3 py-2">
                    <code class="break-all">{pattern}</code>
                    <button
                      type="button"
                      class="btn btn-sm btn-outline"
                      phx-click="remove_secret_pattern"
                      phx-value-pattern={pattern}
                    >Remove</button>
                  </li>
                </ul>
              </div>

              <div hidden={@active_tab != "operations"}>
                <p class="text-sm mb-3">
                  Host credentials require distinct grants. A reference also requires read on the source secret.
                </p>
                <label :for={op <- @operations} class="flex items-center gap-2 py-2">
                  <input
                    type="checkbox"
                    name="allowed_operations[]"
                    value={op}
                    checked={op in (@fields["allowed_operations"] || [])}
                  />
                  <code>{op}</code>
                </label>
              </div>

              <div hidden={@active_tab != "conditions"}>
                <p class="text-sm text-on-surface-variant mb-4">
                  All selected conditions must match. Times use UTC. Supply both endpoints or leave both empty.
                </p>
                <div class="grid grid-cols-2 gap-3">
                  <label>
                    Start time
                    <input
                      type="time"
                      id="start-time"
                      name="start_time"
                      value={@fields["start_time"]}
                      class="input w-full"
                    />
                  </label>
                  <label>
                    End time
                    <input
                      type="time"
                      id="end-time"
                      name="end_time"
                      value={@fields["end_time"]}
                      class="input w-full"
                    />
                  </label>
                  <label>
                    First date
                    <input
                      type="date"
                      name="start_date"
                      value={@fields["start_date"]}
                      class="input w-full"
                    />
                  </label>
                  <label>
                    Last date
                    <input
                      type="date"
                      name="end_date"
                      value={@fields["end_date"]}
                      class="input w-full"
                    />
                  </label>
                </div>
                <fieldset class="mt-4">
                  <legend>Weekdays</legend>
                  <label :for={day <- @days} class="inline-flex items-center gap-2 mr-4 py-2">
                    <input
                      type="checkbox"
                      name="days[]"
                      value={day}
                      checked={day in (@fields["days"] || [])}
                    />
                    {String.capitalize(day)}
                  </label>
                </fieldset>
                <p class="text-sm text-on-surface-variant mt-4">
                  IP and TTL restrictions require information this runtime does not provide.
                </p>
              </div>

              <div hidden={@active_tab != "entities"}>
                <fieldset>
                  <legend class="font-medium">Select subjects</legend>
                  <p :if={@subjects == []} class="my-2">No registered Agents or applications.</p>
                  <label :for={{id, label} <- @subjects} class="flex items-start gap-3 py-2">
                    <input
                      type="checkbox"
                      name="entity_bindings[]"
                      value={id}
                      checked={id in (@fields["entity_bindings"] || [])}
                    />
                    <span>{label}<code class="block text-xs break-all">{id}</code></span>
                  </label>
                </fieldset>
                <label
                  :if={@fields["entity_bindings"] in [nil, []]}
                  class="flex items-center gap-2 mt-4 text-warning"
                >
                  <input
                    type="checkbox"
                    name="empty_scope"
                    value={@empty_scope}
                    checked={@fields["empty_scope"] == Atom.to_string(@empty_scope)}
                  />
                  {if @empty_scope == :global,
                    do: "Confirm global scope for all runtime subjects",
                    else: "Confirm detached scope for no runtime subjects"}
                </label>
              </div>
            </div>

            <aside
              :if={@review != []}
              id="legacy-review"
              class="mt-4 rounded-md border border-warning p-4"
            >
              <h2 class="font-medium">Review existing policy</h2>
              <p :for={message <- @review}>Runtime policy {message}</p>
              <details class="my-3">
                <summary>Original policy document and TTL</summary>
                <pre class="overflow-x-auto text-xs">{Jason.encode!(%{document: @policy.policy_document, max_ttl_seconds: @policy.max_ttl_seconds}, pretty: true)}</pre>
              </details>
              <label>
                <input
                  type="checkbox"
                  value="yes"
                  name="replace_legacy"
                  checked={@fields["replace_legacy"] == "yes"}
                />
                Replace the original with the preview and remove unsupported fields, operations and TTL limits.
              </label>
            </aside>

            <div class="flex justify-between items-center gap-4 mt-6">
              <p id="scope-summary" class="text-sm">
                <%= cond do %>
                  <% @fields["entity_bindings"] not in [nil, []] -> %>
                    Bound · {length(@fields["entity_bindings"])} subjects
                  <% @fields["empty_scope"] == "global" -> %>
                    Global · all runtime subjects
                  <% @fields["empty_scope"] == "detached" -> %>
                    Detached · no runtime subjects
                  <% true -> %>
                    Select subjects or confirm scope in Entity Bindings.
                <% end %>
              </p>
              <button type="submit" class="btn btn-primary">
                {if @policy, do: "Update Policy", else: "Create Policy"}
              </button>
            </div>
          </form>
        </div>

        <aside class="bg-surface-container shadow rounded-lg p-6 self-start">
          <h2 class="text-lg font-medium text-on-surface mb-4">Policy Document Preview</h2>
          <pre class="overflow-x-auto text-xs">{Jason.encode!(document(@fields, @patterns), pretty: true)}</pre>
        </aside>
      </div>
    </div>
    """
  end
end
