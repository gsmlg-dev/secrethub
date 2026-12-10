defmodule SecretHub.Web.SecretManagementLive do
  @moduledoc """
  LiveView for secret management with CRUD operations and policy validation.
  """

  use SecretHub.Web, :live_view
  require Logger
  alias SecretHub.Core.{Policies, Secrets}
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Schemas.Secret

  @impl true
  def mount(_params, _session, socket) do
    secrets = fetch_secrets()
    rotators = fetch_rotators()
    policies = fetch_policies()

    socket =
      socket
      |> assign(:secrets, secrets)
      |> assign(:rotators, rotators)
      |> assign(:policies, policies)
      |> assign(:selected_secret, nil)
      |> assign(:secret_editor, %{version: nil, fields: []})
      |> assign(:show_form, false)
      |> assign(:form_mode, :create)
      |> assign(:filter_rotator, "all")
      |> assign(:search_query, "")
      |> assign(:loading, false)
      |> assign(:form_changeset, changeset_for_secret(%Secret{}, rotators))

    {:ok, socket}
  end

  @impl true
  def handle_params(%{"id" => secret_id}, _url, socket) do
    secret = Enum.find(socket.assigns.secrets, &(&1.id == secret_id))

    socket =
      socket
      |> assign(:selected_secret, secret)
      |> assign(:show_form, false)

    {:noreply, socket}
  end

  def handle_params(_params, _url, socket) do
    socket = assign(socket, :selected_secret, nil)
    {:noreply, socket}
  end

  @impl true
  def handle_event("new_secret", _params, socket) do
    status = vault_status()

    if vault_sealed?(status) do
      {:noreply, vault_unavailable_socket(socket, status, :create)}
    else
      socket =
        socket
        |> assign(:vault_status, status)
        |> assign(:show_form, true)
        |> assign(:form_mode, :create)
        |> assign(:selected_secret, nil)
        |> assign(:secret_editor, %{version: nil, fields: []})
        |> assign(:form_changeset, changeset_for_secret(%Secret{}, socket.assigns.rotators))

      {:noreply, socket}
    end
  end

  @impl true
  def handle_event("edit_secret", %{"id" => secret_id}, socket) do
    status = vault_status()

    if vault_sealed?(status) do
      {:noreply, vault_unavailable_socket(socket, status, :update)}
    else
      secret = Enum.find(socket.assigns.secrets, &(&1.id == secret_id))

      case load_secret_editor(secret) do
        {:ok, editor} ->
          socket =
            socket
            |> assign(:vault_status, status)
            |> assign(:show_form, true)
            |> assign(:form_mode, :edit)
            |> assign(:selected_secret, secret)
            |> assign(:secret_editor, editor)
            |> assign(:form_changeset, changeset_for_secret(secret, socket.assigns.rotators))

          {:noreply, socket}

        {:error, _reason} ->
          {:noreply,
           put_flash(
             socket,
             :error,
             "Unable to open the value editor. Check that the Vault is unsealed and try again."
           )}
      end
    end
  end

  @impl true
  def handle_event("delete_secret", %{"id" => secret_id}, socket) do
    Logger.info("Deleting secret: #{secret_id}")

    case Secrets.delete_secret(secret_id) do
      {:ok, _deleted_secret} ->
        secrets = fetch_secrets()

        socket =
          socket
          |> assign(:secrets, secrets)
          |> put_flash(:info, "Secret deleted successfully")
          |> push_patch(to: "/admin/secrets")

        {:noreply, socket}

      {:error, reason} ->
        socket =
          socket
          |> put_flash(:error, "Failed to delete secret: #{inspect(reason)}")

        {:noreply, socket}
    end
  end

  @impl true
  def handle_event("filter_secrets", %{"rotator" => rotator_id}, socket) do
    socket = assign(socket, :filter_rotator, rotator_id)
    {:noreply, socket}
  end

  @impl true
  def handle_event("search_secrets", %{"query" => query}, socket) do
    socket = assign(socket, :search_query, query)
    {:noreply, socket}
  end

  @impl true
  def handle_event("validate_secret", %{"secret" => secret_params}, socket) do
    changeset =
      %Secret{}
      |> Secret.changeset(with_default_rotator(secret_params, socket.assigns.rotators))
      |> Map.put(:action, :validate)

    {:noreply, assign(socket, :form_changeset, changeset)}
  end

  @impl true
  def handle_event("save_secret", %{"secret" => secret_params}, socket) do
    case socket.assigns.form_mode do
      :create ->
        create_secret(socket, secret_params)

      :edit ->
        update_secret(socket, socket.assigns.selected_secret.id, secret_params)
    end
  end

  @impl true
  def handle_event("cancel_form", _params, socket) do
    socket =
      socket
      |> assign(:show_form, false)
      |> push_patch(to: "/admin/secrets")

    {:noreply, socket}
  end

  @impl true
  def handle_info({:save_secret, secret_params}, socket) do
    create_secret(socket, secret_params)
  end

  @impl true
  def handle_info({:update_secret, secret_id, secret_params}, socket) do
    update_secret(socket, secret_id, secret_params)
  end

  @impl true
  def handle_info({:cancel_form}, socket) do
    socket =
      socket
      |> assign(:show_form, false)
      |> push_patch(to: "/admin/secrets")

    {:noreply, socket}
  end

  @impl true
  def handle_info({:close_event_details}, socket) do
    socket = assign(socket, :selected_event, nil)
    {:noreply, socket}
  end

  @impl true
  def render(assigns) do
    ~H"""
    <div class="space-y-6">
      <.secret_grid
        secrets={@secrets}
        rotators={@rotators}
        filter_rotator={@filter_rotator}
        search_query={@search_query}
      />

      <!-- Secret Form Modal -->
      <%= if @show_form do %>
        <.live_component
          module={SecretHub.Web.SecretFormComponent}
          id="secret-form"
          changeset={@form_changeset}
          mode={@form_mode}
          secret={@selected_secret}
          rotators={@rotators}
          policies={@policies}
          editor={@secret_editor}
          return_to="/admin/secrets"
        />
      <% end %>

      <!-- Loading State -->
      <%= if @loading do %>
        <div class="fixed inset-0 bg-surface-container-highest/75 bg-opacity-50 flex items-center justify-center z-50">
          <div class="bg-surface-container rounded-lg p-6 shadow-xl">
            <div class="flex items-center">
              <div class="animate-spin rounded-full h-8 w-8 border-b-2 border-primary"></div>
              <span class="ml-2 text-on-surface-variant">Processing...</span>
            </div>
          </div>
        </div>
      <% end %>
    </div>
    """
  end

  defp secret_grid(assigns) do
    rows = filtered_secrets(assigns.secrets, assigns.filter_rotator, assigns.search_query)
    assigns = assign(assigns, rows: rows, total: length(rows))

    ~H"""
    <.data_grid_frame id="secrets-grid" label="Secrets" pinned_actions>
      <:toolbar>
        <div class="data-grid-toolbar-query">
          <div class="data-grid-search-box w-full max-w-80">
            <form
              id="secret-search"
              class="data-grid-search"
              role="search"
              aria-label="Search secrets"
              phx-change="search_secrets"
              phx-submit="search_secrets"
            >
              <span class="input-wrapper input-affix-wrapper w-full">
                <span class="input-prefix" aria-hidden="true">
                  <.icon name="hero-magnifying-glass" class="size-4" />
                </span>
                <input
                  id="secret-search-input"
                  class="input input-outlined input-sm w-full"
                  type="search"
                  name="query"
                  value={@search_query}
                  aria-label="Search secrets"
                  placeholder="Search name, description or path"
                />
              </span>
            </form>
          </div>
        </div>
        <form id="secret-filters" class="data-grid-toolbar-extra" phx-change="filter_secrets">
          <.dm_select
            id="secret-rotator-filter"
            name="rotator"
            value={@filter_rotator}
            label="Rotator"
            options={rotator_filter_options(@rotators)}
            horizontal
            size="sm"
          />
        </form>
        <div class="data-grid-toolbar-settings">
          <div class="data-grid-toolbar-actions">
            <.dm_btn id="new-secret-button" variant="primary" size="sm" phx-click="new_secret">
              <:prefix><.dm_mdi name="plus" class="size-4" /></:prefix>
              New Secret
            </.dm_btn>
          </div>
        </div>
      </:toolbar>
      <table class="table table-fixed table-hover w-full min-w-[64rem]" aria-label="Secrets">
        <colgroup>
          <col class="w-36" />
          <col />
          <col class="w-28" />
          <col class="w-28" />
          <col class="w-28" />
          <col class="w-40" />
          <col class="w-40" />
          <col class="w-16" />
        </colgroup>
        <thead>
          <tr>
            <th
              :for={
                label <- ["Name", "Path", "TTL", "Rotator", "Access policies", "Created", "Updated"]
              }
              scope="col"
            >
              {label}
            </th>
            <th scope="col" class="data-grid-actions-cell">Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr :for={secret <- @rows} data-row-id={secret.id}>
            <td class="wrap-anywhere">
              <div class="font-medium">{secret.name}</div>
              <div :if={secret.description} class="max-w-xs text-on-surface-variant break-words">
                {secret.description}
              </div>
              <.dm_badge>{value_format_label(secret.value_format)}</.dm_badge>
            </td>
            <td class="wrap-anywhere"><code>{secret.path}</code></td>
            <td>{format_ttl(secret.ttl_seconds)}</td>
            <td>
              <div>{secret.rotator_name}</div>
              <div class="text-on-surface-variant">{format_rotator_type(secret.rotator_type)}</div>
            </td>
            <td>
              <div class="flex flex-wrap gap-1">
                <span :if={secret.policies == []} class="text-on-surface-variant">No policies</span>
                <.dm_badge :for={policy <- secret.policies}>{policy}</.dm_badge>
              </div>
            </td>
            <td class="whitespace-nowrap tabular-nums">{format_datetime(secret.inserted_at)}</td>
            <td class="whitespace-nowrap tabular-nums">{format_datetime(secret.updated_at)}</td>
            <td class="data-grid-actions-cell">
              <div class="data-grid-row-actions">
                <.dm_btn
                  variant="ghost"
                  size="sm"
                  aria-label={"Edit #{secret.name}"}
                  title="Edit"
                  phx-click="edit_secret"
                  phx-value-id={secret.id}
                >
                  <.dm_mdi name="pencil-outline" class="size-4" />
                </.dm_btn>
                <.dm_btn
                  variant="ghost"
                  size="sm"
                  class="text-error"
                  aria-label={"Delete #{secret.name}"}
                  title="Delete"
                  phx-click="delete_secret"
                  phx-value-id={secret.id}
                  data-confirm={"Delete #{secret.name}?"}
                >
                  <.dm_mdi name="delete-outline" class="size-4" />
                </.dm_btn>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
      <:empty :if={@total == 0}>
        <.dm_mdi name="key-outline" aria-hidden="true" />
        <p>{if @secrets == [], do: "No secrets yet.", else: "No secrets match your filters."}</p>
      </:empty>
      <:footer>
        <span class="data-grid-pagination-summary" role="status">
          {ngettext("%{count} secret", "%{count} secrets", @total)}
        </span>
      </:footer>
    </.data_grid_frame>
    """
  end

  # Private functions
  defp create_secret(socket, secret_params) do
    status = vault_status()

    if vault_sealed?(status) do
      {:noreply, vault_unavailable_socket(socket, status, :create)}
    else
      create_secret_when_unsealed(socket, secret_params, status)
    end
  end

  defp create_secret_when_unsealed(socket, secret_params, status) do
    secret_params = normalize_secret_form_params(secret_params, socket.assigns.rotators)
    policy_ids = selected_policy_ids(secret_params)

    with {:ok, secret} <-
           Secrets.create_secret(Map.put(secret_params, "created_by", "admin-web")),
         {:ok, _secret_with_policies} <- Secrets.set_secret_policies(secret.id, policy_ids) do
      Logger.info("Created secret: #{secret.id}")
      secrets = fetch_secrets()

      socket =
        socket
        |> assign(:vault_status, status)
        |> assign(:secrets, secrets)
        |> assign(:show_form, false)
        |> put_flash(:info, "Secret created successfully")
        |> push_patch(to: "/admin/secrets")

      {:noreply, socket}
    else
      {:error, %Ecto.Changeset{} = changeset} ->
        socket =
          socket
          |> assign(:form_changeset, Map.put(changeset, :action, :insert))
          |> put_flash(:error, "Failed to create secret: validation error")

        {:noreply, socket}

      {:error, :sealed} ->
        {:noreply,
         socket
         |> assign(:vault_status, vault_status())
         |> put_flash(:error, vault_unavailable_message(:create))}

      {:error, :not_initialized} ->
        {:noreply,
         socket
         |> assign(:vault_status, vault_status())
         |> put_flash(
           :error,
           "Vault is not initialized. Initialize and unseal the vault before creating secrets."
         )}

      {:error, _reason} ->
        {:noreply,
         put_flash(socket, :error, "Failed to create secret. Check the value format and fields.")}
    end
  end

  defp update_secret(socket, secret_id, secret_params) do
    status = vault_status()

    if vault_sealed?(status) do
      {:noreply, vault_unavailable_socket(socket, status, :update)}
    else
      update_secret_when_unsealed(socket, secret_id, secret_params, status)
    end
  end

  defp update_secret_when_unsealed(socket, secret_id, secret_params, status) do
    secret_params =
      secret_params
      |> Map.put("secret_type", to_string(socket.assigns.selected_secret.secret_type))
      |> Map.put("engine_type", socket.assigns.selected_secret.engine_type)
      |> normalize_secret_form_params(socket.assigns.rotators)

    policy_ids = selected_policy_ids(secret_params)

    with {:ok, updated_secret} <-
           Secrets.update_secret(secret_id, secret_params,
             created_by: "admin-web",
             change_description: "Updated manually in web UI",
             expected_version: socket.assigns.secret_editor.version,
             via_rotator_id: selected_rotator_id(secret_params, socket.assigns.rotators)
           ),
         {:ok, _secret_with_policies} <-
           Secrets.set_secret_policies(updated_secret.id, policy_ids) do
      Logger.info("Updated secret: #{updated_secret.id}")
      secrets = fetch_secrets()

      socket =
        socket
        |> assign(:vault_status, status)
        |> assign(:secrets, secrets)
        |> assign(:show_form, false)
        |> put_flash(:info, "Secret updated successfully")
        |> push_patch(to: "/admin/secrets")

      {:noreply, socket}
    else
      {:error, "Secret not found"} ->
        {:noreply, put_flash(socket, :error, "Secret not found")}

      {:error, %Ecto.Changeset{} = changeset} ->
        socket =
          socket
          |> assign(:form_changeset, Map.put(changeset, :action, :update))
          |> put_flash(:error, "Failed to update secret: validation error")

        {:noreply, socket}

      {:error, :sealed} ->
        {:noreply,
         socket
         |> assign(:vault_status, vault_status())
         |> put_flash(:error, vault_unavailable_message(:update))}

      {:error, :not_initialized} ->
        {:noreply,
         socket
         |> assign(:vault_status, vault_status())
         |> put_flash(
           :error,
           "Vault is not initialized. Initialize and unseal the vault before updating secrets."
         )}

      {:error, :stale_version} ->
        {:noreply,
         put_flash(
           socket,
           :error,
           "This secret changed since this editor was opened. Close and reopen it before saving."
         )}

      {:error, _reason} ->
        {:noreply,
         put_flash(socket, :error, "Failed to update secret. Check the value format and fields.")}
    end
  end

  defp fetch_secrets do
    Secrets.list_secrets()
    |> Enum.map(&format_secret_for_display/1)
  end

  defp format_secret_for_display(secret) do
    rotator = secret.rotator

    %{
      id: secret.id,
      name: secret.name,
      description: secret.description,
      value_format: secret.value_format,
      version: secret.version,
      secret_type: secret.secret_type,
      engine_type: secret.engine_type,
      path: secret.secret_path,
      ttl_seconds: ttl_seconds(secret),
      rotator_id: secret.rotator_id,
      rotator_name: if(rotator, do: rotator.name, else: "Unknown"),
      rotator_type: if(rotator, do: rotator.rotator_type, else: nil),
      policy_ids: Enum.map(secret.policies || [], & &1.id),
      policies: Enum.map(secret.policies || [], & &1.name),
      inserted_at: secret.inserted_at,
      updated_at: secret.updated_at
    }
  end

  defp load_secret_editor(nil), do: {:error, :not_found}

  defp load_secret_editor(%{secret_type: :dynamic} = secret),
    do: {:ok, %{version: secret.version, fields: []}}

  defp load_secret_editor(%{value_format: "text"} = secret),
    do: {:ok, %{version: secret.version, fields: []}}

  defp load_secret_editor(secret), do: Secrets.field_descriptors(secret.id)

  defp value_format_label("text"), do: "Text"
  defp value_format_label("structured"), do: "Structured data"
  defp value_format_label(_), do: "Format not specified"

  defp fetch_rotators do
    Secrets.list_rotators()
    |> Enum.map(&%{id: &1.id, slug: &1.slug, name: &1.name, rotator_type: &1.rotator_type})
  end

  defp fetch_policies do
    Policies.list_policies()
    |> Enum.map(&%{id: &1.id, name: &1.name})
  end

  defp rotator_filter_options(rotators) do
    [{"all", "All"} | Enum.map(rotators, &{&1.id, &1.name})]
  end

  defp filtered_secrets(secrets, "all", ""), do: secrets

  defp filtered_secrets(secrets, rotator_id, "") do
    Enum.filter(secrets, &(&1.rotator_id == rotator_id))
  end

  defp filtered_secrets(secrets, "all", query) do
    query = String.downcase(query)

    Enum.filter(secrets, fn secret ->
      String.contains?(String.downcase(secret.name || ""), query) or
        String.contains?(String.downcase(secret.path || ""), query) or
        String.contains?(String.downcase(secret.description || ""), query)
    end)
  end

  defp filtered_secrets(secrets, rotator_id, query) do
    secrets
    |> Enum.filter(&(&1.rotator_id == rotator_id))
    |> filtered_secrets("all", query)
  end

  defp changeset_for_secret(secret, rotators) do
    Secret.changeset(%Secret{}, extract_secret_attrs(secret, rotators))
  end

  defp normalize_secret_form_params(secret_params, rotators) do
    secret_params
    |> Map.put_new("rotator_id", default_rotator_id(rotators))
    |> Map.put_new("ttl_seconds", 0)
    |> Map.put_new("secret_type", "static")
    |> Map.put_new("engine_type", "static")
  end

  defp with_default_rotator(secret_params, rotators) do
    Map.put_new(secret_params, "rotator_id", default_rotator_id(rotators))
  end

  defp selected_policy_ids(secret_params) do
    secret_params
    |> Map.get("policies", [])
    |> List.wrap()
    |> Enum.reject(&(&1 in [nil, ""]))
  end

  defp selected_rotator_id(secret_params, rotators) do
    case Map.get(secret_params, "rotator_id") do
      rotator_id when is_binary(rotator_id) and rotator_id != "" -> rotator_id
      _ -> default_rotator_id(rotators)
    end
  end

  defp extract_secret_attrs(secret, rotators) do
    %{
      name: get_field(secret, :name, ""),
      description: get_field(secret, :description, ""),
      secret_path: extract_secret_path(secret),
      value: "",
      rotator_id: get_field(secret, :rotator_id, default_rotator_id(rotators)),
      ttl_seconds: get_field(secret, :ttl_seconds, 0),
      policies: get_field(secret, :policy_ids, []),
      engine_type: get_field(secret, :engine_type, "static"),
      secret_type: get_field(secret, :secret_type, :static),
      value_format: Map.get(secret, :value_format)
    }
  end

  defp get_field(map, key, default), do: Map.get(map, key) || default

  defp extract_secret_path(secret) do
    get_field(secret, :secret_path, nil) || get_field(secret, :path, "")
  end

  defp default_rotator_id(rotators) do
    rotators
    |> Enum.find(&(&1.slug == "manual-web-ui"))
    |> case do
      nil -> rotators |> List.first() |> then(&(&1 && &1.id))
      rotator -> rotator.id
    end
  end

  defp ttl_seconds(%{ttl_seconds: seconds}) when is_integer(seconds), do: seconds
  defp ttl_seconds(%{ttl_hours: hours}) when is_integer(hours), do: hours * 3600
  defp ttl_seconds(_secret), do: 0

  defp format_ttl(0), do: "Always alive"
  defp format_ttl(seconds), do: "#{seconds}s"

  defp format_rotator_type(nil), do: ""

  defp format_rotator_type(type) do
    type
    |> to_string()
    |> String.replace("_", " ")
  end

  defp format_datetime(nil), do: "Never"

  defp format_datetime(datetime) do
    DateTime.to_string(datetime)
  end

  defp vault_status do
    case Process.whereis(SealState) do
      nil -> nil
      _pid -> SealState.status()
    end
  catch
    :exit, _reason -> nil
  end

  defp vault_sealed?(%{initialized: true, sealed: true}), do: true
  defp vault_sealed?(_status), do: false

  defp vault_unavailable_socket(socket, status, action) do
    socket
    |> assign(:vault_status, status)
    |> assign(:show_form, false)
    |> put_flash(:error, vault_unavailable_message(action))
  end

  defp vault_unavailable_message(:update),
    do: "Vault is sealed. Unseal the vault before updating secrets."

  defp vault_unavailable_message(_action),
    do: "Vault is sealed. Unseal the vault before creating secrets."
end
