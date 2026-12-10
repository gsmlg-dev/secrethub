defmodule SecretHub.Web.LeaseViewerLive do
  @moduledoc """
  LiveView for viewing and managing active dynamic secret leases.

  Features:
  - Real-time table of active leases with TTL countdown
  - Filtering by role, agent, and status
  - Manual lease revocation
  - Lease renewal
  - Statistics dashboard
  """
  use SecretHub.Web, :live_view
  alias SecretHub.Core.LeaseManager
  require Logger

  @refresh_interval 1_000

  @impl true
  def mount(_params, _session, socket) do
    if connected?(socket) do
      # Schedule periodic refresh for TTL countdown
      Process.send_after(self(), :update_ttls, @refresh_interval)
    end

    socket =
      socket
      |> assign(:page_title, "Lease Viewer")
      |> assign(:leases, [])
      |> assign(:filtered_leases, [])
      |> assign(:stats, %{})
      |> assign(:filter_role, "")
      |> assign(:filter_agent, "")
      |> assign(:filter_status, "all")
      |> assign(:search_query, "")
      |> assign(:sort_by, :expires_at)
      |> assign(:sort_order, :asc)
      |> load_leases()

    {:ok, socket}
  end

  @impl true
  def handle_info(:update_ttls, socket) do
    # Schedule next update
    Process.send_after(self(), :update_ttls, @refresh_interval)

    socket =
      socket
      |> load_leases()
      |> apply_filters()

    {:noreply, socket}
  end

  @impl true
  def handle_event("filter_role", %{"value" => role}, socket) do
    socket =
      socket
      |> assign(:filter_role, role)
      |> apply_filters()

    {:noreply, socket}
  end

  @impl true
  def handle_event("filter_agent", %{"value" => agent}, socket) do
    socket =
      socket
      |> assign(:filter_agent, agent)
      |> apply_filters()

    {:noreply, socket}
  end

  @impl true
  def handle_event("filter_status", %{"value" => status}, socket) do
    socket =
      socket
      |> assign(:filter_status, status)
      |> apply_filters()

    {:noreply, socket}
  end

  @impl true
  def handle_event("search", %{"query" => query}, socket) do
    socket =
      socket
      |> assign(:search_query, query)
      |> apply_filters()

    {:noreply, socket}
  end

  @impl true
  def handle_event("sort", %{"field" => field}, socket) do
    field_atom = String.to_atom(field)

    sort_order =
      if socket.assigns.sort_by == field_atom do
        case socket.assigns.sort_order do
          :asc -> :desc
          :desc -> :asc
        end
      else
        :asc
      end

    socket =
      socket
      |> assign(:sort_by, field_atom)
      |> assign(:sort_order, sort_order)
      |> apply_filters()

    {:noreply, socket}
  end

  @impl true
  def handle_event("revoke_lease", %{"lease_id" => lease_id}, socket) do
    case LeaseManager.revoke_lease(lease_id) do
      :ok ->
        socket =
          socket
          |> put_flash(:info, "Lease #{lease_id} revoked successfully")
          |> load_leases()
          |> apply_filters()

        {:noreply, socket}

      {:error, :not_found} ->
        {:noreply, put_flash(socket, :error, "Lease not found: #{lease_id}")}

      {:error, reason} ->
        {:noreply, put_flash(socket, :error, "Failed to revoke lease: #{inspect(reason)}")}
    end
  end

  @impl true
  def handle_event("renew_lease", %{"lease_id" => lease_id}, socket) do
    case LeaseManager.renew_lease(lease_id) do
      {:ok, _lease} ->
        socket =
          socket
          |> put_flash(:info, "Lease #{lease_id} renewed successfully")
          |> load_leases()
          |> apply_filters()

        {:noreply, socket}

      {:error, :not_found} ->
        {:noreply, put_flash(socket, :error, "Lease not found: #{lease_id}")}

      {:error, reason} ->
        {:noreply, put_flash(socket, :error, "Failed to renew lease: #{inspect(reason)}")}
    end
  end

  @impl true
  def handle_event("clear_filters", _params, socket) do
    socket =
      socket
      |> assign(:filter_role, "")
      |> assign(:filter_agent, "")
      |> assign(:filter_status, "all")
      |> assign(:search_query, "")
      |> apply_filters()

    {:noreply, socket}
  end

  @impl true
  def render(assigns) do
    ~H"""
    <div class="container mx-auto px-4 py-8">
      <div class="mb-6">
        <h1 class="text-3xl font-bold text-on-surface">Dynamic Secret Leases</h1>
        <p class="mt-2 text-on-surface-variant">
          View and manage active dynamic secret leases
        </p>
      </div>

      <!-- Statistics Cards -->
      <div class="grid grid-cols-1 md:grid-cols-4 gap-4 mb-6">
        <div class="bg-surface-container shadow rounded-lg p-6">
          <div class="text-sm font-medium text-on-surface-variant">Total Leases</div>
          <div class="mt-2 text-3xl font-bold text-on-surface">{@stats[:total] || 0}</div>
        </div>

        <div class="bg-surface-container shadow rounded-lg p-6">
          <div class="text-sm font-medium text-on-surface-variant">Active</div>
          <div class="mt-2 text-3xl font-bold text-success">{@stats[:active] || 0}</div>
        </div>

        <div class="bg-surface-container shadow rounded-lg p-6">
          <div class="text-sm font-medium text-on-surface-variant">Expiring Soon</div>
          <div class="mt-2 text-3xl font-bold text-warning">{@stats[:expiring_soon] || 0}</div>
        </div>

        <div class="bg-surface-container shadow rounded-lg p-6">
          <div class="text-sm font-medium text-on-surface-variant">Expired</div>
          <div class="mt-2 text-3xl font-bold text-error">{@stats[:expired] || 0}</div>
        </div>
      </div>

      <.data_grid_frame id="leases-grid" label="Active leases" pinned_actions>
        <:toolbar>
          <div class="grid w-full gap-3 sm:grid-cols-2 xl:grid-cols-5 xl:items-end">
            <form id="leases-grid-search-form" phx-change="search" phx-submit="search" class="min-w-0">
              <label for="leases-grid-search" class="mb-1 block text-sm font-medium">Search</label>
              <input
                id="leases-grid-search"
                type="search"
                name="query"
                phx-debounce="300"
                value={@search_query}
                placeholder="Lease ID, role, agent..."
                class="input input-sm w-full"
              />
            </form>

            <form
              id="leases-grid-role-filter"
              phx-change="filter_role"
              phx-submit="filter_role"
              class="min-w-0"
            >
              <label for="leases-grid-role" class="mb-1 block text-sm font-medium">Role</label>
              <input
                id="leases-grid-role"
                type="text"
                name="value"
                phx-debounce="300"
                value={@filter_role}
                placeholder="Filter by role..."
                class="input input-sm w-full"
              />
            </form>

            <form
              id="leases-grid-agent-filter"
              phx-change="filter_agent"
              phx-submit="filter_agent"
              class="min-w-0"
            >
              <label for="leases-grid-agent" class="mb-1 block text-sm font-medium">Agent ID</label>
              <input
                id="leases-grid-agent"
                type="text"
                name="value"
                phx-debounce="300"
                value={@filter_agent}
                placeholder="Filter by agent..."
                class="input input-sm w-full"
              />
            </form>

            <form id="leases-grid-status-filter" phx-change="filter_status" class="min-w-0">
              <label for="leases-grid-status" class="mb-1 block text-sm font-medium">Status</label>
              <select
                id="leases-grid-status"
                name="value"
                class="select select-sm w-full"
              >
                <option value="all" selected={@filter_status == "all"}>All</option>
                <option value="active" selected={@filter_status == "active"}>Active</option>
                <option value="expiring_soon" selected={@filter_status == "expiring_soon"}>
                  Expiring Soon
                </option>
                <option value="expired" selected={@filter_status == "expired"}>Expired</option>
              </select>
            </form>
            <button
              type="button"
              phx-click="clear_filters"
              class="btn btn-text btn-sm justify-self-start"
            >
              Clear Filters
            </button>
          </div>
        </:toolbar>
        <:empty :if={@filtered_leases == []}>
          <p class="text-on-surface-variant">
            {if @leases == [],
              do: "No active leases found.",
              else: "No leases match the current filters."}
          </p>
        </:empty>

        <table class="table table-hover w-full">
          <thead>
            <tr>
              <th
                scope="col"
                class="cursor-pointer hover:bg-surface-container"
                phx-click="sort"
                phx-value-field="id"
              >
                Lease ID
                <%= if @sort_by == :id do %>
                  <span class="ml-1">{if @sort_order == :asc, do: "↑", else: "↓"}</span>
                <% end %>
              </th>
              <th
                scope="col"
                class="cursor-pointer hover:bg-surface-container"
                phx-click="sort"
                phx-value-field="role_name"
              >
                Role
                <%= if @sort_by == :role_name do %>
                  <span class="ml-1">{if @sort_order == :asc, do: "↑", else: "↓"}</span>
                <% end %>
              </th>
              <th scope="col">
                Agent ID
              </th>
              <th scope="col">
                Engine
              </th>
              <th
                scope="col"
                class="cursor-pointer hover:bg-surface-container"
                phx-click="sort"
                phx-value-field="created_at"
              >
                Created
                <%= if @sort_by == :created_at do %>
                  <span class="ml-1">{if @sort_order == :asc, do: "↑", else: "↓"}</span>
                <% end %>
              </th>
              <th
                scope="col"
                class="cursor-pointer hover:bg-surface-container"
                phx-click="sort"
                phx-value-field="expires_at"
              >
                Expires
                <%= if @sort_by == :expires_at do %>
                  <span class="ml-1">{if @sort_order == :asc, do: "↑", else: "↓"}</span>
                <% end %>
              </th>
              <th scope="col">
                TTL
              </th>
              <th scope="col">
                Status
              </th>
              <th scope="col" class="data-grid-actions-cell">
                Actions
              </th>
            </tr>
          </thead>
          <tbody>
            <%= for lease <- @filtered_leases do %>
              <tr class={"#{ttl_row_class(lease)}"}>
                <td class="whitespace-nowrap font-mono text-on-surface">
                  {String.slice(lease.id, 0, 8)}...
                </td>
                <td class="whitespace-nowrap text-on-surface">
                  {lease.role_name}
                </td>
                <td class="whitespace-nowrap text-on-surface-variant">
                  <%= if lease.agent_id do %>
                    {String.slice(lease.agent_id, 0, 8)}...
                  <% else %>
                    N/A
                  <% end %>
                </td>
                <td class="whitespace-nowrap text-on-surface-variant">
                  {lease.engine_type}
                </td>
                <td class="whitespace-nowrap text-on-surface-variant">
                  {format_datetime(lease.created_at)}
                </td>
                <td class="whitespace-nowrap text-on-surface-variant">
                  {format_datetime(lease.expires_at)}
                </td>
                <td class="whitespace-nowrap font-semibold">
                  <span class={ttl_class(lease)}>
                    {format_ttl(lease)}
                  </span>
                </td>
                <td class="whitespace-nowrap">
                  <span class={"px-2 inline-flex text-xs leading-5 font-semibold rounded-full #{status_badge_class(lease)}"}>
                    {status_text(lease)}
                  </span>
                </td>
                <td class="data-grid-actions-cell whitespace-nowrap font-medium">
                  <div class="data-grid-row-actions">
                    <%= if expired?(lease) do %>
                      <span class="text-on-surface-variant">No actions</span>
                    <% else %>
                      <.grid_action
                        label="Renew"
                        icon="hero-arrow-path"
                        phx-click="renew_lease"
                        phx-value-lease_id={lease.id}
                      />
                      <.grid_action
                        label="Revoke"
                        icon="hero-no-symbol"
                        class="text-error"
                        phx-click="revoke_lease"
                        phx-value-lease_id={lease.id}
                        data-confirm="Are you sure you want to revoke this lease?"
                      />
                    <% end %>
                  </div>
                </td>
              </tr>
            <% end %>
          </tbody>
        </table>
      </.data_grid_frame>
    </div>
    """
  end

  # Private helper functions

  defp load_leases(socket) do
    case LeaseManager.list_active_leases() do
      {:ok, leases} ->
        stats = calculate_stats(leases)

        socket
        |> assign(:leases, leases)
        |> assign(:stats, stats)

      {:error, _reason} ->
        # If LeaseManager is not started in test mode, use empty list
        socket
        |> assign(:leases, [])
        |> assign(:stats, %{total: 0, active: 0, expiring_soon: 0, expired: 0})

      # Handle when LeaseManager returns raw list instead of tuple
      leases when is_list(leases) ->
        stats = calculate_stats(leases)

        socket
        |> assign(:leases, leases)
        |> assign(:stats, stats)
    end
  end

  defp apply_filters(socket) do
    leases = socket.assigns.leases
    filter_role = socket.assigns.filter_role
    filter_agent = socket.assigns.filter_agent
    filter_status = socket.assigns.filter_status
    search_query = socket.assigns.search_query

    filtered =
      leases
      |> filter_by_role(filter_role)
      |> filter_by_agent(filter_agent)
      |> filter_by_status(filter_status)
      |> filter_by_search(search_query)
      |> sort_leases(socket.assigns.sort_by, socket.assigns.sort_order)

    assign(socket, :filtered_leases, filtered)
  end

  defp filter_by_role(leases, ""), do: leases

  defp filter_by_role(leases, role) do
    Enum.filter(leases, fn lease ->
      String.contains?(String.downcase(lease.role_name), String.downcase(role))
    end)
  end

  defp filter_by_agent(leases, ""), do: leases

  defp filter_by_agent(leases, agent) do
    Enum.filter(leases, fn lease ->
      lease.agent_id && String.contains?(String.downcase(lease.agent_id), String.downcase(agent))
    end)
  end

  defp filter_by_status(leases, "all"), do: leases

  defp filter_by_status(leases, "active") do
    Enum.filter(leases, fn lease -> active?(lease) end)
  end

  defp filter_by_status(leases, "expiring_soon") do
    Enum.filter(leases, fn lease -> expiring_soon?(lease) end)
  end

  defp filter_by_status(leases, "expired") do
    Enum.filter(leases, fn lease -> expired?(lease) end)
  end

  defp filter_by_search(leases, ""), do: leases

  defp filter_by_search(leases, query) do
    query_lower = String.downcase(query)

    Enum.filter(leases, fn lease ->
      String.contains?(String.downcase(lease.id), query_lower) ||
        String.contains?(String.downcase(lease.role_name), query_lower) ||
        String.contains?(String.downcase(lease.engine_type), query_lower) ||
        (lease.agent_id && String.contains?(String.downcase(lease.agent_id), query_lower))
    end)
  end

  defp sort_leases(leases, sort_by, sort_order) do
    sorted =
      Enum.sort_by(leases, fn lease ->
        case sort_by do
          :id -> lease.id
          :role_name -> lease.role_name
          :created_at -> lease.created_at
          :expires_at -> lease.expires_at
          _ -> lease.expires_at
        end
      end)

    case sort_order do
      :asc -> sorted
      :desc -> Enum.reverse(sorted)
    end
  end

  defp calculate_stats(leases) do
    total = length(leases)
    active = Enum.count(leases, &active?/1)
    expiring_soon = Enum.count(leases, &expiring_soon?/1)
    expired = Enum.count(leases, &expired?/1)

    %{
      total: total,
      active: active,
      expiring_soon: expiring_soon,
      expired: expired
    }
  end

  defp expired?(lease) do
    DateTime.compare(lease.expires_at, DateTime.utc_now() |> DateTime.truncate(:second)) == :lt
  end

  defp expiring_soon?(lease) do
    now = DateTime.utc_now() |> DateTime.truncate(:second)
    remaining = DateTime.diff(lease.expires_at, now)
    threshold = lease.lease_duration * 0.2

    !expired?(lease) && remaining < threshold
  end

  defp active?(lease) do
    !expired?(lease) && !expiring_soon?(lease)
  end

  defp format_ttl(lease) do
    now = DateTime.utc_now() |> DateTime.truncate(:second)
    remaining = DateTime.diff(lease.expires_at, now)

    cond do
      remaining < 0 -> "Expired"
      remaining < 60 -> "#{remaining}s"
      remaining < 3600 -> "#{div(remaining, 60)}m #{rem(remaining, 60)}s"
      remaining < 86_400 -> "#{div(remaining, 3600)}h #{div(rem(remaining, 3600), 60)}m"
      true -> "#{div(remaining, 86_400)}d #{div(rem(remaining, 86_400), 3600)}h"
    end
  end

  defp ttl_class(lease) do
    cond do
      expired?(lease) -> "text-error"
      expiring_soon?(lease) -> "text-warning"
      true -> "text-success"
    end
  end

  defp ttl_row_class(lease) do
    cond do
      expired?(lease) -> "bg-error/5"
      expiring_soon?(lease) -> "bg-warning/5"
      true -> ""
    end
  end

  defp status_text(lease) do
    cond do
      expired?(lease) -> "Expired"
      expiring_soon?(lease) -> "Expiring Soon"
      true -> "Active"
    end
  end

  defp status_badge_class(lease) do
    cond do
      expired?(lease) -> "bg-error/10 text-error"
      expiring_soon?(lease) -> "bg-warning/10 text-warning"
      true -> "bg-success/10 text-success"
    end
  end

  defp format_datetime(datetime) do
    Calendar.strftime(datetime, "%Y-%m-%d %H:%M:%S")
  end
end
