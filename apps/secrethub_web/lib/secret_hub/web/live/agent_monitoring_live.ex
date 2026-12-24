defmodule SecretHub.Web.AgentMonitoringLive do
  @moduledoc """
  LiveView for real-time agent monitoring and management.
  """

  use SecretHub.Web, :live_view
  require Logger

  alias SecretHub.Core.Agents
  alias SecretHub.Web.Endpoint

  @impl true
  def mount(_params, _session, socket) do
    if connected?(socket) do
      :timer.send_interval(5000, :refresh_agents)
    end

    agents = fetch_agents()

    socket =
      socket
      |> assign(:agents, agents)
      |> assign(:selected_agent, nil)
      |> assign(:loading, false)
      |> assign(:filter_status, "all")
      |> assign(:search_query, "")

    {:ok, socket}
  end

  @impl true
  def handle_params(%{"id" => agent_id}, _url, socket) do
    agent = Enum.find(socket.assigns.agents, &(&1.id == agent_id))
    {:noreply, assign(socket, :selected_agent, agent)}
  end

  def handle_params(_params, _url, socket) do
    {:noreply, assign(socket, :selected_agent, nil)}
  end

  @impl true
  def handle_info(:refresh_agents, socket) do
    agents = fetch_agents()

    selected_agent =
      if socket.assigns.selected_agent do
        Enum.find(agents, &(&1.id == socket.assigns.selected_agent.id))
      end

    socket =
      socket
      |> assign(:agents, agents)
      |> assign(:selected_agent, selected_agent)

    {:noreply, socket}
  end

  def handle_info({:remove_agent, agent_id}, socket) do
    Logger.info("Removing agent: #{agent_id}")

    case Agents.delete_agent(agent_id) do
      {:ok, _agent} ->
        Endpoint.broadcast("agent:#{agent_id}", "disconnect", %{
          reason: "admin_remove"
        })

        agents = fetch_agents()

        socket =
          socket
          |> assign(:agents, agents)
          |> assign(:selected_agent, nil)
          |> put_flash(:info, "Agent removed successfully")
          |> push_patch(to: "/admin/agents")

        {:noreply, socket}

      {:error, reason} ->
        Logger.warning("Failed to remove agent #{agent_id}: #{inspect(reason)}")

        socket =
          socket
          |> put_flash(:error, "Failed to remove agent")

        {:noreply, socket}
    end
  end

  @impl true
  def handle_event("disconnect_agent", %{"id" => agent_id}, socket) do
    Logger.info("Disconnecting agent: #{agent_id}")

    case Agents.mark_disconnected(agent_id) do
      {:ok, _agent} ->
        # Broadcast disconnect to the agent's WebSocket channel
        Endpoint.broadcast("agent:#{agent_id}", "disconnect", %{
          reason: "admin_disconnect"
        })

      {:error, reason} ->
        Logger.warning("Failed to disconnect agent #{agent_id}: #{inspect(reason)}")
    end

    agents = fetch_agents()

    socket =
      socket
      |> assign(:agents, agents)
      |> put_flash(:info, "Agent disconnected successfully")

    {:noreply, socket}
  end

  @impl true
  def handle_event("filter_agents", %{"status" => status}, socket) do
    socket = assign(socket, :filter_status, status)
    {:noreply, socket}
  end

  @impl true
  def handle_event("search_agents", %{"query" => query}, socket) do
    socket = assign(socket, :search_query, query)
    {:noreply, socket}
  end

  @impl true
  def handle_event("reconnect_agent", %{"id" => agent_id}, socket) do
    Logger.info("Reconnecting agent: #{agent_id}")

    # FIXME: Call SecretHub.Core.Connections.reconnect_agent(agent_id)

    socket = put_flash(socket, :info, "Reconnect signal sent to agent")
    {:noreply, socket}
  end

  @impl true
  def handle_event("restart_agent", %{"id" => agent_id}, socket) do
    Logger.info("Restarting agent: #{agent_id}")

    # FIXME: Call SecretHub.Core.Connections.restart_agent(agent_id)

    socket = put_flash(socket, :info, "Restart signal sent to agent")
    {:noreply, socket}
  end

  @impl true
  def handle_event("select_agent", %{"id" => agent_id}, socket) do
    socket = push_patch(socket, to: "/admin/agents/#{agent_id}")
    {:noreply, socket}
  end

  @impl true
  def render(assigns) do
    agents = filtered_agents(assigns.agents, assigns.filter_status, assigns.search_query)
    assigns = assign(assigns, :filtered_agents, agents)

    ~H"""
    <div class="space-y-6">
      <.data_grid_frame id="agents-grid" label="Connected agents" pinned_actions>
        <:toolbar>
          <div class="flex min-w-0 flex-1 flex-wrap items-center gap-3">
            <h3 class="text-sm font-semibold">Connected Agents ({length(@agents)})</h3>
            <form
              id="agents-grid-status-filter"
              phx-change="filter_agents"
              class="flex items-center gap-2"
            >
              <label for="agents-grid-status" class="text-sm font-medium">Status</label>
              <select
                id="agents-grid-status"
                class="select select-sm"
                name="status"
              >
                <option value="all" selected={@filter_status == "all"}>All</option>
                <option value="connected" selected={@filter_status == "connected"}>Connected</option>
                <option value="disconnected" selected={@filter_status == "disconnected"}>
                  Disconnected
                </option>
                <option value="error" selected={@filter_status == "error"}>Error</option>
              </select>
            </form>

            <form
              id="agents-grid-search-form"
              phx-change="search_agents"
              phx-submit="search_agents"
              class="min-w-0 flex-1 basis-48"
            >
              <label for="agents-grid-search" class="sr-only">Search agents</label>
              <input
                id="agents-grid-search"
                type="search"
                class="input input-sm w-full"
                placeholder="Search agents by name or IP..."
                name="query"
                value={@search_query}
              />
            </form>
          </div>
        </:toolbar>
        <table class="table table-hover w-full">
          <thead>
            <tr>
              <th scope="col">
                Agent
              </th>
              <th scope="col">
                Status
              </th>
              <th scope="col">
                Last Seen
              </th>
              <th scope="col">
                IP Address
              </th>
              <th scope="col">
                Secrets Accessed
              </th>
              <th scope="col">
                Uptime
              </th>
              <th scope="col" class="data-grid-actions-cell">
                Actions
              </th>
            </tr>
          </thead>
          <tbody>
            <%= for agent <- @filtered_agents do %>
              <tr
                class="cursor-pointer"
                phx-click="select_agent"
                phx-value-id={agent.id}
              >
                <td class="whitespace-nowrap">
                  <div class="flex items-center">
                    <div class={"w-3 h-3 rounded-full mr-3 #{status_color(agent.status)}"}></div>
                    <div>
                      <div class="text-sm font-medium text-on-surface">{agent.name}</div>
                      <div class="text-sm text-on-surface-variant">{agent.os}</div>
                    </div>
                  </div>
                </td>
                <td class="whitespace-nowrap">
                  <span class={"inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium #{status_badge_color(agent.status)}"}>
                    {Atom.to_string(agent.status)}
                  </span>
                </td>
                <td class="whitespace-nowrap text-on-surface-variant">
                  {format_timestamp(agent.last_seen)}
                </td>
                <td class="whitespace-nowrap text-on-surface">
                  {agent.ip_address}
                </td>
                <td class="whitespace-nowrap text-on-surface">
                  {agent.secrets_accessed}
                </td>
                <td class="whitespace-nowrap text-on-surface-variant">
                  {format_uptime(agent.uptime_hours)}
                </td>
                <td class="data-grid-actions-cell whitespace-nowrap font-medium">
                  <div class="inline-flex items-center gap-2">
                    <%= if agent.status == :disconnected do %>
                      <button
                        class="text-secondary hover:text-secondary"
                        phx-click="reconnect_agent"
                        phx-value-id={agent.id}
                      >
                        Reconnect
                      </button>
                    <% end %>

                    <button
                      class="text-error hover:text-error"
                      phx-click="disconnect_agent"
                      phx-value-id={agent.id}
                      phx-confirm="Are you sure you want to disconnect this agent?"
                    >
                      Disconnect
                    </button>
                  </div>
                </td>
              </tr>
            <% end %>
          </tbody>
        </table>
        <:empty :if={@filtered_agents == []}>
          <.dm_icon name="ui:server-network" />
          <p role="status">
            {if @agents == [], do: "No agents registered.", else: "No agents match your filters."}
          </p>
        </:empty>
      </.data_grid_frame>

      <!-- Agent Details Panel -->
      <%= if @selected_agent do %>
        <.live_component
          module={SecretHub.Web.AgentDetailsComponent}
          id={"agent-#{@selected_agent.id}"}
          agent={@selected_agent}
        />
      <% end %>
    </div>
    """
  end

  # Helper functions
  defp fetch_agents do
    Agents.list_agents()
    |> Enum.map(&agent_to_display/1)
  end

  defp agent_to_display(agent) do
    now = DateTime.utc_now() |> DateTime.truncate(:second)

    uptime_hours =
      if agent.status in [:active, :trusted_connected] && agent.authenticated_at do
        DateTime.diff(now, agent.authenticated_at, :second) / 3600
      else
        nil
      end

    %{
      id: agent.agent_id,
      name: agent.name || agent.agent_id,
      status: map_agent_status(agent.status),
      last_seen: agent.last_seen_at,
      secrets_accessed: agent.secret_access_count || 0,
      uptime_hours: uptime_hours,
      os: Map.get(agent.metadata || %{}, "os", "unknown"),
      ip_address: agent.ip_address || "unknown",
      version: Map.get(agent.metadata || %{}, "version", "unknown"),
      certificate_fingerprint: nil,
      connection_time: agent.authenticated_at,
      last_policy_check: agent.last_seen_at
    }
  end

  defp map_agent_status(:active), do: :connected
  defp map_agent_status(:trusted_connected), do: :connected
  defp map_agent_status(:disconnected), do: :disconnected
  defp map_agent_status(:pending_bootstrap), do: :disconnected
  defp map_agent_status(:suspended), do: :error
  defp map_agent_status(:revoked), do: :error
  defp map_agent_status(_), do: :disconnected

  defp filtered_agents(agents, "all", ""), do: agents

  defp filtered_agents(agents, status, ""),
    do: Enum.filter(agents, &(&1.status == String.to_atom(status)))

  defp filtered_agents(agents, "all", query) do
    query = String.downcase(query)

    Enum.filter(agents, fn agent ->
      String.contains?(String.downcase(agent.name), query) or
        String.contains?(agent.ip_address, query)
    end)
  end

  defp filtered_agents(agents, status, query) do
    agents
    |> Enum.filter(&(&1.status == String.to_atom(status)))
    |> filtered_agents("all", query)
  end

  defp status_color(:connected), do: "bg-success"
  defp status_color(:disconnected), do: "bg-outline"
  defp status_color(:error), do: "bg-error text-error-content"

  defp status_badge_color(:connected), do: "bg-success/10 text-success"
  defp status_badge_color(:disconnected), do: "bg-surface-container text-on-surface"
  defp status_badge_color(:error), do: "bg-error/10 text-error"

  defp format_timestamp(nil), do: "Never"

  defp format_timestamp(datetime) do
    DateTime.diff(DateTime.utc_now() |> DateTime.truncate(:second), datetime, :second)
    |> format_relative_time()
  end

  defp format_relative_time(seconds) when seconds < 60, do: "#{seconds}s ago"
  defp format_relative_time(seconds) when seconds < 3600, do: "#{div(seconds, 60)}m ago"
  defp format_relative_time(seconds) when seconds < 86_400, do: "#{div(seconds, 3600)}h ago"
  defp format_relative_time(seconds), do: "#{div(seconds, 86_400)}d ago"

  defp format_uptime(nil), do: "Offline"
  defp format_uptime(hours) when hours < 1, do: "< 1h"
  defp format_uptime(hours) when hours < 24, do: "#{Float.round(hours, 1)}h"
  defp format_uptime(hours) when hours < 168, do: "#{Float.round(hours / 24, 1)}d"
  defp format_uptime(hours), do: "#{Float.round(hours / 168, 1)}w"
end
