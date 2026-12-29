defmodule SecretHub.Web.AgentMonitoringLive do
  @moduledoc """
  LiveView for real-time agent monitoring and management.
  """

  use SecretHub.Web, :live_view

  alias SecretHub.Core.Agents
  alias SecretHub.Web.AgentManagement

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
  def handle_info(:refresh_agents, socket), do: {:noreply, refresh_agents(socket)}

  def handle_info({:remove_agent, agent_id}, socket) do
    case Agents.delete_agent(agent_id) do
      {:ok, _agent} ->
        socket =
          socket
          |> assign(:agents, fetch_agents())
          |> assign(:selected_agent, nil)
          |> put_flash(:info, "Agent removed successfully")
          |> push_patch(to: "/admin/agents")

        {:noreply, socket}

      {:error, :agent_in_use} ->
        {:noreply,
         put_flash(
           socket,
           :error,
           "Remove dependent applications and bindings before removing this Agent."
         )}

      {:error, _reason} ->
        {:noreply,
         put_flash(socket, :error, "Agent removal could not be confirmed. Check the audit log.")}
    end
  end

  @impl true
  def handle_event("disconnect_agent", %{"id" => agent_id}, socket) do
    {kind, message} = AgentManagement.disconnect(agent_id)
    {:noreply, socket |> put_flash(kind, message) |> refresh_agents()}
  end

  def handle_event(
        "revoke_agent",
        %{"id" => id},
        %{assigns: %{selected_agent: %{id: id}}} = socket
      ) do
    socket =
      case Agents.revoke_agent(id, "management") do
        {:ok, %{status: :revoked}} ->
          put_flash(
            socket,
            :info,
            "Agent revoked. Previously delivered credentials may still need rotation."
          )

        {:error, _reason} ->
          put_flash(
            socket,
            :error,
            "Revocation could not be confirmed. Check the Agent and audit log."
          )
      end

    {:noreply, refresh_agents(socket)}
  end

  def handle_event("revoke_agent", _params, socket) do
    {:noreply, put_flash(socket, :error, "Select the Agent again before revoking it.")}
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
  def handle_event("select_agent", %{"id" => agent_id}, socket) do
    socket = push_patch(socket, to: ~p"/admin/agents/#{agent_id}")
    {:noreply, socket}
  end

  @impl true
  def render(assigns) do
    agents = filtered_agents(assigns.agents, assigns.filter_status, assigns.search_query)
    assigns = assign(assigns, :filtered_agents, agents)

    ~H"""
    <div class="space-y-6">
      <.data_grid_frame id="agents-grid" label="Registered agents" pinned_actions>
        <:toolbar>
          <div class="flex min-w-0 flex-1 flex-wrap items-center gap-3">
            <h3 class="text-sm font-semibold">Registered Agents ({length(@agents)})</h3>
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
                <option value="revoked" selected={@filter_status == "revoked"}>Revoked</option>
                <option value="suspended" selected={@filter_status == "suspended"}>Suspended</option>
                <option value="unknown" selected={@filter_status == "unknown"}>Unknown</option>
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
                Registration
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
                  {agent.registration}
                </td>
                <td class="whitespace-nowrap text-on-surface-variant">
                  {format_uptime(agent.uptime_hours)}
                </td>
                <td class="data-grid-actions-cell whitespace-nowrap font-medium">
                  <div class="inline-flex items-center gap-2">
                    <button
                      :if={agent.connected}
                      class="text-error hover:text-error"
                      phx-click="disconnect_agent"
                      phx-value-id={agent.id}
                      data-confirm="Disconnect this session? The Agent can reconnect automatically."
                    >
                      Disconnect
                    </button>
                    <.link patch={~p"/admin/agents/#{agent.id}"}>Details</.link>
                  </div>
                </td>
              </tr>
            <% end %>
          </tbody>
        </table>
        <:empty :if={@filtered_agents == []}>
          <.dm_icon name="brand:secrethub-agent" variant="mono" />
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
  defp refresh_agents(socket) do
    agents = fetch_agents()

    selected_agent =
      if socket.assigns.selected_agent do
        Enum.find(agents, &(&1.id == socket.assigns.selected_agent.id))
      end

    socket
    |> assign(:agents, agents)
    |> assign(:selected_agent, selected_agent)
  end

  defp fetch_agents do
    connections = AgentManagement.connections()
    Enum.map(Agents.list_agents(), &AgentManagement.display(&1, connections))
  end

  defp filtered_agents(agents, status, query) do
    query = String.downcase(query)

    Enum.filter(agents, fn agent ->
      (status == "all" or Atom.to_string(agent.status) == status) and
        (String.contains?(String.downcase(agent.name), query) or
           String.contains?(String.downcase(agent.ip_address), query))
    end)
  end

  defp status_color(:connected), do: "bg-success"
  defp status_color(:disconnected), do: "bg-outline"
  defp status_color(_), do: "bg-error text-error-content"

  defp status_badge_color(:connected), do: "bg-success/10 text-success"
  defp status_badge_color(:disconnected), do: "bg-surface-container text-on-surface"
  defp status_badge_color(_), do: "bg-error/10 text-error"

  defp format_timestamp(nil), do: "Never"

  defp format_timestamp(datetime) do
    DateTime.diff(DateTime.utc_now() |> DateTime.truncate(:second), datetime, :second)
    |> format_relative_time()
  end

  defp format_relative_time(seconds) when seconds < 60, do: "#{seconds}s ago"
  defp format_relative_time(seconds) when seconds < 3600, do: "#{div(seconds, 60)}m ago"
  defp format_relative_time(seconds) when seconds < 86_400, do: "#{div(seconds, 3600)}h ago"
  defp format_relative_time(seconds), do: "#{div(seconds, 86_400)}d ago"

  defp format_uptime(nil), do: "—"
  defp format_uptime(hours) when hours < 1, do: "< 1h"
  defp format_uptime(hours) when hours < 24, do: "#{Float.round(hours, 1)}h"
  defp format_uptime(hours) when hours < 168, do: "#{Float.round(hours / 24, 1)}d"
  defp format_uptime(hours), do: "#{Float.round(hours / 168, 1)}w"
end
