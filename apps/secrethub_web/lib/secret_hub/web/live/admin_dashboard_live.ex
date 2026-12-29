defmodule SecretHub.Web.AdminDashboardLive do
  @moduledoc """
  LiveView for admin dashboard with real-time system statistics.
  """

  use SecretHub.Web, :live_view
  alias SecretHub.Core.{Repo, Secrets}
  alias SecretHub.Shared.Schemas.RotationSchedule
  alias SecretHub.Web.AgentManagement

  @impl true
  def mount(_params, _session, socket) do
    if connected?(socket), do: :timer.send_interval(30_000, :refresh_dashboard)
    {:ok, refresh(socket)}
  end

  @impl true
  def handle_info(:refresh_dashboard, socket), do: {:noreply, refresh(socket)}

  @impl true
  def handle_event("disconnect_agent", %{"id" => id}, socket) do
    {kind, message} = AgentManagement.disconnect(id)
    {:noreply, socket |> put_flash(kind, message) |> refresh()}
  end

  @impl true
  def render(assigns) do
    ~H"""
    <div class="space-y-6">
      <!-- System Stats Section -->
      <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
        <.dm_card>
          <:title>
            <div class="flex items-center gap-3">
              <div class="p-2 rounded-lg bg-primary/10 text-primary">
                <.dm_icon name="ui:shield-lock" class="w-6 h-6" />
              </div>
              <span>Total Secrets</span>
            </div>
          </:title>
          <p class="text-3xl font-bold text-on-surface">{@system_stats.total_secrets}</p>
        </.dm_card>

        <.dm_card>
          <:title>
            <div class="flex items-center gap-3">
              <div class="p-2 rounded-lg bg-success/10 text-success">
                <.dm_icon name="brand:secrethub-agent" variant="mono" class="w-6 h-6" />
              </div>
              <span>Connected Agents on This Core</span>
            </div>
          </:title>
          <p class="text-3xl font-bold text-on-surface">{@system_stats.active_agents}</p>
        </.dm_card>

        <.dm_card>
          <:title>
            <div class="flex items-center gap-3">
              <div class="p-2 rounded-lg bg-tertiary/10 text-tertiary">
                <.dm_icon name="ui:clock" class="w-6 h-6" />
              </div>
              <span>System Uptime</span>
            </div>
          </:title>
          <p class="text-3xl font-bold text-on-surface">
            {format_uptime(@system_stats.uptime_hours)}
          </p>
        </.dm_card>

        <.dm_card>
          <:title>
            <div class="flex items-center gap-3">
              <div class="p-2 rounded-lg bg-warning/10 text-warning">
                <.dm_icon name="ui:database" class="w-6 h-6" />
              </div>
              <span>Database Size</span>
            </div>
          </:title>
          <p class="text-3xl font-bold text-on-surface">
            {@system_stats.database_size}
          </p>
        </.dm_card>
      </div>

      <!-- Connected Agents Section -->
      <.dm_card>
        <:title>
          <div class="flex justify-between items-center w-full">
            <span>Connected Agents</span>
            <.dm_link navigate="/admin/agents" class="text-sm font-medium">
              View All →
            </.dm_link>
          </div>
        </:title>
        <p :if={is_nil(@agents)}>Connection registry unavailable</p>
        <p :if={@agents == []}>No connected Agents on this Core.</p>
        <.data_grid_frame
          :if={@agents not in [nil, []]}
          id="connected-agents-grid"
          label="Connected agents"
          pinned_actions
        >
          <table class="table table-hover w-full">
            <thead>
              <tr>
                <th scope="col">Agent</th>
                <th scope="col">Status</th>
                <th scope="col">Last Seen</th>
                <th scope="col">IP Address</th>
                <th scope="col" class="data-grid-actions-cell">Actions</th>
              </tr>
            </thead>
            <tbody>
              <%= for agent <- Enum.take(@agents, 5) do %>
                <tr>
                  <td>
                    <div class="flex items-center gap-2">
                      <div class={"w-2 h-2 rounded-full #{status_color(agent.status)}"}></div>
                      <span class="font-medium">{agent.name}</span>
                    </div>
                  </td>
                  <td>
                    <.dm_badge variant={status_badge_dm_color(agent.status)} size="sm" pill>
                      {String.upcase(Atom.to_string(agent.status))}
                    </.dm_badge>
                  </td>
                  <td class="text-on-surface-variant">
                    {format_timestamp(agent.last_seen)}
                  </td>
                  <td>{agent.ip_address}</td>
                  <td class="data-grid-actions-cell whitespace-nowrap">
                    <div class="data-grid-row-actions">
                      <.grid_action
                        label="Disconnect"
                        icon="ui:connection-off"
                        class="text-error"
                        phx-click="disconnect_agent"
                        phx-value-id={agent.id}
                        data-confirm="Disconnect this session? The Agent can reconnect automatically."
                      />
                    </div>
                  </td>
                </tr>
              <% end %>
            </tbody>
          </table>
        </.data_grid_frame>
      </.dm_card>

      <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
        <.dm_card>
          <:title>
            <div class="flex items-center gap-2">
              <.dm_icon name="ui:file-text" class="w-5 h-5" />
              <span>Data Management</span>
            </div>
          </:title>
          <div class="space-y-3">
            <.dm_link navigate="/admin/secrets" class="btn btn-secondary w-full text-center block">
              Manage Secrets
            </.dm_link>
            <.dm_link navigate="/admin/audit" class="btn btn-secondary w-full text-center block">
              View Audit Logs
            </.dm_link>
          </div>
        </.dm_card>

        <.dm_card>
          <:title>
            <div class="flex items-center gap-2">
              <.dm_icon name="ui:chart-bar" class="w-5 h-5" />
              <span>Quick Stats</span>
            </div>
          </:title>
          <div class="space-y-2 text-sm">
            <div class="flex justify-between">
              <span class="text-on-surface-variant">Static Secrets:</span>
              <span class="font-medium text-on-surface">{@system_stats.static_secrets}</span>
            </div>
            <.dm_divider />
            <div class="flex justify-between">
              <span class="text-on-surface-variant">Dynamic Secrets:</span>
              <span class="font-medium text-on-surface">{@system_stats.dynamic_secrets}</span>
            </div>
            <.dm_divider />
            <div class="flex justify-between">
              <span class="text-on-surface-variant">Last Rotation:</span>
              <span class="font-medium text-on-surface">{@system_stats.last_rotation}</span>
            </div>
          </div>
        </.dm_card>
      </div>
    </div>
    """
  end

  # Private functions - Real data fetching from Core modules

  defp refresh(socket) do
    connections = AgentManagement.connections()
    {uptime_ms, _} = :erlang.statistics(:wall_clock)
    secrets = Secrets.get_secret_stats()

    stats = %{
      total_secrets: secrets.total,
      static_secrets: secrets.static,
      dynamic_secrets: secrets.dynamic,
      active_agents: if(connections, do: map_size(connections), else: "Unavailable"),
      uptime_hours: uptime_ms / 3_600_000,
      database_size: database_size(),
      last_rotation: last_rotation()
    }

    assign(socket, system_stats: stats, agents: AgentManagement.online(connections))
  end

  defp database_size do
    case Repo.query("SELECT pg_size_pretty(pg_database_size(current_database()))") do
      {:ok, %{rows: [[size]]}} -> size
      _ -> "Unavailable"
    end
  end

  defp last_rotation do
    case Repo.aggregate(RotationSchedule, :max, :last_rotation_at) do
      nil -> "Never"
      datetime -> DateTime.to_iso8601(datetime)
    end
  end

  defp status_color(:connected), do: "bg-success"
  defp status_color(:disconnected), do: "bg-outline"
  defp status_color(:error), do: "bg-error text-error-content"
  defp status_color(_), do: "bg-outline"

  defp status_badge_dm_color(:connected), do: "success"
  defp status_badge_dm_color(:disconnected), do: "secondary"
  defp status_badge_dm_color(:error), do: "error"
  defp status_badge_dm_color(_), do: "secondary"

  defp format_timestamp(nil), do: "Never"

  defp format_timestamp(datetime) do
    DateTime.diff(DateTime.utc_now() |> DateTime.truncate(:second), datetime, :second)
    |> format_relative_time()
  end

  defp format_relative_time(seconds) when seconds < 60, do: "#{seconds}s ago"
  defp format_relative_time(seconds) when seconds < 3600, do: "#{div(seconds, 60)}m ago"
  defp format_relative_time(seconds) when seconds < 86_400, do: "#{div(seconds, 3600)}h ago"
  defp format_relative_time(seconds), do: "#{div(seconds, 86_400)}d ago"

  defp format_uptime(nil), do: "Unknown"
  defp format_uptime(hours) when hours < 1, do: "< 1h"
  defp format_uptime(hours) when hours < 24, do: "#{Float.round(hours, 1)}h"
  defp format_uptime(hours) when hours < 168, do: "#{Float.round(hours / 24, 1)}d"
  defp format_uptime(hours), do: "#{Float.round(hours / 168, 1)}w"
end
