defmodule SecretHub.Web.HealthAlertsLive do
  @moduledoc """
  LiveView for managing health alert configurations.

  Displays:
  - List of all configured alerts
  - Enable/disable alerts
  - View alert details
  - (Future: Create/edit/delete alerts)
  """

  use SecretHub.Web, :live_view
  require Logger
  alias SecretHub.Core.HealthAlerts

  @impl true
  def mount(_params, _session, socket) do
    socket =
      socket
      |> assign(:loading, true)
      |> load_alerts()

    {:ok, socket}
  end

  @impl true
  def handle_event("toggle_alert", %{"id" => id}, socket) do
    case HealthAlerts.get_alert(id) do
      {:ok, alert} ->
        result =
          if alert.enabled do
            HealthAlerts.disable_alert(id)
          else
            HealthAlerts.enable_alert(id)
          end

        case result do
          {:ok, _} ->
            {:noreply, load_alerts(socket)}

          {:error, _} ->
            {:noreply, put_flash(socket, :error, "Failed to toggle alert")}
        end

      {:error, _} ->
        {:noreply, put_flash(socket, :error, "Alert not found")}
    end
  end

  @impl true
  def handle_event("refresh", _params, socket) do
    {:noreply, load_alerts(socket)}
  end

  # Private helpers

  defp load_alerts(socket) do
    alerts = HealthAlerts.list_alerts()

    socket
    |> assign(:loading, false)
    |> assign(:alerts, alerts)
    |> assign(:error, nil)
  rescue
    e ->
      Logger.error("Failed to load alerts: #{Exception.message(e)}")

      socket
      |> assign(:loading, false)
      |> assign(:error, "Failed to load alerts")
  end

  defp alert_type_badge(type, assigns \\ %{}) do
    case type do
      "node_down" ->
        ~H"""
        <span class="badge badge-error">Node Down</span>
        """

      "high_cpu" ->
        ~H"""
        <span class="badge badge-warning">High CPU</span>
        """

      "high_memory" ->
        ~H"""
        <span class="badge badge-warning">High Memory</span>
        """

      "database_latency" ->
        ~H"""
        <span class="badge badge-info">DB Latency</span>
        """

      "vault_sealed" ->
        ~H"""
        <span class="badge badge-error">Vault Sealed</span>
        """

      _ ->
        assigns = assign(assigns, :type, type)

        ~H"""
        <span class="badge badge-ghost">{@type}</span>
        """
    end
  end

  defp format_threshold(nil, _), do: "N/A"

  defp format_threshold(value, operator) do
    "#{operator} #{value}"
  end

  defp format_channels([]), do: "None"

  defp format_channels(channels) do
    Enum.join(channels, ", ")
  end

  @impl true
  def render(assigns) do
    ~H"""
    <div class="container mx-auto p-6">
      <div class="flex justify-between items-center mb-6">
        <div>
          <h1 class="text-3xl font-bold">Health Alerts</h1>
          <p class="text-on-surface-variant mt-1">Configure and manage health monitoring alerts</p>
        </div>

        <div class="flex gap-2">
          <.link navigate={~p"/admin/cluster"} class="btn btn-outline">
            <.dm_icon name="ui:arrow-left" class="h-5 w-5" /> Back to Cluster
          </.link>

          <button phx-click="refresh" class="btn btn-primary">
            Refresh
          </button>
        </div>
      </div>

      <%= if @error do %>
        <div class="alert alert-error mb-6">
          <.dm_icon name="ui:close-circle" class="shrink-0 h-6 w-6" />
          <span>{@error}</span>
        </div>
      <% end %>

      <!-- Alerts List -->
      <div class="card bg-base-100 shadow-xl">
        <div class="card-body">
          <%= if Enum.any?(@alerts) do %>
            <.data_grid_frame id="health-alerts-grid" label="Health alerts" pinned_actions>
              <table class="table table-hover w-full">
                <thead>
                  <tr>
                    <th scope="col">Name</th>
                    <th scope="col">Type</th>
                    <th scope="col">Threshold</th>
                    <th scope="col">Cooldown</th>
                    <th scope="col">Channels</th>
                    <th scope="col">Last Triggered</th>
                    <th scope="col">Status</th>
                    <th scope="col" class="data-grid-actions-cell">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  <%= for alert <- @alerts do %>
                    <tr>
                      <td class="font-medium">{alert.name}</td>
                      <td>{alert_type_badge(alert.alert_type)}</td>
                      <td class="text-sm">
                        {format_threshold(alert.threshold_value, alert.threshold_operator)}
                      </td>
                      <td class="text-sm">{alert.cooldown_minutes} min</td>
                      <td class="text-sm">{format_channels(alert.notification_channels)}</td>
                      <td class="text-sm">
                        <%= if alert.last_triggered_at do %>
                          {Calendar.strftime(alert.last_triggered_at, "%Y-%m-%d %H:%M")}
                        <% else %>
                          Never
                        <% end %>
                      </td>
                      <td>
                        <%= if alert.enabled do %>
                          <span class="badge badge-success">Enabled</span>
                        <% else %>
                          <span class="badge badge-ghost">Disabled</span>
                        <% end %>
                      </td>
                      <td class="data-grid-actions-cell whitespace-nowrap">
                        <div class="data-grid-row-actions">
                          <.grid_action
                            label={if alert.enabled, do: "Disable", else: "Enable"}
                            icon={if alert.enabled, do: "ui:disable", else: "ui:enable"}
                            phx-click="toggle_alert"
                            phx-value-id={alert.id}
                          />
                        </div>
                      </td>
                    </tr>
                  <% end %>
                </tbody>
              </table>
            </.data_grid_frame>
          <% else %>
            <div class="alert alert-info">
              <.dm_icon name="ui:info-circle" class="shrink-0 w-6 h-6" />
              <span>No health alerts configured yet.</span>
            </div>
          <% end %>
        </div>
      </div>

      <!-- Info Card -->
      <div class="card bg-base-200 shadow-xl mt-6">
        <div class="card-body">
          <h2 class="card-title">About Health Alerts</h2>
          <p class="text-sm text-on-surface-variant">
            Health alerts monitor node metrics and trigger notifications when thresholds are exceeded.
            Configure alerts to be notified of issues before they impact your system.
          </p>

          <div class="mt-4">
            <h3 class="font-semibold mb-2">Available Alert Types:</h3>
            <ul class="list-disc list-inside text-sm space-y-1">
              <li><strong>Node Down:</strong> Triggers when a node stops sending heartbeats</li>
              <li><strong>High CPU:</strong> Triggers when CPU usage exceeds threshold</li>
              <li><strong>High Memory:</strong> Triggers when memory usage exceeds threshold</li>
              <li><strong>DB Latency:</strong> Triggers when database latency exceeds threshold</li>
              <li><strong>Vault Sealed:</strong> Triggers when vault becomes sealed</li>
            </ul>
          </div>

          <div class="alert alert-warning mt-4">
            <.dm_icon name="ui:warning-triangle" class="shrink-0 h-6 w-6" />
            <span>
              Alert creation UI coming soon. For now, alerts can be configured via the database or API.
            </span>
          </div>
        </div>
      </div>
    </div>
    """
  end
end
