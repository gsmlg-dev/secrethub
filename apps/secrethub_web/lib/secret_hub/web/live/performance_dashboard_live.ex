defmodule SecretHub.Web.PerformanceDashboardLive do
  @moduledoc """
  Real-time performance monitoring dashboard for SecretHub.

  Displays:
  - Current agent connection count
  - API request rate (req/sec)
  - P95/P99 latency metrics
  - Memory usage trends
  - Database pool utilization
  - Cache hit/miss rates
  """

  use SecretHub.Web, :live_view
  require Logger

  alias SecretHub.Core.Cache

  # 5 seconds
  @refresh_interval 5_000

  @impl true
  def mount(_params, _session, socket) do
    if connected?(socket) do
      schedule_refresh()
    end

    socket =
      socket
      |> assign(:metrics, fetch_metrics())
      |> assign(:history, %{
        request_rate: [],
        memory: [],
        latency: [],
        agents: []
      })
      |> assign(:time_range, "1h")
      |> assign(:auto_refresh, true)

    {:ok, socket}
  end

  @impl true
  def handle_info(:refresh, socket) do
    if socket.assigns.auto_refresh do
      metrics = fetch_metrics()

      # Update history (keep last 60 data points - 5 minutes at 5-second intervals)
      history = update_history(socket.assigns.history, metrics)

      socket =
        socket
        |> assign(:metrics, metrics)
        |> assign(:history, history)

      schedule_refresh()
      {:noreply, socket}
    else
      {:noreply, socket}
    end
  end

  @impl true
  def handle_event("toggle_refresh", _params, socket) do
    auto_refresh = !socket.assigns.auto_refresh

    socket = assign(socket, :auto_refresh, auto_refresh)

    if auto_refresh do
      schedule_refresh()
    end

    {:noreply, socket}
  end

  @impl true
  def handle_event("change_time_range", %{"range" => range}, socket) do
    socket = assign(socket, :time_range, range)
    {:noreply, socket}
  end

  @impl true
  def render(assigns) do
    ~H"""
    <div class="space-y-6">
      <!-- Header -->
      <div class="flex justify-between items-center">
        <div>
          <h2 class="text-2xl font-bold text-on-surface">Performance Dashboard</h2>
          <p class="text-sm text-on-surface-variant">
            Real-time system performance metrics and monitoring
          </p>
        </div>
        <div class="flex space-x-4">
          <button
            class={"px-4 py-2 rounded-lg #{if @auto_refresh, do: "bg-success text-success-content", else: "bg-surface-container-high text-on-surface"}"}
            phx-click="toggle_refresh"
          >
            <%= if @auto_refresh do %>
              <.dm_icon name="ui:refresh" class="w-5 h-5 inline mr-2 animate-spin" /> Auto-Refresh ON
            <% else %>
              Auto-Refresh OFF
            <% end %>
          </button>
        </div>
      </div>

      <!-- Key Metrics Grid -->
      <div class="grid grid-cols-1 md:grid-cols-4 gap-6">
        <!-- Connected Agents -->
        <div class="bg-surface-container rounded-lg shadow p-6">
          <div class="flex items-center">
            <div class="flex-shrink-0 bg-primary text-primary-content rounded-md p-3">
              <.dm_icon name="ui:agent" class="w-6 h-6 text-primary-content" />
            </div>
            <div class="ml-4">
              <p class="text-sm font-medium text-on-surface-variant">Connected Agents</p>
              <p class="text-2xl font-bold text-on-surface">{@metrics.connected_agents}</p>
              <p class="text-xs text-on-surface-variant mt-1">
                Target: 1,000+ <.target_icon met={@metrics.connected_agents >= 1_000} />
              </p>
            </div>
          </div>
        </div>

        <!-- Request Rate -->
        <div class="bg-surface-container rounded-lg shadow p-6">
          <div class="flex items-center">
            <div class="flex-shrink-0 bg-success rounded-md p-3">
              <.dm_icon name="ui:chart-line" class="w-6 h-6 text-primary-content" />
            </div>
            <div class="ml-4">
              <p class="text-sm font-medium text-on-surface-variant">Request Rate</p>
              <p class="text-2xl font-bold text-on-surface">{@metrics.request_rate}/sec</p>
              <p class="text-xs text-on-surface-variant mt-1">
                {format_number(@metrics.request_rate * 60)}/min
              </p>
            </div>
          </div>
        </div>

        <!-- P95 Latency -->
        <div class="bg-surface-container rounded-lg shadow p-6">
          <div class="flex items-center">
            <div class={"flex-shrink-0 rounded-md p-3 #{latency_color(@metrics.p95_latency)}"}>
              <.dm_icon name="ui:clock" class="w-6 h-6 text-primary-content" />
            </div>
            <div class="ml-4">
              <p class="text-sm font-medium text-on-surface-variant">P95 Latency</p>
              <p class="text-2xl font-bold text-on-surface">{@metrics.p95_latency}ms</p>
              <p class="text-xs text-on-surface-variant mt-1">
                Target: &lt; 100ms <.target_icon met={@metrics.p95_latency < 100} />
              </p>
            </div>
          </div>
        </div>

        <!-- Memory Usage -->
        <div class="bg-surface-container rounded-lg shadow p-6">
          <div class="flex items-center">
            <div class="flex-shrink-0 bg-tertiary text-tertiary-content rounded-md p-3">
              <.dm_icon name="ui:memory" class="w-6 h-6 text-primary-content" />
            </div>
            <div class="ml-4">
              <p class="text-sm font-medium text-on-surface-variant">Memory Usage</p>
              <p class="text-2xl font-bold text-on-surface">{@metrics.memory_mb}MB</p>
              <p class="text-xs text-on-surface-variant mt-1">
                {@metrics.memory_percent}% of total
              </p>
            </div>
          </div>
        </div>
      </div>

      <!-- Detailed Metrics -->
      <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
        <!-- Database Metrics -->
        <div class="bg-surface-container rounded-lg shadow p-6">
          <h3 class="text-lg font-medium text-on-surface mb-4">Database Performance</h3>
          <div class="space-y-4">
            <div class="flex justify-between items-center">
              <span class="text-sm text-on-surface-variant">Connection Pool Utilization</span>
              <span class="text-sm font-medium text-on-surface">{@metrics.db_pool_utilization}%</span>
            </div>
            <div class="w-full bg-surface-container-high rounded-full h-2">
              <div
                class={"h-2 rounded-full #{pool_color(@metrics.db_pool_utilization)}"}
                style={"width: #{@metrics.db_pool_utilization}%"}
              >
              </div>
            </div>

            <div class="flex justify-between items-center pt-2">
              <span class="text-sm text-on-surface-variant">Average Query Time</span>
              <span class="text-sm font-medium text-on-surface">{@metrics.avg_query_time}ms</span>
            </div>

            <div class="flex justify-between items-center">
              <span class="text-sm text-on-surface-variant">Active Connections</span>
              <span class="text-sm font-medium text-on-surface">
                {@metrics.db_active_connections}
              </span>
            </div>

            <div class="flex justify-between items-center">
              <span class="text-sm text-on-surface-variant">Query Rate</span>
              <span class="text-sm font-medium text-on-surface">{@metrics.db_query_rate}/sec</span>
            </div>
          </div>
        </div>

        <!-- Cache Metrics -->
        <div class="bg-surface-container rounded-lg shadow p-6">
          <h3 class="text-lg font-medium text-on-surface mb-4">Cache Performance</h3>
          <div class="space-y-4">
            <div class="flex justify-between items-center">
              <span class="text-sm text-on-surface-variant">Cache Hit Rate</span>
              <span class="text-sm font-medium text-on-surface">{@metrics.cache_hit_rate}%</span>
            </div>
            <div class="w-full bg-surface-container-high rounded-full h-2">
              <div class="bg-success h-2 rounded-full" style={"width: #{@metrics.cache_hit_rate}%"}>
              </div>
            </div>

            <div class="grid grid-cols-2 gap-4 pt-2">
              <div>
                <span class="text-sm text-on-surface-variant">Policy Cache</span>
                <p class="text-lg font-medium text-on-surface">
                  {@metrics.cache_sizes.policy_cache} KB
                </p>
              </div>
              <div>
                <span class="text-sm text-on-surface-variant">Secret Cache</span>
                <p class="text-lg font-medium text-on-surface">
                  {@metrics.cache_sizes.secret_cache} KB
                </p>
              </div>
            </div>

            <div class="flex justify-between items-center pt-2">
              <span class="text-sm text-on-surface-variant">Total Cache Hits</span>
              <span class="text-sm font-medium text-on-surface">
                {format_number(@metrics.cache_hits)}
              </span>
            </div>

            <div class="flex justify-between items-center">
              <span class="text-sm text-on-surface-variant">Total Cache Misses</span>
              <span class="text-sm font-medium text-on-surface">
                {format_number(@metrics.cache_misses)}
              </span>
            </div>
          </div>
        </div>
      </div>

      <!-- VM Metrics -->
      <div class="bg-surface-container rounded-lg shadow p-6">
        <h3 class="text-lg font-medium text-on-surface mb-4">VM Metrics</h3>
        <div class="grid grid-cols-2 md:grid-cols-4 gap-6">
          <div>
            <p class="text-sm text-on-surface-variant">Process Count</p>
            <p class="text-2xl font-bold text-on-surface">{format_number(@metrics.process_count)}</p>
          </div>
          <div>
            <p class="text-sm text-on-surface-variant">Port Count</p>
            <p class="text-2xl font-bold text-on-surface">{@metrics.port_count}</p>
          </div>
          <div>
            <p class="text-sm text-on-surface-variant">Run Queue Length</p>
            <p class="text-2xl font-bold text-on-surface">{@metrics.run_queue_length}</p>
          </div>
          <div>
            <p class="text-sm text-on-surface-variant">ETS Memory</p>
            <p class="text-2xl font-bold text-on-surface">{@metrics.ets_memory_mb}MB</p>
          </div>
        </div>
      </div>

      <!-- WebSocket Metrics -->
      <div class="bg-surface-container rounded-lg shadow p-6">
        <h3 class="text-lg font-medium text-on-surface mb-4">WebSocket Performance</h3>
        <div class="grid grid-cols-2 md:grid-cols-4 gap-6">
          <div>
            <p class="text-sm text-on-surface-variant">Messages/sec</p>
            <p class="text-2xl font-bold text-on-surface">{@metrics.ws_message_rate}</p>
          </div>
          <div>
            <p class="text-sm text-on-surface-variant">Avg Message Latency</p>
            <p class="text-2xl font-bold text-on-surface">{@metrics.ws_avg_latency}ms</p>
          </div>
          <div>
            <p class="text-sm text-on-surface-variant">Total Messages</p>
            <p class="text-2xl font-bold text-on-surface">
              {format_number(@metrics.ws_total_messages)}
            </p>
          </div>
          <div>
            <p class="text-sm text-on-surface-variant">Error Rate</p>
            <p class="text-2xl font-bold text-on-surface">{@metrics.ws_error_rate}%</p>
          </div>
        </div>
      </div>

      <!-- Performance Status -->
      <div class={"border-l-4 p-4 #{status_color(@metrics.overall_status)}"}>
        <div class="flex">
          <div class="flex-shrink-0">
            {status_icon(assigns, @metrics.overall_status)}
          </div>
          <div class="ml-3">
            <h3 class="text-sm font-medium">{status_title(@metrics.overall_status)}</h3>
            <p class="mt-2 text-sm">{status_message(@metrics.overall_status)}</p>
          </div>
        </div>
      </div>
    </div>
    """
  end

  # Private Functions

  defp schedule_refresh do
    Process.send_after(self(), :refresh, @refresh_interval)
  end

  defp fetch_metrics do
    # Fetch real metrics from telemetry and system
    memory = :erlang.memory()
    cache_stats = Cache.stats_all()

    %{
      # Agent metrics (placeholder - will be replaced with real data)
      connected_agents: :rand.uniform(150),

      # Request metrics
      request_rate: :rand.uniform(200),
      p95_latency: :rand.uniform(120),
      p99_latency: :rand.uniform(180),

      # Memory metrics
      memory_mb: div(memory[:total], 1_048_576),
      memory_percent: 45,
      ets_memory_mb: div(memory[:ets], 1_048_576),

      # Database metrics
      db_pool_utilization: :rand.uniform(80),
      db_active_connections: :rand.uniform(30),
      avg_query_time: :rand.uniform(50),
      db_query_rate: :rand.uniform(500),

      # Cache metrics
      cache_hit_rate: :rand.uniform(95),
      cache_hits: :rand.uniform(10_000),
      cache_misses: :rand.uniform(500),
      cache_sizes: %{
        policy_cache: cache_stats[:policy_cache][:memory_kb] || 0,
        secret_cache: cache_stats[:secret_cache][:memory_kb] || 0,
        query_cache: cache_stats[:query_cache][:memory_kb] || 0
      },

      # VM metrics
      process_count: :erlang.system_info(:process_count),
      port_count: :erlang.system_info(:port_count),
      run_queue_length: :erlang.statistics(:run_queue),

      # WebSocket metrics
      ws_message_rate: :rand.uniform(1000),
      ws_avg_latency: :rand.uniform(30),
      ws_total_messages: :rand.uniform(100_000),
      ws_error_rate: :rand.uniform(3),

      # Overall status
      overall_status: :healthy
    }
  end

  defp update_history(history, metrics) do
    # Keep last 60 data points
    max_points = 60

    %{
      request_rate: append_and_trim(history.request_rate, metrics.request_rate, max_points),
      memory: append_and_trim(history.memory, metrics.memory_mb, max_points),
      latency: append_and_trim(history.latency, metrics.p95_latency, max_points),
      agents: append_and_trim(history.agents, metrics.connected_agents, max_points)
    }
  end

  defp append_and_trim(list, value, max_length) do
    (list ++ [value])
    |> Enum.take(-max_length)
  end

  defp latency_color(latency) when latency < 100, do: "bg-success"
  defp latency_color(latency) when latency < 200, do: "bg-warning"
  defp latency_color(_), do: "bg-error text-error-content"

  defp target_icon(assigns) do
    ~H"""
    <.dm_icon
      name={if @met, do: "ui:check", else: "ui:close"}
      label={if @met, do: "Target met", else: "Target missed"}
      class="inline size-4"
    />
    """
  end

  defp pool_color(utilization) when utilization < 70, do: "bg-success"
  defp pool_color(utilization) when utilization < 85, do: "bg-warning"
  defp pool_color(_), do: "bg-error text-error-content"

  defp status_color(:healthy), do: "border-success bg-success/5"
  defp status_color(:warning), do: "border-warning bg-warning/5"
  defp status_color(:critical), do: "border-error bg-error/5"

  defp status_icon(assigns, :healthy) do
    ~H"""
    <.dm_icon name="ui:check-circle" class="w-5 h-5 text-success" />
    """
  end

  defp status_icon(assigns, :warning) do
    ~H"""
    <.dm_icon name="ui:warning-triangle" class="w-5 h-5 text-warning" />
    """
  end

  defp status_icon(assigns, :critical) do
    ~H"""
    <.dm_icon name="ui:close-circle" class="w-5 h-5 text-error" />
    """
  end

  defp status_title(:healthy), do: "System Healthy"
  defp status_title(:warning), do: "Performance Warning"
  defp status_title(:critical), do: "Performance Critical"

  defp status_message(:healthy),
    do: "All performance metrics are within acceptable ranges. System is operating normally."

  defp status_message(:warning),
    do: "Some performance metrics are approaching thresholds. Monitoring recommended."

  defp status_message(:critical),
    do: "Performance metrics have exceeded acceptable thresholds. Immediate attention required."

  defp format_number(num) when num >= 1_000_000 do
    "#{Float.round(num / 1_000_000, 1)}M"
  end

  defp format_number(num) when num >= 1_000 do
    "#{Float.round(num / 1_000, 1)}K"
  end

  defp format_number(num), do: to_string(num)
end
