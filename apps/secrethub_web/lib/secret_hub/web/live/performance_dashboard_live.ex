defmodule SecretHub.Web.PerformanceDashboardLive do
  @moduledoc "Live local registry, endpoint, cache and BEAM measurements."

  use SecretHub.Web, :live_view

  alias SecretHub.Core.Cache
  alias SecretHub.Web.{AgentManagement, EndpointSamples}

  @impl true
  def mount(_params, _session, socket) do
    if connected?(socket), do: :timer.send_interval(5_000, :refresh)
    {:ok, assign(socket, metrics: fetch_metrics(), auto_refresh: true)}
  end

  @impl true
  def handle_info(:refresh, socket) do
    {:noreply,
     if(socket.assigns.auto_refresh, do: assign(socket, :metrics, fetch_metrics()), else: socket)}
  end

  @impl true
  def handle_event("toggle_refresh", _params, socket) do
    handle_info(:refresh, update(socket, :auto_refresh, &(!&1)))
  end

  @impl true
  def render(assigns) do
    ~H"""
    <div class="space-y-6">
      <div class="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 class="text-2xl font-bold">Performance Dashboard</h2>
          <p class="text-sm text-on-surface-variant">This Core node · {@metrics.measured_at}</p>
        </div>
        <button
          class="btn btn-secondary"
          phx-click="toggle_refresh"
          aria-pressed={to_string(@auto_refresh)}
        >
          {if @auto_refresh, do: "Pause refresh", else: "Resume refresh"}
        </button>
      </div>

      <div class="grid gap-4 md:grid-cols-2">
        <.dm_card>
          <:title>
            <.dm_icon name="brand:secrethub-agent" variant="mono" class="inline size-6 mr-2" />
            Connected Agents
          </:title>
          <p class="text-2xl font-bold">{@metrics.connected_agents || "Unavailable"}</p>
          <p :if={is_integer(@metrics.connected_agents)} class="text-sm">
            Reference load 1,000+ <.target_icon met={@metrics.connected_agents >= 1_000} />
          </p>
        </.dm_card>
        <.dm_card>
          <:title>Phoenix endpoint latency</:title>
          <p class="text-2xl font-bold">P95 {latency(@metrics.p95_latency)}</p>
          <p>P99 {latency(@metrics.p99_latency)}</p>
          <p :if={is_number(@metrics.p95_latency)}>
            Target &lt; 100 ms <.target_icon met={@metrics.p95_latency < 100} />
          </p>
          <p class="text-sm text-on-surface-variant">
            Last 60 seconds · {@metrics.sample_count || "Unavailable"} samples · latest 512 completions
          </p>
        </.dm_card>
        <.dm_card>
          <:title>BEAM</:title>
          <dl class="grid grid-cols-2 gap-2">
            <dt>Memory</dt><dd>{@metrics.memory_mb} MiB</dd>
            <dt>Processes</dt><dd>{@metrics.process_count}</dd>
            <dt>Ports</dt><dd>{@metrics.port_count}</dd>
            <dt>Run queue</dt><dd>{@metrics.run_queue_length}</dd>
          </dl>
        </.dm_card>
        <.dm_card>
          <:title>Local cache</:title>
          <div :for={{name, stats} <- @metrics.caches} class="flex justify-between gap-2">
            <span>{name}</span>
            <span :if={stats}>{stats.size} entries · {stats.memory_kb} KiB</span>
            <span :if={is_nil(stats)}>Unavailable</span>
          </div>
        </.dm_card>
      </div>
    </div>
    """
  end

  defp fetch_metrics do
    requests = EndpointSamples.snapshot()
    connections = AgentManagement.connections()

    %{
      measured_at: DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601(),
      connected_agents: connections && map_size(connections),
      sample_count: requests.count,
      p95_latency: requests.p95,
      p99_latency: requests.p99,
      memory_mb: Float.round(:erlang.memory(:total) / 1_048_576, 2),
      process_count: :erlang.system_info(:process_count),
      port_count: :erlang.system_info(:port_count),
      run_queue_length: :erlang.statistics(:run_queue),
      caches:
        Enum.map(Cache.stats_all(), fn {name, stats} -> {name, cache_measurement(stats)} end)
    }
  end

  defp cache_measurement(%{memory_kb: _} = measurement), do: measurement
  defp cache_measurement(_), do: nil

  defp latency(nil), do: "Unavailable"
  defp latency(ms), do: "#{ms} ms"

  defp target_icon(assigns) do
    ~H"""
    <.dm_icon
      name={if @met, do: "ui:check", else: "ui:close"}
      label={if @met, do: "Target met", else: "Target missed"}
      class="inline size-4"
    />
    """
  end
end
