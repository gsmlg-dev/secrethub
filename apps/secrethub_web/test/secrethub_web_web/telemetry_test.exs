defmodule SecretHub.Web.TelemetryTest do
  use ExUnit.Case, async: true

  alias SecretHub.Core.Agents.ConnectionManager
  alias SecretHub.Web.Telemetry

  test "connected gauge counts trusted Agent registrations and marks a missing registry" do
    event = [:secrethub, :agents, :connected]
    id = make_ref()
    :ok = :telemetry.attach(id, event, &__MODULE__.forward/4, self())
    on_exit(fn -> :telemetry.detach(id) end)
    server = start_supervised!({ConnectionManager, name: nil})
    assert :ok = Telemetry.measure_agent_connections(server)
    assert_receive {%{available: 1, count: 0}, %{}}
    assert :ok = ConnectionManager.register_connection(server, "host", "serial", self(), %{})
    assert :ok = Telemetry.measure_agent_connections(server)
    assert_receive {sample, metadata}
    assert sample == %{available: 1, count: 1}
    assert metadata == %{}
    assert :ok = ConnectionManager.unregister_connection(server, "host", :normal)
    assert :ok = Telemetry.measure_agent_connections(server)
    assert_receive {%{available: 1, count: 0}, %{}}
    stop_supervised!(ConnectionManager)
    assert :ok = Telemetry.measure_agent_connections(server)
    assert_receive {unavailable, %{}}
    assert unavailable == %{available: 0}
  end

  test "gauges subscribe to the emitted event and measurement" do
    metrics = Telemetry.metrics()

    for {event, measurement, tags} <- [
          {[:vm, :process_count], :count, []},
          {[:vm, :port_count], :count, []},
          {[:secrethub, :cache, :size], :bytes, [:cache_type]},
          {[:secrethub, :agents, :connected], :available, []},
          {[:secrethub, :agents, :connected], :count, []},
          {[:secrethub, :health, :readiness], :ready, [:service]},
          {[:secrethub, :health, :check], :passing, [:service, :check]}
        ] do
      assert Enum.any?(
               metrics,
               &match?(
                 %Elixir.Telemetry.Metrics.LastValue{
                   event_name: ^event,
                   measurement: ^measurement,
                   tags: ^tags
                 },
                 &1
               )
             )
    end

    assert :ok = Telemetry.measure_vm_metrics()
    assert :ok = Telemetry.measure_cache_stats()
  end

  def forward(_event, measurements, metadata, pid) when pid == self(),
    do: send(pid, {measurements, metadata})

  def forward(_, _, _, _), do: :ok
end
