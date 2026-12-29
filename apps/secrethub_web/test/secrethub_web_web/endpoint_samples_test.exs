defmodule SecretHub.Web.EndpointSamplesTest do
  use ExUnit.Case, async: true

  alias SecretHub.Web.EndpointSamples

  test "bounded telemetry stores durations only and expires old observations" do
    table = :ets.new(:endpoint_test, [:set])
    assert EndpointSamples.snapshot(table) == %{count: 0, p95: nil, p99: nil}

    for ms <- 1..100 do
      duration = System.convert_time_unit(ms, :millisecond, :native)
      EndpointSamples.observe([], %{duration: duration}, %{private: "never-retain"}, table)
    end

    assert %{count: 100, p95: 95.0, p99: 99.0} = EndpointSamples.snapshot(table)
    refute inspect(:ets.tab2list(table), limit: :infinity) =~ "never-retain"
    for _ <- 1..600, do: EndpointSamples.observe([], %{duration: 0}, %{}, table)
    assert EndpointSamples.snapshot(table) == %{count: 512, p95: 0.0, p99: 0.0}
    :ets.insert(table, {0, System.monotonic_time(:millisecond) - 61_000, 10.0})
    assert EndpointSamples.snapshot(table).count == 511
    :ets.delete(table)
    assert EndpointSamples.snapshot(table).count == nil
  end
end
