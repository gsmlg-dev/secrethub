defmodule SecretHub.Agent.HostCredentials.Timings do
  @moduledoc """
  Opt-in, lifetime counters for the owner-only credential_get qualification.

  Each stage records cumulative calls and elapsed microseconds. The handler
  starts in the supervised task and ends after the terminal journal write,
  which follows the socket send. Journal includes admission, attempt and
  release intent. Snapshot only after draining in-flight requests, since a
  reader can observe two counter updates at slightly different times.
  """
  @stages [:queue, :handler, :journal, :upstream, :send, :finish]
  @slots @stages |> Enum.with_index(1) |> Map.new(fn {stage, i} -> {stage, 2 * i - 1} end)

  def new, do: :counters.new(2 * length(@stages), [:atomics])

  def start(nil), do: nil
  def start(_counters), do: System.monotonic_time(:microsecond)

  def record(nil, _, _), do: :ok

  def record(counters, stage, started) do
    duration = max(System.monotonic_time(:microsecond) - started, 0)
    slot = Map.fetch!(@slots, stage)
    :counters.add(counters, slot + 1, duration)
    :counters.add(counters, slot, 1)
  end

  def measure(nil, _, fun), do: fun.()

  def measure(counters, stage, fun) do
    started = start(counters)
    result = fun.()
    record(counters, stage, started)
    result
  end

  def snapshot(counters) do
    Enum.reduce(@slots, %{}, fn {stage, slot}, acc ->
      acc
      |> Map.put("#{stage}_count", :counters.get(counters, slot))
      |> Map.put("#{stage}_us", :counters.get(counters, slot + 1))
    end)
  end
end
