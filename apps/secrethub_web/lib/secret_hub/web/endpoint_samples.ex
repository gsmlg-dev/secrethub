defmodule SecretHub.Web.EndpointSamples do
  @moduledoc """
  Per-node bounded sample of completed Phoenix requests.
  Stores only monotonic timestamps and durations, never request metadata.
  """

  use GenServer

  @capacity 512
  @window_ms 60_000

  def start_link(_opts), do: GenServer.start_link(__MODULE__, nil, name: __MODULE__)

  @impl true
  def init(_) do
    table = :ets.new(__MODULE__, [:named_table, :public, :set, write_concurrency: true])
    # A supervisor restart can leave the handler registered with a dead table.
    :telemetry.detach(__MODULE__)

    :ok =
      :telemetry.attach(__MODULE__, [:phoenix, :endpoint, :stop], &__MODULE__.observe/4, table)

    {:ok, table}
  end

  @impl true
  def terminate(_reason, _table), do: :telemetry.detach(__MODULE__)

  @doc false
  def observe(_event, %{duration: native}, _metadata, table)
      when is_integer(native) and native >= 0 do
    slot = :ets.update_counter(table, :cursor, {2, 1, @capacity - 1, 0}, {:cursor, -1})
    elapsed = System.convert_time_unit(native, :native, :microsecond) / 1000
    :ets.insert(table, {slot, System.monotonic_time(:millisecond), elapsed})
    :ok
  rescue
    ArgumentError -> :ok
  end

  def observe(_, _, _, _), do: :ok

  def snapshot(table \\ __MODULE__) do
    cutoff = System.monotonic_time(:millisecond) - @window_ms
    samples = for {_, at, ms} <- :ets.tab2list(table), at >= cutoff, do: ms
    sorted = Enum.sort(samples)
    n = length(sorted)
    %{count: n, p95: percentile(sorted, n, 95), p99: percentile(sorted, n, 99)}
  rescue
    ArgumentError -> %{count: nil, p95: nil, p99: nil}
  end

  defp percentile([], _, _), do: nil
  defp percentile(sorted, n, rank), do: Enum.at(sorted, div(n * rank + 99, 100) - 1)
end
