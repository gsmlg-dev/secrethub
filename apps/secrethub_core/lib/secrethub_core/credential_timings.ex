defmodule SecretHub.Core.CredentialTimings do
  @moduledoc """
  Optional, fixed-cardinality timings for credential reads and Agent audit uploads.

  Measurements are scoped to the calling channel process. Only numeric
  counters survive the call. Stages overlap, in particular SQL time includes
  advisory lock calls. No request, SQL text, parameter or result is retained.
  """
  alias SecretHub.Core.Repo

  @stages ~w(read principal identity policies decision effect observation chain
             query queue access_lock append_lock batch batch_query batch_queue
             batch_access_lock batch_append_lock batch_admission namespace_lock batch_namespace_lock
             read_admission append_window)a
  @slots @stages |> Enum.with_index() |> Map.new(fn {stage, i} -> {stage, 3 * i + 1} end)
  @scope {__MODULE__, :scope}
  @append_start {__MODULE__, :append_start}

  @doc false
  def install do
    counters = :counters.new(map_size(@slots) * 3, [:atomics])
    event = Keyword.fetch!(Repo.config(), :telemetry_prefix) ++ [:query]
    :ok = :telemetry.attach(__MODULE__, event, &__MODULE__.on_query/4, nil)
    :persistent_term.put(__MODULE__, counters)
  end

  @doc false
  def uninstall do
    :persistent_term.erase(__MODULE__)
    :telemetry.detach(__MODULE__)
    :ok
  end

  def snapshot do
    case :persistent_term.get(__MODULE__, nil) do
      nil ->
        []

      counters ->
        for stage <- @stages do
          i = Map.fetch!(@slots, stage)

          {stage, :counters.get(counters, i), :counters.get(counters, i + 1),
           :counters.get(counters, i + 2)}
        end
    end
  end

  def admission(stage, fun) when stage in [:read_admission, :batch_admission] do
    case :persistent_term.get(__MODULE__, nil) do
      nil -> fun.()
      counters -> timed(counters, stage, fun)
    end
  end

  def run(scope, fun) when scope in [:read, :batch] do
    case :persistent_term.get(__MODULE__, nil) do
      nil -> fun.()
      counters -> scoped(counters, scope, fun)
    end
  end

  defp scoped(counters, scope, fun) do
    previous = Process.put(@scope, {scope, counters})
    old_start = Process.delete(@append_start)

    try do
      timed(counters, scope, fun)
    after
      if start = Process.delete(@append_start) do
        add(counters, :append_window, System.monotonic_time() - start)
      end

      if old_start, do: Process.put(@append_start, old_start)
      if previous, do: Process.put(@scope, previous), else: Process.delete(@scope)
    end
  end

  def measure(stage, fun) do
    case Process.get(@scope) do
      {:read, counters} -> timed(counters, stage, fun)
      _ -> fun.()
    end
  end

  defp timed(counters, stage, fun) do
    start = System.monotonic_time()

    try do
      fun.()
    after
      add(counters, stage, System.monotonic_time() - start)
    end
  end

  @doc false
  def on_query(_, measurements, metadata, _) do
    case Process.get(@scope) do
      nil -> :ok
      {scope, counters} -> sql(scope, counters, measurements, metadata.options)
    end
  end

  defp sql(scope, counters, measurements, options) do
    case measurements do
      %{queue_time: queued} ->
        add(counters, if(scope == :read, do: :queue, else: :batch_queue), queued)

      _ ->
        :ok
    end

    if duration = measurements[:query_time] do
      add(counters, if(scope == :read, do: :query, else: :batch_query), duration)

      lock_call(counters, scope, options, duration)
    end
  end

  defp lock_call(counters, scope, options, duration) do
    case {scope, options} do
      {:read, [qualification: :namespace_lock]} ->
        add(counters, :namespace_lock, duration)

      {:batch, [qualification: :namespace_lock]} ->
        add(counters, :batch_namespace_lock, duration)

      {:read, [qualification: :access_lock]} ->
        add(counters, :access_lock, duration)

      {:read, [qualification: :append_lock]} ->
        # From the first lock call's return to the channel result, including
        # commit and reply construction, excluding the initial lock wait.
        unless Process.get(@append_start), do: Process.put(@append_start, System.monotonic_time())
        add(counters, :append_lock, duration)

      {:batch, [qualification: :access_lock]} ->
        add(counters, :batch_access_lock, duration)

      {:batch, [qualification: :append_lock]} ->
        add(counters, :batch_append_lock, duration)

      _ ->
        :ok
    end
  end

  defp add(counters, stage, elapsed) do
    i = Map.fetch!(@slots, stage)
    us = System.convert_time_unit(elapsed, :native, :microsecond)
    :counters.add(counters, i + 1, us)
    if us >= 100_000, do: :counters.add(counters, i + 2, 1)
    :counters.add(counters, i, 1)
  end
end
