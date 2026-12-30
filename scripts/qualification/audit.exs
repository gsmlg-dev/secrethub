defmodule SecretHub.Qualification.Audit do
  @moduledoc """
  Exercise the real signed audit and retention APIs on a new local test database.
  See docs/testing/audit-performance.md for inputs, limits and report semantics.
  """

  alias SecretHub.Core.{AccessAudit, Audit, Preflight, Repo}
  alias SecretHub.Core.AccessAudit.{Observation, Request}
  alias SecretHub.Shared.Schemas.AuditLog

  @samples 100
  @batch 10
  @actor "qualification-history"
  @pool_size 4
  @measurement {__MODULE__, :append}

  def run do
    # Fail before starting a database pool when configuration is ambiguous.
    :test = Mix.env()
    # This standalone Mix VM has no application log sinks. Query debug output
    # would include per-row hashes and distort the workload.
    Logger.configure(level: :emergency)
    :test = Application.fetch_env!(:secrethub_core, :env)

    %URI{scheme: scheme, host: "127.0.0.1", path: "/secrethub_test", query: nil} =
      URI.parse(System.fetch_env!("DATABASE_TEST_URL"))

    true = scheme in ["postgres", "postgresql"]
    config = Repo.config()
    "secrethub_test" = config[:database]
    "127.0.0.1" = config[:hostname]
    "secrethub" = config[:username]
    nil = config[:socket_dir]
    nil = config[:url]
    count = input("SH_AUDIT_ROWS", "10000", 1000..1_000_000)
    retention = input("SH_AUDIT_RETENTION_ROWS", "100", 10..10_000)
    writers = input("SH_AUDIT_WRITERS", "1", 1..8)
    contention_rows = input("SH_AUDIT_CONTENTION_ROWS", "100", 10..1000)
    0 = rem(retention, @batch)

    Application.put_env(:secrethub_core, :audit_hmac_key_id, "qualification")
    Application.put_env(:secrethub_core, :audit_hmac_secret, :crypto.strong_rand_bytes(32))
    Application.put_env(:secrethub_core, :audit_hmac_verification_keys, %{})
    {:ok, _} = Application.ensure_all_started(:secrethub_core)
    admin_opts = Keyword.take(config, [:hostname, :port, :username, :password, :database])
    {:ok, admin} = Postgrex.start_link(admin_opts)

    try do
      %{rows: [["secrethub_test", "secrethub"]]} =
        Postgrex.query!(admin, "SELECT current_database(), current_user", [])

      result = isolated(admin, fn -> benchmark(count, retention) end)

      if writers == 1 do
        result
      else
        # Keep contention writes and their instrumentation outside all
        # capacity, retention, search and signature timing measurements.
        diagnostic = isolated(admin, fn -> contention(writers, contention_rows) end)
        Map.put(result, :contention, diagnostic)
      end
    after
      GenServer.stop(admin)
    end
  end

  defp input(name, default, range) do
    {value, ""} = Integer.parse(System.get_env(name, default))
    true = value in range
    value
  end

  defp isolated(admin, benchmark) do
    # The generated database name is never read from arguments or the environment.
    database =
      "secrethub_qualification_" <> Base.encode16(:crypto.strong_rand_bytes(10), case: :lower)

    Postgrex.query!(admin, "CREATE DATABASE " <> database <> " TEMPLATE template0", [],
      timeout: 60_000
    )

    try do
      {:ok, pool} =
        Repo.start_link(
          database: database,
          pool: DBConnection.ConnectionPool,
          pool_size: @pool_size,
          log: false
        )

      try do
        %{rows: [[^database, "secrethub"]]} =
          Repo.query!("SELECT current_database(), current_user")

        Ecto.Migrator.run(Repo, Application.app_dir(:secrethub_core, "priv/repo/migrations"), :up,
          all: true,
          log: false
        )

        0 = Repo.aggregate(AuditLog, :count)
        0 = Repo.aggregate(Request, :count)
        benchmark.()
      after
        Supervisor.stop(pool)
      end
    after
      Postgrex.query!(admin, "DROP DATABASE " <> database, [], timeout: 60_000)
    end
  end

  defp benchmark(count, retention) do
    %{rows: [[version]]} = Repo.query!("SHOW server_version_num")
    initial_size = storage()
    {append_us, oldest} = :timer.tc(fn -> append(count) end)
    after_append = storage()
    {access_us, request_id} = :timer.tc(fn -> observe(retention) end)
    after_access = storage()
    initial = count + retention
    ^initial = Repo.aggregate(AuditLog, :count)
    Repo.query!("ANALYZE audit_logs")
    %{rows: [[bytes]]} = Repo.query!("SELECT pg_database_size(current_database())")
    search = searches(oldest, count)
    indexed = indexed_history?(oldest)
    {:ok, [_]} = AccessAudit.timeline("core", request_id)
    before_us = verify()
    # Age only request projections. Signed records are never rewritten.
    old = DateTime.add(DateTime.utc_now(), -40, :day)
    {^retention, _} = Repo.update_all(Request, set: [last_received_at: old])
    batches = div(retention, @batch)
    before_prune = storage()
    {prune_us, :ok} = :timer.tc(fn -> Enum.each(1..batches, fn _ -> prune() end) end)
    after_prune = storage()
    {:ok, %{observations: 0, requests: 0}} = AccessAudit.prune(enabled: true)
    {:error, :raw_expired} = AccessAudit.timeline("core", request_id)
    0 = Repo.aggregate(Observation, :count)
    ^retention = Repo.aggregate(Request, :count)
    %{rows: [[^retention]]} = Repo.query!("SELECT count(*) FROM access_audit_chain_checkpoints")
    final = count + batches
    ^final = Repo.aggregate(AuditLog, :count)
    true = Audit.get_last_audit_entry().sequence_number == initial + batches
    after_us = verify()
    {expiry_us, expiry_growth} = expire_aggregates(retention, batches)
    0 = Repo.aggregate(Request, :count)
    {:error, :raw_expired} = AccessAudit.timeline("core", request_id)
    true = Repo.aggregate(AuditLog, :count) == final + batches
    expired_us = verify()

    %{
      postgres_version: version,
      database_bytes_before_prune: bytes,
      storage: %{
        initial_database_bytes: initial_size.database_bytes,
        append: growth(initial_size, after_append),
        access_observations: growth(after_append, after_access),
        prune: growth(before_prune, after_prune),
        expire_aggregates: expiry_growth
      },
      append: timing(count, append_us),
      access_observations: timing(retention, access_us),
      search: search,
      historical_plan_uses_index: indexed,
      verify_before: timing(initial, before_us),
      prune: Map.put(timing(retention, prune_us), :batches, batches),
      verify_after: timing(initial + batches, after_us),
      expire_aggregates: timing(retention, expiry_us),
      verify_after_aggregate_expiry: timing(initial + 2 * batches, expired_us),
      remaining_audit_rows: final + batches,
      retained_checkpoints: retention
    }
  end

  # Measure allocated leaf relations. The partitioned parent has no rows.
  # WAL insertion distance covers the whole disposable PostgreSQL cluster.
  defp storage do
    sql = """
    SELECT pg_database_size(current_database()),
           sum(pg_table_size(relid))::bigint, sum(pg_indexes_size(relid))::bigint,
           pg_wal_lsn_diff(pg_current_wal_insert_lsn(), '0/0')::bigint
    FROM pg_partition_tree('audit_logs') WHERE isleaf
    """

    %{rows: [[database, tables, indexes, wal]]} = Repo.query!(sql)

    %{
      database_bytes: database,
      audit_table_bytes: tables,
      audit_index_bytes: indexes,
      cluster_wal_bytes: wal
    }
  end

  defp growth(before, current) do
    result = Map.new(current, fn {key, bytes} -> {key, bytes - Map.fetch!(before, key)} end)
    true = result.cluster_wal_bytes > 0
    result
  end

  defp append(count) do
    Enum.reduce(1..count, nil, fn i, first ->
      actor = if i == 1, do: @actor, else: "qualification-#{rem(i, 100)}"

      %{sequence_number: ^i} = row = append_event(actor)

      if rem(i, 100_000) == 0, do: IO.puts(:stderr, "Signed #{i} rows")

      first || row
    end)
  end

  defp append_event(actor) do
    {:ok, %{signature_version: 2} = row} =
      Audit.log_event(%{
        event_type: "secret.accessed",
        actor_type: "agent",
        actor_id: actor,
        event_data: %{"secret_path" => "qualification.synthetic"},
        access_granted: true
      })

    row
  end

  defp contention(writers, per_writer) do
    %{sequence_number: 1} = append_event("warmup")
    event = Keyword.fetch!(Repo.config(), :telemetry_prefix) ++ [:query]
    id = make_ref()
    :ok = :telemetry.attach(id, event, &__MODULE__.on_query/4, nil)

    try do
      count = writers * per_writer
      serial = burst(1, count, 1)
      concurrent = burst(writers, per_writer, 1 + count)
      expected = 1 + 2 * count
      ^expected = Repo.aggregate(AuditLog, :count)

      %{
        pool_size: @pool_size,
        serial: serial,
        concurrent: concurrent,
        verify: timing(expected, verify())
      }
    after
      :telemetry.detach(id)
    end
  end

  # Ecto emits these events synchronously on the caller. Save numbers only,
  # scoped to one measured transaction. Never retain SQL parameters or results.
  def on_query(_event, measurements, metadata, _config) do
    case Process.get(@measurement) do
      nil ->
        :ok

      {locks, queue} ->
        locks =
          if metadata.options[:qualification] == :append_lock or
               metadata.query == "SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))" do
            [measurements.query_time | locks]
          else
            locks
          end

        Process.put(@measurement, {locks, queue + Map.get(measurements, :queue_time, 0)})
    end
  end

  defp burst(writers, per_writer, offset) do
    owner = self()
    ref = make_ref()
    {:ok, supervisor} = Task.Supervisor.start_link()

    try do
      tasks =
        for _ <- 1..writers do
          Task.Supervisor.async_nolink(supervisor, fn ->
            send(owner, {ref, self()})

            receive do
              ^ref -> for _ <- 1..per_writer, do: timed_append()
            after
              15_000 -> raise "Writer barrier timed out"
            end
          end)
        end

      Enum.each(tasks, fn %{pid: pid} ->
        receive do
          {^ref, ^pid} -> :ok
        after
          10_000 -> raise "Writer did not start"
        end
      end)

      {us, results} =
        :timer.tc(fn ->
          Enum.each(tasks, &send(&1.pid, ref))
          Task.await_many(tasks, :timer.minutes(10))
        end)

      rows = List.flatten(results)
      count = writers * per_writer
      expected = Enum.to_list((offset + 1)..(offset + count))
      ^expected = Enum.sort(Enum.map(rows, & &1.sequence))

      Map.merge(timing(count, us), %{
        writers: writers,
        append: distribution(Enum.map(rows, & &1.append)),
        advisory_call: distribution(Enum.map(rows, & &1.lock)),
        pool_queue: distribution(Enum.map(rows, & &1.queue))
      })
    after
      Supervisor.stop(supervisor)
    end
  end

  defp timed_append do
    Process.put(@measurement, {[], 0})
    {us, row} = :timer.tc(fn -> append_event("qualification-writer") end)
    {[lock], queue} = Process.delete(@measurement)

    %{
      sequence: row.sequence_number,
      append: us,
      lock: System.convert_time_unit(lock, :native, :microsecond),
      queue: System.convert_time_unit(queue, :native, :microsecond)
    }
  end

  defp distribution(samples) do
    times = Enum.sort(samples)
    count = length(times)

    %{
      p50_us: Enum.at(times, ceil(0.50 * count) - 1),
      p95_us: Enum.at(times, ceil(0.95 * count) - 1),
      p99_us: Enum.at(times, ceil(0.99 * count) - 1),
      max_us: List.last(times),
      total_us: Enum.sum(times)
    }
  end

  defp observe(count) do
    Enum.reduce(1..count, nil, fn _, first ->
      {:ok, record} =
        AccessAudit.record_core(%{
          phase: :core_decision,
          outcome: :denied,
          reason_code: :permission_denied
        })

      first || record.request_id
    end)
  end

  # Same predicates and pagination as the single-record historical lookup.
  # Keep the planner's choice visible even for small, sequential-scan fixtures.
  defp indexed_history?(oldest) do
    sql = """
    EXPLAIN (FORMAT JSON)
      SELECT * FROM audit_logs WHERE actor_id = $1 AND timestamp <= $2
      ORDER BY timestamp DESC, sequence_number DESC LIMIT 1
    """

    %{rows: [[[%{"Plan" => plan}]]]} = Repo.query!(sql, [@actor, oldest.timestamp])
    index_scan?(plan)
  end

  defp index_scan?(plan) do
    Map.has_key?(plan, "Index Name") or Enum.any?(Map.get(plan, "Plans", []), &index_scan?/1)
  end

  defp searches(oldest, count) do
    %{
      latest:
        sample(fn ->
          [latest | _] = rows = Audit.search_logs(%{event_type: "secret.accessed", limit: 25})
          true = latest.sequence_number == count
          25 = length(rows)
        end),
      by_actor:
        sample(fn ->
          [row | _] = Audit.search_logs(%{actor_id: "qualification-0", limit: 10})
          true = row.sequence_number == count - rem(count, 100)
        end),
      historical:
        sample(fn ->
          [^oldest] = Audit.search_logs(%{actor_id: @actor, to: oldest.timestamp, limit: 1})
        end)
    }
  end

  defp sample(query) do
    query.()
    times = Enum.sort(for _ <- 1..@samples, do: elem(:timer.tc(query), 0))

    %{
      samples: @samples,
      p50_us: Enum.at(times, 49),
      p95_us: Enum.at(times, 94),
      p99_us: Enum.at(times, 98)
    }
  end

  defp prune do
    {:ok, %{observations: @batch, checkpoints: @batch, requests: 0}} =
      AccessAudit.prune(enabled: true, limit: @batch)

    :ok
  end

  defp expire_aggregates(retention, batches) do
    old = DateTime.add(DateTime.utc_now(), -400, :day)
    {^retention, _} = Repo.update_all(Request, set: [last_received_at: old])

    before_expiry = storage()

    {us, :ok} =
      :timer.tc(fn ->
        Enum.each(1..batches, fn _ ->
          {:ok, %{observations: 0, checkpoints: 0, requests: @batch}} =
            AccessAudit.prune(enabled: true, limit: @batch)
        end)
      end)

    {us, growth(before_expiry, storage())}
  end

  defp verify do
    {us, %{database_schema: true, audit_signing_key: true, audit_history: true}} =
      :timer.tc(fn -> Preflight.audit_checks(Repo) end)

    us
  end

  defp timing(n, us),
    do: %{rows: n, elapsed_us: us, rows_per_second: Float.round(n * 1_000_000 / max(us, 1), 2)}
end

try do
  result = SecretHub.Qualification.Audit.run()
  IO.puts(Jason.encode!(result))
rescue
  error ->
    lines =
      for {SecretHub.Qualification.Audit, _, _, location} <- __STACKTRACE__, do: location[:line]

    IO.puts(
      :stderr,
      "Audit qualification failed (#{inspect(error.__struct__)}, lines #{Enum.join(lines, ",")})"
    )

    System.halt(1)
catch
  _, _ ->
    IO.puts(:stderr, "Audit qualification interrupted")
    System.halt(1)
end
