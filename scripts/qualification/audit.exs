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

      isolated(admin, fn -> benchmark(count, retention) end)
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
          pool_size: 4,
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
    {append_us, oldest} = :timer.tc(fn -> append(count) end)
    {access_us, request_id} = :timer.tc(fn -> observe(retention) end)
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
    {prune_us, :ok} = :timer.tc(fn -> Enum.each(1..batches, fn _ -> prune() end) end)
    {:ok, %{observations: 0, requests: 0}} = AccessAudit.prune(enabled: true)
    {:error, :raw_expired} = AccessAudit.timeline("core", request_id)
    0 = Repo.aggregate(Observation, :count)
    ^retention = Repo.aggregate(Request, :count)
    %{rows: [[^retention]]} = Repo.query!("SELECT count(*) FROM access_audit_chain_checkpoints")
    final = count + batches
    ^final = Repo.aggregate(AuditLog, :count)
    true = Audit.get_last_audit_entry().sequence_number == initial + batches
    after_us = verify()
    {expiry_us, :ok} = expire_aggregates(retention, batches)
    0 = Repo.aggregate(Request, :count)
    {:error, :raw_expired} = AccessAudit.timeline("core", request_id)
    true = Repo.aggregate(AuditLog, :count) == final + batches
    expired_us = verify()

    %{
      postgres_version: version,
      database_bytes_before_prune: bytes,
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

  defp append(count) do
    Enum.reduce(1..count, nil, fn i, first ->
      actor = if i == 1, do: @actor, else: "qualification-#{rem(i, 100)}"

      {:ok, %{sequence_number: ^i, signature_version: 2} = row} =
        Audit.log_event(%{
          event_type: "secret.accessed",
          actor_type: "agent",
          actor_id: actor,
          event_data: %{"secret_path" => "qualification.synthetic"},
          access_granted: true
        })

      first || row
    end)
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

    :timer.tc(fn ->
      Enum.each(1..batches, fn _ ->
        {:ok, %{observations: 0, checkpoints: 0, requests: @batch}} =
          AccessAudit.prune(enabled: true, limit: @batch)
      end)
    end)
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
