# Signed audit performance and retention

Use [the qualification script](../../scripts/qualification/audit.exs) on an isolated
PostgreSQL host. It exercises Core's normal audit APIs and the same read-only
verification used during [audit key rotation](../security/audit-key-rotation.md).
It runs a single writer and measures queries on a populated ledger. For concurrent
requests through the actual network and authorization path, run the separate
Core and Agent deployment rehearsal.

## Run

Use the repository's test dependencies and a disposable local PostgreSQL
cluster. Provide `DATABASE_TEST_URL` through the test environment, targeting
`127.0.0.1`, database `secrethub_test`, role `secrethub` with permission to
create databases. The URL must use `postgres` or `postgresql` without query
parameters. Leave `MIX_TEST_PARTITION` unset. Never point this at production,
including a local tunnel to a production server.

```sh
MIX_ENV=test SH_AUDIT_ROWS=10000 SH_AUDIT_RETENTION_ROWS=100 \
  mix run --no-start scripts/qualification/audit.exs
```

The defaults above are suitable for a quick local comparison.
`SH_AUDIT_ROWS` accepts 1,000–1,000,000. `SH_AUDIT_RETENTION_ROWS` accepts
10–10,000 in multiples of ten. Increase gradually and monitor free storage
for both database files and PostgreSQL WAL. The largest supported input is
a workload option, not a capacity claim.

The script checks both the test configuration and the server's database name
and role. It uses the original connection only for identity checks and to
create and drop a randomly named database from `template0`. It applies
Core migrations inside the fresh database and uses a process-local random
signing key. It closes the pool and drops that database before printing the
final JSON line. Treat any nonzero exit, missing report or failed assertion
as an incomplete run. A hard kill can leave a database behind. Discard the
isolated cluster after the run.

## Interpret the report

| Field | Measurement or invariant |
| --- | --- |
| `append` | Serial `Audit.log_event/1` transactions, signature version 2 and consecutive sequence numbers |
| `access_observations` | `AccessAudit.record_core/1` decisions, one raw event and request projection each |
| `database_bytes_before_prune` | Whole fixture database after appends, including schema, indexes and unrelated empty tables |
| `search` | Latest 25 matching events, latest ten for a repeated actor, and the first signed event by unique actor and timestamp |
| `historical_plan_uses_index` | Whether PostgreSQL selected an index for an equivalent historical lookup after `ANALYZE` |
| `verify_before`, `verify_after`, `verify_after_aggregate_expiry` | Full signed history and schema checks before pruning, after raw expiry and after aggregate expiry |
| `prune`, `expire_aggregates` | Explicit retention calls in batches of ten with exact deletion counts and checkpoint checks |
| `remaining_audit_rows`, `retained_checkpoints` | Final physical ledger and retained signed checkpoints |

The search metrics use one warm-up and 100 measured samples per query,
reporting nearest-rank p50, p95 and p99 in microseconds. The planner is free
to choose a sequential scan, especially on a small fixture. No forced index
or fixed hardware-dependent latency threshold is applied.

To simulate elapsed time only the request projection's last receipt timestamp
is aged, first by 40 days, then by 400. The signed rows retain their original
timestamps. The script checks that raw history becomes inaccessible, aggregates
remain until their own deadline, and all historical signatures still verify.
Each non-empty prune batch adds a signed marker. Verification throughput uses
logical positions including checkpoints and those markers. Compare timings
across runs on the same host, database version and storage class. This fixture
does not measure cross-month partition changes, cold cache or disk reclamation.

## Reference measurement

The [Phase 4 harness](https://github.com/gsmlg-dev/secrethub/commit/56203a55800d2c8f6d87405f53d5fd3750e23a66)
ran on disposable PostgreSQL 17.12 with two BEAM schedulers. This single-writer
run used 50,000 signed appends and 1,000 access observations.

| Operation | Observed |
| --- | ---: |
| Signed appends | 311.954 s, 160.28/s |
| Core access observations | 10.499 s, 95.24/s |
| Latest 25, p95 | 23.599 ms |
| Latest ten by actor, p95 | 15.510 ms |
| Historical lookup, p95 | 13.275 ms, indexed plan |
| Verify 51,000 positions before pruning | 2.973 s |
| Prune 1,000 raw observations in 100 batches | 2.244 s |
| Verify 51,100 positions after pruning | 3.492 s |
| Expire 1,000 aggregates | 0.736 s |
| Verify 51,200 positions after expiry | 3.283 s |

The final ledger retained 50,200 rows and 1,000 signed checkpoints. Hardware
and cache state affect timing. Rerun on the deployment storage class before
setting an alert or maintenance window from these numbers.
