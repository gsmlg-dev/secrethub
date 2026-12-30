# Single-Core credential read performance

The [Deployment workflow](../../.github/workflows/deployment.yml) exercises
fresh PostgreSQL 16, Core, Caddy and Agent releases with synthetic data.
Run on disposable hosts only. The [production qualification guide](production-qualification.md)
describes prerequisites, recovery gates and the separate continuous test.

## Load and evidence

A main push with `[fleet-matrix]` in its commit message runs four isolated
jobs with 4, 8, 16 and 32 extra Agents. Each job retains one primary Agent.
Other main pushes that trigger Deployment run the four-Agent case. Manual
dispatch selects one size. Keep image revision, runner class, pool size and
configuration with each report. The additional Agents use two BEAM schedulers
and a 512 MiB container memory limit each. Their state stays independent.

- Each extra Agent performs a readiness read and a warm-up on a persistent
  Unix socket. All streams synchronize for a burst. A push keeps each burst at
  512 timed reads across the entire fleet, so the count per Agent decreases as
  concurrency rises. Each Agent sends one request at a time.
- The paced phase then schedules one read per Agent per second for 15 seconds
  on push. Streams start at evenly spaced offsets. The driver counts missed
  slots and skips expired ones. Inspect both measured latency and missed reads.
  Manually choose longer intervals with `SH_FLEET_INTERVAL_MS` (100–10,000 ms)
  on a dedicated host. The automated paced run is a brief load sample.
- After a simultaneous group stop and start the driver checks the original
  identities and repeats the burst. It compares the number of successful
  Core decisions and Agent deliveries separately for each enrolled host.
  A missing, incomplete or contradictory pair cannot count toward that total.
  Readiness and warm-up reads are included only in reconciliation and internal
  counters. Backlog drain is timed after each phase, outside measured latency.
- `fleet_resources` is a point sample of the running VMs after the initial
  workload, before restart. RSS can include shared pages. Allow space for
  PostgreSQL, the primary Agent, Core, build tools and the host in addition
  to the measured extra Agents. Sample peak usage independently on target hosts.

Use the JSONL artifact for that job. Compare nearest-rank p50, p95, p99 and
maximum, measured reads per shared wall second, reconnect time and time to
drain. Watch for refused reads and missed slots. A shorter fixed-size burst
can end between periodic audit uploads. Repeat runs at equal duration and
inspect outstanding journal events before using the results to plan capacity.

## Where time is spent

The release fixture enables `SECRET_HUB_CORE_CREDENTIAL_TIMINGS=1` and, on
the extra Agents only, `SECRET_HUB_AGENT_CREDENTIAL_TIMINGS=1`. Both are
disabled by default. A restart resets counters. Core reports cumulative calls,
microseconds and counts at or above 100 ms as Prometheus counters through
the existing management-only scrape. Scopes are synchronous and process-local.
Only constant stage names and numbers are exported.

| Measurement | Interpretation |
| --- | --- |
| Fleet latency | Client socket write through complete response, including Docker transport |
| Agent `queue`, `handler` | Task dispatch delay, then task runtime including terminal journal work |
| Agent `upstream` | Connection call including queueing, WebSocket transport, Core and response |
| Agent `journal`, `send`, `finish` | Durable admission, attempt and intent, socket send, then terminal record |
| Core `read` | Phoenix channel handling through reply construction, including runtime authorization |
| Core `principal`, `identity`, `policies`, `decision` | Identity resolution, locked revalidation, policy load and policy plus source checks |
| Core `effect`, `observation`, `chain` | Credential extraction, two signed Core observations, additional signed operation |
| Core `query`, `queue` | Ecto query execution and pool checkout times in the read process |
| Core `access_lock`, `append_lock` | SQL time for transaction-level advisory lock calls, including client round trips |
| Core `batch` and `batch_*` | Agent journal uploads, including health-only batches, measured separately from reads |

The driver subtracts Core snapshots around each phase. Divide a stage's
`*_us` by its `*_count` for mean time per call, or by `read_count` for total
cost per read in that window. SQL includes advisory calls. Enclosing stages
overlap their children. Never sum all stages or subtract unrelated percentiles.
WAL distance includes all writes in the disposable cluster between snapshots,
including background traffic. Reconciliation can continue after the second
snapshot. See [signed audit capacity](audit-performance.md) for isolated WAL
measurements and the matched writer experiment.

The local `credential_timings` action accepts empty parameters on the private
Agent socket only when enabled. The driver records lifetime totals from one
participant after draining the initial workload, then again after its restart.
It does not represent all Agents. These aggregates cannot directly measure
network-only latency or attribute a specific outlier to a particular SQL call.

## Safety and backpressure

The UDS listener hands off a single passive socket at a time. Connection
and in-flight limits remain in force. Regression tests saturate both limits
and require service to recover. Above journal capacity a request can be
rejected even on a healthy connection. Never relax the admission, identity,
policy, durable delivery or signing checks to reach a throughput target.

Repeated observations within one Agent batch retain their individual
signatures, sequence and duplicate checks. The projection for each changed
request is updated once inside that same transaction before acknowledgement.
The chain head query selects only sequence and digest. Core still revalidates
the live identity under the same locks on every read.
