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

### Same-host comparison

Include both `[fleet-matrix]` and `[fleet-repeat]` on a main push. For manual
dispatch select 32 extra Agents, enable `repeat_on_host` and use at most 300
paced seconds. After the ordinary restart test, all 32 extra Agents stay
connected on one runner. The driver changes the active subset each round.

| Round | Active Agent counts in execution order |
| --- | --- |
| 1 | 8, 16, 32 |
| 2 | 16, 32, 8 |
| 3 | 32, 8, 16 |

Each size runs a 512-read burst and a paced window. Compare all three
`fleet_repeat_<round>_<size>_<kind>` records and their matching Core deltas.
Report the range as well as the median. The slow-read counts use unrounded
durations of at least 100 ms and 1 s. Check affected streams, worst per-stream
p95 and minimum completed reads to identify uneven service. Pooling the three
windows can hide an outlier. The per-window drain time includes polling.

The driver matches each host's complete decisions and deliveries to the
actual number of successful reads, including warm-ups. It checks the same
per-host totals again on the restored database before Core starts. With push
defaults and no missed slots, the 32-Agent job must reconcile 9,128 reads
including its initial workload. The report stores only aggregate counts.
This experiment shares hardware and growing tables across rounds. Use
the separate continuous test for steady-state claims.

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
| Core `read_admission` | Waiting for a read slot before any database checkout |
| Core `append_window` | First successful append lock call's return through end of read, including commit and reply construction. An approximation of time holding the lock |
| Core `principal`, `identity`, `policies`, `decision` | Identity resolution, locked revalidation, policy load and policy plus source checks |
| Core `effect`, `observation`, `chain` | Credential extraction, two Core observation writes, both signed appends (including the operation) |
| Core `query`, `queue` | Ecto query execution and pool checkout times in the read process |
| Core `access_lock`, `namespace_lock`, `append_lock` | SQL time for the shared maintenance barrier, exclusive namespace lock and global chain lock, including round trips |
| Core `batch` and `batch_*` | Agent journal uploads, including health-only batches, measured separately from reads |
| Core `batch_admission` | Time waiting for upload admission before borrowing a database connection, including busy attempts |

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

Each Core node has a separate FIFO for Agent credential reads. Up to
`min(4, max(1, pool_size - 2))` reads run concurrently. Up to 64 more
can wait four seconds before checkout. An admission failure returns an
unavailable response. Other traffic can still use the database pool.

Each Core node admits one Agent journal upload at a time. Up to 32 callers
can wait in FIFO order for at most 75 ms before database checkout. A busy
response leaves the journal pending for retry. This deadline only covers
admission. The Agent submits at most 32 events per call. When a backlog
remains and every submitted event was acknowledged, it retries after 50 ms.
Partial acknowledgements and failures cannot trigger this fast path.
With the default five-second heartbeat the Agent checks local backlog
every 250 ms after a full acknowledgement. It can send earlier with 32
events or 1.25 seconds of quiet. Pending uploads that receive `audit_busy`
retry with jitter capped at 800 ms. Transport failures keep the longer
backoff.

Writers take a shared maintenance lock and an exclusive namespace lock.
Retention, rebuild and older writers still take the exclusive maintenance
lock. Within an upload, Core classifies retries in order, aggregates producer
updates and projects each changed request once. Each event retains its own
sequence and signature on the single global chain. Core locks the chain head
for a bounded append and checks the number of inserted rows before returning
any acknowledgement.

For a successful host read, Core revalidates identity and writes the signed
decision before credential extraction. The second append signs the access
observation and the operation separately. Both observations share the same
namespace lock. A single replay probe checks that both generated IDs,
both producer sequences and two request slots are available before extraction.
The producer advances by two and the request projection is
updated once, with the signed decision already visible in this transaction. An incomplete append aborts it and prevents delivery.
