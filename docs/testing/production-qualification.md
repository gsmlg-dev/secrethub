# Phase 4 production qualification

A release decision needs evidence from the candidate and its operating
environment. The [Deployment workflow](../../.github/workflows/deployment.yml)
uses disposable releases, synthetic credentials and local storage. Keep
the candidate revision, image IDs, workload, timings and pass/fail status
together. A failed job may upload partial observations for diagnosis.

## Deployment and rollback

A push exercises one Core, PostgreSQL 16, Caddy, a primary Agent and four
additional Agents with 128 reads per burst each. The default soak is 90 seconds.
Manual dispatch accepts 60–7,200 seconds, 2–32 additional Agents, 1–1,000
measured reads per additional Agent per burst and 1–1,800 seconds of paced
reads. See the [performance guide](credential-performance.md) for the
comparative run and the limits on interpreting timed stages. The numeric JSONL artifact stays in Actions
for 14 days. It intentionally excludes credential values, request bodies,
identifiers and operator material.

1. Check the sealed boot, mTLS boundaries, real enrollment, explicit renewal
   and persisted identity. Stop PostgreSQL and abruptly terminate Core in
   separate drills. Require denial during the outage, an explicit unseal
   and a successful credential read afterward.
2. With matching migrations, keep the Agent and database, switch Core to
   [the Phase 3 reference](https://github.com/gsmlg-dev/secrethub/commit/f932d45a3701c4c7aa708b670780f078d3556f73)
   and switch back. Require successful schema and audit checks, expected
   image ID, sealed startup, original shares, identity and credential on each
   transition. Require both `rollback` and `upgrade` in the report. A migration
   change skips this pair with a warning. Review a compatible reference before
   accepting rollback. This drill performs no down migrations. Follow the
   [launch runbook](../security/launch-operations.md) for recovery holds.
3. Read a synthetic credential through the primary Agent, restart that Agent
   periodically and recheck identity. Then enroll additional Agents with
   distinct host keys, permissions and values under identical selectors.
   Run one concurrent stream per additional Agent over its Unix socket.
   Stop and start these Agents together, require the original registrations
   and leaves, repeat the burst, and reconcile Core decisions and Agent
   deliveries including warm-up reads. Burst percentiles include socket and
   transport time. Throughput is total measured reads divided by shared elapsed
   time. Reconnect timing begins with the group start and ends with all
   Agents serving the expected credential.
4. Quiesce writers and [restore into new storage](disaster-recovery-procedures.md).
   Compare 14 independent anchors, all Agent and enrollment IDs, and the
   primary Agent's restored private state. Verify recovery with historical
   audit keys, old reads, policy revocation and re-grant, CA issuance and
   signature continuity. Check standalone restarts with retained data.

`postgres_recovery` and `core_recovery` time interruption through resumed
reads, including the fixture supplying shares. `database_restored`,
`restore_first_read` and `restore_verified` are cumulative since the start of
the replacement PostgreSQL cluster. Exclude backup creation from those
intervals. An incident also requires detection, operator response, retrieval
of material, reconciliation and consumer recovery. This fixture has no
post-snapshot writes and cannot establish a production RPO or RTO.

## Reference deployment

The [initial Phase 4 run](https://github.com/gsmlg-dev/secrethub/actions/runs/52550669082)
at [56203a5](https://github.com/gsmlg-dev/secrethub/commit/56203a55800d2c8f6d87405f53d5fd3750e23a66)
used two extra Agents and 32 reads per Agent per burst before the default
load was increased. It demonstrated the short path only.

| Observation | Result |
| --- | --- |
| Primary workload | 91.394 s, 36 reads, two restarts |
| PostgreSQL and Core interruption through resumed reads | 3.138 s and 10.182 s |
| Switch to Phase 3 and back | 18.929 s and 18.872 s |
| Two concurrent additional Agents | 64 measured reads per burst, p95 53.86 ms before and 56.02 ms after restart |
| Group reconnect | 4.200 s, 136 reads reconciled across both bursts including warm-ups |
| Database and 14 anchors | 6.009 s |
| Restored primary read and three Agent registrations | 22.598 s |
| Complete application recovery checks | 27.446 s |

The [NixOS qualification](https://github.com/gsmlg-dev/secrethub/actions/runs/52550669151)
also exercised the packaged Agent and systemd credentials on two VMs.

## Continuous qualification

Use a clean pinned checkout on a dedicated, disposable Linux amd64 machine
with local Docker Engine and Compose v2, Bash, Python 3.10+, OpenSSL 3, Git
and OpenSSH. Reserve loopback ports 8443 and 4665. Allow storage for the
images, WAL, source, dump, expanded SQL and restored database. Keep the
machine awake and on stable time. Use a single job per host because image
tags are local and shared. Never run on a production Docker daemon.

```sh
bash scripts/qualification/soak.sh 24
```

Select 24, 48 or 72 hours. The command builds the releases, holds one
deployment for the full primary workload and runs the multi-Agent bursts
and recovery afterward. Allow additional time for those stages. Rollback
is checked independently in CI. The default evidence directory is a new
private directory under the invoking user's home. `SH_EVIDENCE_PARENT`
can select an existing private parent outside the checkout. Preserve
`revision`, `images` and `observations.jsonl` from a successful invocation.
Normal cleanup removes the test volumes. Discard the disposable host after
interruption, as local state and private test material may remain.

The primary loop sleeps two seconds between reads and restarts the Agent
after about 30 seconds and then hourly. Each sample includes Core BEAM and
ETS memory, processes, ports, table count, active connections, readiness,
database bytes, expiry times and both containers' RSS, threads and open
descriptors. The [validator](../../scripts/qualification/check_soak.py)
requires one complete sequence, the requested elapsed time, progressing
reads, restarts, no observation gap over six minutes and final recovery
evidence. Never concatenate runs. The wrapper checks source consistency
and records image IDs only on success.

Review trends between restarts, end-of-run growth and sustained backlog.
Sampled increases above 256 MiB RSS, 64 threads or 128 FDs per container,
or above 256 MiB BEAM memory, 128 MiB ETS memory, 2,048 processes, 512 ports
or 256 tables fail the run. These coarse limits can miss a slow leak.
Compare with prior runs at the same concurrency and investigate monotonic
growth even when the guard passes. Also run the separate
[signed audit benchmark](audit-performance.md) at representative scale.

## Monitoring

Core exposes Prometheus text at `GET /admin/metrics` on the existing Caddy
management path with mandatory mTLS. The machine listener on 4665 does not
serve it. Keep the backend on private loopback 4664. A certificate trusted
by the default management CA has operator access. For monitoring, configure
Caddy on the private monitoring network with a separate monitoring CA and
client certificate, allow only this exact GET route and deny every other
request from that client. Keep monitoring trust out of the operator route.
Check that missing certificates fail, the scrape succeeds and the same
monitoring client cannot access administrative routes.

- Adapt [Prometheus](../../infrastructure/monitoring/prometheus.yml) to the
  actual host names, trust files and targets. The example polls every 30 s.
  Each scrape runs live readiness checks. A database failure can invalidate
  the in-memory Vault key and require manual unseal after recovery.
- Load the [alert rules](../../infrastructure/monitoring/alerts.yml), import
  the [Grafana dashboard](../../infrastructure/monitoring/grafana.json) and
  select the Prometheus data source. Connect the existing alert receiver
  and exercise both firing and resolution on an isolated target.
- Run the [backup checker](../../scripts/qualification/backup-metrics.sh)
  hourly as the local backup owner, using an existing private node_exporter
  textfile directory. Point the backup scrape job at that exporter and
  secure transport according to the monitoring network. Keep the archive
  off Core and away from the exporter account.

```sh
bash scripts/qualification/backup-metrics.sh "$BACKUP_DIR" "$TEXTFILE_DIR"
```

The checker hashes the latest local archive and compares its size, timestamps
and checksum with the manifest. It atomically replaces `secrethub.prom`.
Invalid archives produce a zero validity gauge and a nonzero exit. If the
checker stops, the previous timestamp ages out. Verify origin, remote copies
and recoverability separately. Adapt the exporter for other backup systems.

| Signal | Example response |
| --- | --- |
| Readiness or collector unavailable | Inspect the failing check, PostgreSQL and Vault state before unsealing. Missing series carry no health guarantee. |
| Unknown Agent reports | Check transport and the local registry. Disconnected or older than five minutes counts as unknown. Only fresh reports contribute backlog totals. |
| Unhealthy journals, quarantine, oldest pending over 300 s or more than 10,000 pending events | Check the Agent journal, delivery acknowledgements, storage and Core ingestion. Preserve pending evidence. |
| Earliest Agent, active client-auth CA or runtime server certificate below seven days, CRL below one hour | Renew and verify trust on the actual listener. Monitor Caddy and scraper certificates separately. |
| Database over 50 GiB | Tune this example to the actual volume. Alert independently on available storage, WAL and growth rate. |
| Invalid archive, check older than two hours or backup older than 26 hours | Inspect backup jobs and storage, then repeat an isolated restore. Align limits with the approved schedule. |

## Promotion review

Require successful candidate CI, continuous evidence at the agreed duration,
representative fleet load, a reviewed compatibility pair and tested alert
delivery. Record recovery objectives against an isolated drill on production-like
storage with independent recovery inventory and realistic operator delays.
Keep any missing evidence explicit in the release decision.
