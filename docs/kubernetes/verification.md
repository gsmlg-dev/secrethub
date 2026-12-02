# Phase 1 implementation and verification

The working tree started at the reviewed baseline, `ac4980c0d4e74cb416c8d49ca474800d24b1fac8`. The two supplied documents were the only initial untracked files. The implementation adds the Kubernetes provider, reviewer, Core delegation, workload read and audit v3, NixOS service configuration, deployment assets, and qualification tools. Qualification ran December 1–2, 2026 on disposable infrastructure.

## Provider and rollout

The provider uses generated Elixir protobuf bindings from Secrets Store CSI Driver v1.6.2, commit `10cd116be04e012b283c0811618b182b20741e89`. The upstream proto and Apache-2.0 license are under `apps/secrethub_agent/priv/kubernetes/`. Their SHA-256 digests are `6ba1178b199038f4a67c504192684d4d61f10818c0b71a293e18c97b59b0e7a7` and `43070e2d4e532684de521b885f385d0841030efa2b1a20bafb76133a5e1379c1`. The bindings use protobuf-elixir 0.17.1 with `plugins=grpc,package_prefix=SecretHub.Agent.Kubernetes`. The release includes the message and server definitions. The driver provides the Go client.

The gRPC 1.1.0 supervisor wrapper threw while formatting a Unix listener address. The native `GRPC.Server.start_endpoint/3` entry point successfully bound that address. An Agent supervisor child monitors the listener and sets socket mode `0600`. Ranch reapplies the mode on acceptor rebinding. Release intent for every source is durable before any response data is sent. A Cowboy stream observer waits for normal closure after successful gRPC trailers, and the Agent records all terminal success observations in one synced WAL frame. Resetting an expired or cancelled stream drops queued frames. The driver still owns file publication, and application use is a separate observation.

The provider reports `v1alpha1`, runtime `secrethub`, and the actual Agent release version. Each object version uses `static:<canonical-path>` and `v<secret-version>:r<path-revision>`. Version can answer before the Kubernetes reviewer or Core is ready. Mount requires both live verification and the negotiated Core read and audit capabilities.

Apply both Core migrations before enabling the host Agent profile. Use the existing mTLS management ingress for binding and policy changes. Mount a bundle at a read-only path such as `/mnt/secrethub/credentials.json`, with no `subPath`. The example uses `0444` for a nonroot consumer. Use `0400` only in a root consumer admitted by its namespace policy. A failed refresh retains the last driver-published generation when the driver reports no successful replacement. The supported driver uses a zero-duration rotation cache. On k0s, a confirmed owner update reached a continuously reading Pod in 58.34 seconds. Kubelet republish scheduling determines the next opportunity to refresh. [Core rollout and rollback](core-operator.md) · [Driver installation](deployment.md) · [Qualification procedure](qualification.md)

## Observed environments

- Host release `1.0.0-rc.36`, Elixir 1.18.5, OTP 28, Linux 6.18.48. The pinned Go bindings successfully called Version and observed a redacted unavailable Mount from the assembled release with no reviewer credentials. Provider socket mode was `0600`.
- NixOS VM, Linux 6.12.76, systemd 258.3. `nixosTests` exercised the packaged Agent, real systemd restart and stop/start, verified reviewer credentials, stale dynamic-UID socket replacement, and a persistent bind mount in a separately rooted peer. The existing default and custom SSH socket checks passed. The final VM kept directory `23:1523` when the Agent UID changed from 65234 to 61880. The Nix package needed an updated Mix dependency digest and the already locked DuskMoon 10.1.12 cache assets. Their published checksums were verified.
- One-node isolated Docker-hosted k0s v1.36.6+k0s.0 on the NixOS host, with the actual Agent release in a dedicated DynamicUser unit and PostgreSQL 16.16 for disposable Core. The worker process reported `/var/lib/k0s/kubelet`. The upstream driver, registrar, and liveness probe were Ready and registered. Exact image digests and effective permission checks are in the deployment guide. etcd 3.6.16 snapshots were restored on isolated loopback and decoded using Kubernetes Go APIs v0.36.6.

## Acceptance

| Gate | Status | Observation |
| --- | --- | --- |
| Publication | PASS | Real Core/Agent mTLS and the private owner socket gave one winner for concurrent positive CAS, an unchanged result for valid same-value CAS, and conflict for stale same-value CAS. A hook held the reply after durable Core commit, the owner received `UNCONFIRMED`, and exact v3 was reconciled without a second mutation. |
| Read-only | PASS | The nonroot consumer read exact text and bundle bytes from read-only tmpfs and its write failed. Mixed writable and Secret-backed references were denied. The provider returned gRPC `Unimplemented` for Write, and Core source, version and write-audit counts stayed unchanged. |
| Identity | PASS | The live k0s path used bound TokenReview plus current Pod, Node, ServiceAccount and SPC. An unbound SA and a same-name recreated SA received `binding_denied`. The replacement UID was verified by the Agent and produced zero mounted files under the original Core binding. Re-registering the real Node under the same name produced a new UID. With the original UID still in Agent and Core, the driver returned `invalid_workload` in 2.10 seconds and published no files. Deterministic tests covered crossed Pod metadata and identical names across namespace and cluster boundaries. |
| Live verification | PASS | The Agent's verified mTLS Node GET and Pod-bound TokenReviews succeeded. Removing the reviewer's grant produced `reviewer_unauthorized` on initial mount and refresh. Redirecting only the Agent reviewer to an unavailable loopback endpoint denied mount and remount with `kubernetes_unavailable`; 30 reads retained the old bytes before both Pods recovered. Reviewer fixtures covered 401, expired and wrong-audience tokens, deleted and rescheduled identities, and forbidden live SPC. |
| Policy | PASS | Independent Agent policy, workload policy and workload-binding denial blocked initial and repeat delivery. Setting the fixture certificate row to revoked disconnected the runtime at heartbeat. Both provider calls then reported `core_unavailable`. The direct Core test covered a `revoked` read decision on a still-presented certificate. |
| Outage | PASS | Real reviewer 403, sealed Vault, unavailable Core and unavailable checked audit all kept new Pods Pending and preserved existing bytes and versions. Both Pods obtained the same authorized new generation after each restoration. |
| Atomicity | PASS | All 1,076 continuously reopened JSON bundles matched a complete generation during CAS rotation. On k0s, source two of three was denied. The first source was marked `projection_aborted`, the third had admission only, and the correlated audit showed zero contradictions, release intents or sends. The Pod had zero mounted files. A deterministic projection test also failed a required field. Native HTTP/2 tests exercised cancellation, delayed trailers and stream reset. |
| Lifecycle | PASS | Real restart and stop/start delivered fresh generations to existing and newly created Pods. The driver process, Pod UID and container stayed fixed with zero restarts. Its provider directory stayed at device/inode `26:985452`. Deleting the source denied both mount and remount with `not_found`; 37 reads retained `v3:r62`. Recreating the source delivered `v1:r65`. The NixOS VM separately changed the DynamicUser UID and replaced its stale socket. |
| Permissions | PASS | UID 65532 read `0444` text and JSON on read-only tmpfs. UID 0 read the root-owned `0400` projection and UID 65532 could not. Neither consumer could write. The NixOS service and existing SSH socket checks covered host directory and socket isolation. |
| Compatibility | PASS | Mixed-capability negotiation, v1/v2 canonical signatures, v3 WAL replay, checked ingestion, distinct attribution, queries and migration up/down checks passed. Retained v3 evidence prevents destructive rollback. |
| No Kubernetes payload | PASS | After live mount, rotation, recreation and outage recovery, 695 API resources and 523 natively decoded etcd records were clean. Both token operations used Metadata audit with a RequestResponse catch-all. |
| No incidental persistence | PASS | Successful payloads were on read-only tmpfs. Scans of 20 persistent files and 14 Agent journal entries were clean. The packaged-Agent restart run scanned 22 persistent files and 32 journal entries. A deterministic cancellation check scanned captured logs, decoded audit rows and disposable state/WAL for literal and encoded test values and tokens. Effective swap and core-dump limits were zero for the Agent, Core and driver. |
| Real target | PASS | A host DynamicUser Agent and pinned v1.6.2 driver delivered and refreshed real files on k0s v1.36.6+k0s.0. The Linux NixOS VM exercised the packaged service. |

Two configuration changes determined the live result. The previous TLS library aborted client authentication against the Go API server. The upstream v1.0.1 fix passed an independent mandatory-client-auth TLS 1.3 test and a Node UID check through the assembled Agent. With the initial two-minute driver cache, an initial mount failure could leave a recently modified, empty directory that the driver accepted on retry. With a zero-duration cache the denied Pod stayed Pending until the reviewer recovered. Both profiles used driver v1.6.2. [Upstream TLS fix](https://github.com/gsmlg-dev/http_fetch/issues/175) · [k0s observations](qualification.md#observed-disposable-fixture) · [Seven Core fault reports](evidence/core-faults.json) · [Workload checks](evidence/workload-checks.json) · [Live systemd lifecycle](evidence/systemd-lifecycle.json)

## Verification commands and evidence

- Run `mix format --check-formatted`, `mix compile --warnings-as-errors`, `mix credo --strict`, and `mix dialyzer --halt-exit-status`. The checks passed on the integrated 1.0.1 graph in private dev and test builds. The project Credo command is scoped to its existing config. Dialyzer's 137 suppressed diagnostics matched the baseline.
- The combined Kubernetes and audit run below passed 72 tests. An earlier run returned `kubernetes_unavailable` in a local fixture expecting `reviewer_unauthorized`. A controlled overlap subsequently showed that two BEAM runs could replace one another's reviewer CA and keys in ExUnit's test directory. The fixture now uses a process-specific directory and removes it after each case. Both concurrent HTTPS tests and all six reviewer tests passed afterward. The earlier failure's exact cause remains unconfirmed.
- Use a disposable PostgreSQL 16 database with the repository test settings to run `MIX_ENV=test mix test apps/secrethub_web/test/e2e/core_agent_flow_test.exs --include e2e --trace`. All 13 tests passed, including the lost-ACK run.
- Run `nix build --no-link .#checks.x86_64-linux.kubernetes-provider-systemd .#checks.x86_64-linux.agent-module .#checks.x86_64-linux.ssh-sockets-systemd` from a source snapshot that includes the Phase 1 files. The verified Linux Agent package was `/nix/store/01pdrfj15riqq4i9n2mwyvb0h8n9xfvm-secrethub-agent-1.0.0-rc.36`. The local check used a snapshot containing the tracked files and reviewed Phase 1 additions. Before committing, reproduce the same input by extracting `git archive HEAD` into a temporary directory and applying the full Phase 1 patch there. Pass `path:/absolute/path/to/snapshot#checks.x86_64-linux.<name>` to Nix for each check.
- Use the qualification guide to rerun real delivery. It includes the selected kubeconfig/context, actual kubelet root, test owner socket, canary publication and comparison, decoded etcd snapshot steps, lifecycle commands, and the `0400` permissions check.
- Run `python3 -B -m unittest discover -s scripts/kubernetes -p 'test_*.py'` for the qualification runner. Seventeen local tests cover continuous bundle reads, ambiguous owner mutations, stale Pod status, recreation, reversible reviewer denial, and per-unit journal capture including binary messages. A disposable k0s RBAC check also observed an independent test user's TokenReview grant change from allowed to denied and back to allowed.

```bash
ERL_FLAGS='+S 4:4' MIX_ENV=test mix do app.config + \
  run --no-start -e 'Application.ensure_all_started(:telemetry)' + \
  test --no-start --seed 267593 \
    apps/secrethub_shared/test/secrethub_shared/kubernetes \
    apps/secrethub_shared/test/secrethub_shared/access_audit_event_test.exs \
    apps/secrethub_shared/test/secrethub_shared/access_audit_telemetry_test.exs \
    apps/secrethub_agent/test/secrethub_agent/kubernetes \
    apps/secrethub_agent/test/secrethub_agent/access_audit_journal_test.exs \
    apps/secrethub_agent/test/secrethub_agent/access_audit_reporter_test.exs
```

For the Core policy, audit and management interfaces, run the following against a migrated disposable PostgreSQL 16 database.

```bash
MIX_ENV=test mix test --seed 267593 \
    apps/secrethub_core/test/secrethub_core/kubernetes_workload_authorization_test.exs \
    apps/secrethub_core/test/secrethub_core/authorization_versions_test.exs \
    apps/secrethub_core/test/secrethub_core/runtime_authorization_test.exs \
    apps/secrethub_core/test/secrethub_core/access_audit_test.exs \
    apps/secrethub_core/test/secrethub_core/access_audit_retention_test.exs \
    apps/secrethub_core/test/secrethub_core/access_audit_rebuild_test.exs \
    apps/secrethub_web/test/secrethub_web/agent_runtime_serializer_test.exs \
    apps/secrethub_web/test/secrethub_web_web/controllers/kubernetes_binding_controller_test.exs \
    apps/secrethub_web/test/secrethub_web/live/access_audit_live_test.exs \
    apps/secrethub_web/test/secrethub_web/access_read_audit_test.exs \
    apps/secrethub_web/test/secrethub_web/runtime_access_rejection_audit_test.exs \
    apps/secrethub_web/test/secrethub_web/channels/agent_runtime_channel_test.exs
```

The machine-readable k0s report records the commands’ redacted outcomes. Additional build and test logs below are local to the qualification host and may be cleared. [k0s acceptance evidence](evidence/k0s-qualification.json)

| Experiment | Evidence |
| --- | --- |
| Required reviewer mTLS on Go TLS 1.3 and denied peers | `/tmp/secrethub-http101-go-mtls.0y7u9R/probe.log` |
| Final packaged Agent Node UID probe | `/tmp/secrethub-csi-upstream-resume.wDP6jf/nix-reviewer.log` |
| Before/after Node GET and provider write denial | `/tmp/secrethub-csi-upstream-resume.wDP6jf/{locked-reviewer-baseline,candidate-reviewer,no-write-result}.log` |
| Two-minute cache failure and zero-cache full run | `/tmp/secrethub-csi-upstream-resume.wDP6jf/{live-main,live-0s}.json` |
| Real Core fault checks | `/tmp/secrethub-csi-faults.tHo1vQ/run-live <fault-name>` on the isolated fixture. The seven results are in `evidence/core-faults.json`. |
| Root-only mode | `/tmp/secrethub-csi-resume.41FbM2/root-mode-0400/result.json` |
| Packaged Agent restart, stop/start and deleted source | `/tmp/secrethub-csi-upstream-resume.wDP6jf/lifecycle.py`, with the exact Nix release as its argument. [Observed generations and scans](evidence/systemd-lifecycle.json) |
| Cancelled mounts and checks for incidental persistence | `/tmp/secrethub-csi-cancellation.j79Bzk/logs/{combined-final,final,positive-control-file,positive-control-log}.log` |
| Agent package, NixOS module and VM checks | `/tmp/secrethub-csi-nix-101.F5U7iD/evidence/` |
| Shared/Agent, DB-backed Core/Web, lost ACK, compilation, formatting, Credo and Dialyzer | `/tmp/secrethub-http101-regression.5GrVv5/logs/` |
| Core migration rollback and v3 evidence retention | `/tmp/secrethub-audit.SBMGDm/rollback.log` |

The focused run passed 72 Shared/Agent cases and the Core/Agent owner E2E passed all 13 cases. The DB-backed Core/Web run passed 79 Core and 57 Web cases. The Web suite also reported four pre-existing opt-in exclusions. In an additional legacy Web audit E2E run, three of six setups reached the existing AppRole login rate limit. Those three cases each passed in a fresh VM against the same disposable database. Hex reported existing advisories in the unchanged `db_connection` and `mdex` versions during the locked install.
