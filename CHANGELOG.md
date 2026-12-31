# Changelog

## Unreleased

- Schedule credential reads separately from journal uploads before database
  checkout. Reduce SQL during signed reads and retry busy uploads with jitter.
  Add [same-host load comparisons](docs/testing/credential-performance.md)
  and verify per-Agent read totals again after database restore.

- Batch signed audit appends and Agent replay checks, serialize access
  projections per namespace and bound upload contention before database
  checkout. Keep individual signatures, transactional read auditing and
  explicit journal acknowledgements. See [credential performance](docs/testing/credential-performance.md).

- Remove the Agent's blocking accept loop from credential dispatch. Reduce
  repeated identity and audit projection queries. Add optional
  [credential timings and load tests](docs/testing/credential-performance.md)
  and measure signed audit growth, WAL and lock contention.

- Add [production qualification](docs/testing/production-qualification.md) for
  concurrent Agent reads and reconnects, continuous operation, signed audit
  retention, compatible Core rollback and timed recovery. Provide management
  metrics, an offline backup checker, Prometheus rules and a Grafana dashboard.

- Verify the restored database inventory before commit and rehearse recovery
  with real Core and Agent releases. See [database recovery](docs/testing/disaster-recovery-procedures.md).
- Reject incomplete or invalid persisted Agent identities and cap reconnect
  backoff during long outages. See [Agent recovery](docs/security/agent-recovery.md).
- Add [offline audit verification and signing key rotation checks](docs/security/audit-key-rotation.md).
  Active and historical key IDs must be distinct. Monitor the local Agent
  registry and per-service readiness with [telemetry](docs/security/launch-operations.md#required-monitoring-and-responses).
- Keep invalid registry URLs out of Docker credential helper diagnostics.

- Align Core, standalone and Agent runtime images with the two-listener
  [deployment guide](docs/deploy.md). Local Compose now requires staged
  initialization and uses a new PostgreSQL volume. Standalone uses local peer
  authentication. Migrate [NixOS service inputs](nix/README.md) to runtime
  credential files and configure the Agent firewall independently.
- Check clean deployment, upgrade and post-restart recovery in CI. Treat
  `PHX_SERVER=false` as disabled and reject invalid Agent listener ports.

- Require explicit runtime policy scope and revision checks in management.
  Validate templates, use runtime decisions in the simulator and audit
  policy and Agent changes. Review [existing global policies and legacy
  conditions](docs/security/runtime-authorization.md#management-cutover-checklist)
  before rollout. Agent connection and dashboard metrics now reflect local
  observations. Unsupported management actions return HTTP 501.

- Add Agent-scoped static secret publication (`secret_write_v1`): a local
  process on an Agent host writes or deletes Core static secrets through the
  Agent socket (`secret_put`, `secret_delete`). Writes are versioned and
  support compare-and-set. Core authorizes them only with the new dedicated
  `secret_write`/`secret_delete` policy operations; the generic `write`/`delete`
  never apply. Every decision is audited without values.
- Add the `secrethub_sdk` Elixir package (`SecretHub.SDK.put_secret/3`,
  `delete_secret/2`, `get_secret/2`, `path/1`), published to Hex.pm with each
  release. See [apps/secrethub_sdk/README.md](apps/secrethub_sdk/README.md).
- Remove the admin secret page's non-functional "rotate" handler.

- Add Agent-scoped host credentials (`host_credentials_v1`): Core credential
  bindings with typed `credential_*` grants and audit schema v2, local Agent
  `credential_*` actions, `git-credential-secrethub`,
  `docker-credential-secrethub`, `secrethub credential`, `secrethub exec` with
  the native `secrethub-exec` launcher, systemd `LoadCredential=` provider
  sockets with NixOS options, and the `keyrings.secrethub` Python backend.
  Requires the new Core migration before upgraded Agents connect. See the
  [user guide](docs/user-guides/host-keyring.md) and
  [evidence](docs/testing/host-keyring-evidence.md).

- Package a Mozilla-derived public TLS root catalogue and a separate pinned
  Let's Encrypt staging issuance profile, with offline release inspection and
  explicit peer/hostname verification for ACME and DNS-provider HTTPS.
- Manage public server certificates through native ACME v2 DNS-01, Cloudflare
  and AWS Route 53, with durable Core jobs, authoritative DNS checks, recoverable
  cleanup, ARI renewal scheduling and explicit revocation.
- Publish coherent certificate/key generations to encrypted, versioned static
  secrets; protect managed history and quarantine revoked versions from new
  exports, delivery and cache revalidation.
- Add private management views/API and an
  [operator guide](docs/pki/managed-public-certificates.md). Upgrade requires the
  new Core Oban/ACME migrations. See
  [execution evidence](docs/pki/secrethub-pki-acme-execution.md) for qualification
  and release status; existing internal identity trust remains separate.
