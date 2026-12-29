# Production deployment runbook

This entry point covers a single Core with distribution disabled, private
PostgreSQL and an independently managed Caddy mTLS boundary. The detailed
[operations runbook](../security/launch-operations.md) owns backup, restoration,
incident response and cutover procedures. Keep real values and recovery
shares out of tickets and logs.

## Before changing a service

Record the source revision, immutable image or package digest, current schema,
stable node ID, intended management origin, trusted proxy and machine DNS name.
Inventory the PostgreSQL role and extensions, audit key IDs, signing CA, Agent
identities, active leases and consumers. Check expiry, backups and recoverability.
Retain the working binaries, credentials and network configuration. Agree on
a write freeze, rollback deadline and responsibility for manual unseal.

## New installation

1. Provision the database and runtime files described in the
   [deployment guide](../deploy.md#core-with-external-postgresql).
   Keep management HTTP private and restrict Agent ingress.
2. Run migrations once using the target release, then run preflight as the
   service UID with final mounts. On [NixOS](../../nix/README.md), start
   `secrethub-migrate.service` before `secrethub.service`. The standalone
   entrypoint runs migrations automatically.
3. Verify liveness, client certificate rejection and protected management
   access. Only initialize a confirmed new Vault. Distribute shares, unseal,
   create or select the signing CA and provision runtime TLS.
4. Recheck preflight and restart. Unseal using the original shares. Verify
   readiness, the advertised SAN, Agent enrollment and a permitted and denied
   request before directing consumers to this service.

## Upgrade

Stop writes and queue workers. Take a consistent backup and restore it in an
isolated network with external jobs disabled. Review the [Styx migration](../styx-migration.md),
[existing policy scopes](../security/runtime-authorization.md#management-cutover-checklist)
and [NixOS input changes](../../nix/README.md). Rehearse with the target package.
A schema mismatch before migration is expected. After migration, preflight
must pass and reapplying migrations must do no work.

Repeat against the intended database during the change window. Existing
installations restart sealed. Recover with existing shares, verify a known
ciphertext, the audit chain, active authorizations and an expected denial.
Restore the Agent state and check it reconnects under the same identifier.
Verify application adoption after any credential rotation. Reopen traffic
only when the [launch checklist](production-launch-checklist.md) passes.

## Stop conditions

Stop for unexpected initialization, missing identity, mismatched audit keys,
failed schema checks or direct access around Caddy. Preserve evidence and use
the [rollback procedure](rollback-procedures.md). A healthy process alone
does not establish readiness or consumer access.
