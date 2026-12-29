# Single-operator launch checklist

Record the revision, target environment, deployment owner, timestamps and
redacted results. Recheck the live boundary independently of source CI.

## Before cutover

- [ ] Pin the matching artifacts and review [runtime inputs](../security/runtime-contract.md).
- [ ] Confirm the private management peer, Caddy client CA and exact public origin.
- [ ] Inventory DB roles, extensions, queue transitions, legacy policies, current
      leases, historical audit keys, Vault shares, external PKI and Agent state.
- [ ] Prove a complete isolated restore, including a known ciphertext and audit
      chain, and agree on the write freeze and [rollback](rollback-procedures.md).
- [ ] Rehearse a fresh install or the actual source-to-target upgrade. Verify
      migrations are repeatable and final preflight passes under the service UID.

## Before opening traffic

- [ ] Test valid and missing client certificates. Verify direct access to 4664
      is blocked and the 4665 listener cannot serve management routes.
- [ ] Verify sealed restart, liveness 200, secret readiness 503 and protected
      unseal. Recover with original shares and check readiness after convergence.
- [ ] Verify the machine CA and advertised SAN. Match each new Agent's hostname
      and SSH fingerprint independently before approval. Check reconnect with
      persisted identity, permitted reads, denied reads and revocation.
- [ ] Exercise the intended host consumer. Verify socket owner, credentials,
      rotation and denied access without recording any sensitive values.
- [ ] Verify alert delivery, audit integrity, backup schedule, expiry monitoring
      and on-call access to the [runbook](production-runbook.md).

Record failures, accountable owner, recovery action and final go/no-go decision.
A failed boundary or recovery check blocks cutover.
