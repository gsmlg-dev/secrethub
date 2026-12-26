# Offline business root — test environment runbook

This feature is opt-in. Use a single isolated Core, a disposable Vault and a
new test authority. Keep Web management mTLS and recovery independent. Do not
import an existing online private key, remove existing roots, replace production
trust or use the ordinary phone operator app for root custody.

## Prepare

1. Review [issuance paths](issuance-paths.md) and the
   [migration checklist](pki-migration.md). Record the existing issuers,
   Agent registrations, App identities, deployed server chains, trust stores,
   certificate expirations and recovery contacts. Exercise Web recovery first.
2. Apply Core migrations through `20261226000005` before starting this Core.
   Use `mix ecto.migrate -r SecretHub.Core.Repo` in a source checkout or the
   deployment's release migration command. For the Core image without startup
   migration, use `/app/bin/secrethub_core eval 'SecretHub.Core.Release.migrate()'`
   even when external enrollment is disabled. Policy version 1 starts in
   `legacy`. Existing records and private keys are left in place. A down
   migration is supported only before any enrollment.
3. Create an empty persistent directory owned by Core, mode 0700, outside
   releases, ephemeral containers, public mounts and PostgreSQL restores.
   Protect it with a separate backup and recovery process. Set
   `SECRET_HUB_EXTERNAL_PKI_ENABLED=true`,
   `SECRET_HUB_EXTERNAL_PKI_ENVIRONMENT=lab` and
   `SECRET_HUB_EXTERNAL_PKI_STATE_DIR=/var/lib/secrethub-pki-lab`.
   The environment must match `[a-z][a-z0-9-]{0,23}`. Keep clocks in sync.
   Retain the state directory configuration even if the feature is disabled.
4. Start a verified, policy-aware release. Immediately after first enrollment,
   install the [preflight script](../../scripts/check_external_pki_release.sh)
   in the service supervisor's protected directory **outside** the versioned
   releases. Require it on each start and rollback before launching Core.
   Example for systemd with the two environment settings above:

   ```ini
   ExecStartPre=/usr/local/libexec/check_external_pki_release.sh /opt/secrethub/current
   ```

   Test the guard with `scripts/test_external_pki_release.sh`. A trusted
   supervisor must also pin the verified release and state paths. The check
   rejects missing witnesses and unsupported releases. Core compares the
   exact state to the policy row on use. Old binaries cannot enforce a check
   they do not contain. Deny direct launches and mixed-version service pools.
   Do not restore the state file with the application or the database.

## One offline exchange

Use only `/admin/pki/external` on management ingress. The corresponding JSON
endpoints use the existing private management session and CSRF protection.
Do not send these requests to the mobile or machine listener. Disable body
logging at every proxy. Use dedicated media for public transport. **Never
send a root archive, recovery passphrase, private key or Vault share.**

1. Generate a fresh recoverable software root on an isolated signer. Make
   two independent encrypted backups. Restore on a second isolated device.
   Confirm the original DER certificate SHA-256 and signed archive checkpoint
   from a separate record. Maintain one writer only. Test recovery before
   accepting any public export. Core cannot attest to physical custody.
2. Enter the public JSON containing the self-signed certificate and numbered
   CRL. Enter the full root fingerprint obtained separately. The first
   registration changes the policy to `staging`. Confirm that current signing
   and trust sets are unchanged and test the external startup gate.
3. Unseal the test Vault and create an intermediate request. Keep the raw
   download unchanged. Independently convey its 64-character lowercase
   SHA-256 to the signer. Check environment, root, subject, SPKI, request ID
   and time limits. Requests expire in 24 hours. The maximum intermediate
   lifetime is 730 days, bounded by the root. An expired request needs a new
   key. Discard it explicitly to erase the pending ciphertext. An attempted
   import or activation also purges an expired pending key. Historical
   backups have their own retention period.
4. Sign offline, back up the updated register and record its checkpoint
   separately. Return only the public response. Import it. Inspect the
   preview, verify both fingerprints and deploy overlap trust to test
   consumers. The public chain is ordered intermediate then root.
5. Verify the migration checklist before confirming the exact revision and
   impact digest. A concurrent change requires a fresh review. Activation
   permanently changes the policy to `external_required`. A disabled feature
   or unusable issuer will no longer permit fallback. Only a separately
   reviewed valid intermediate can resume a halted policy.

## Maintenance

Observe the status page and poll CRL number, nextUpdate, certificate validity,
halt state and issuer identity from a trusted management monitor. Schedule
offline maintenance every 21 days or earlier if nextUpdate requires it. Alert
at seven days and one day remaining. CRLs last at most 30 days. No automatic
network refresh or background notification is configured for this root.

To revoke, stop issuance, identify the exact request and serial on the signer,
revoke offline, save two backups and update the independent checkpoint.
Import the new public root and CRL. The signed CRL number must increase and
retain every previous revoked serial. Revocation of an active intermediate
halts issuance and invalidates its stored key, its published record and
associated persisted leaves. A stop alone preserves public verification.
Refresh a stale CRL before relying on that chain. For existing sockets,
external verifiers and deployed TLS chains follow the migration checklist.

## Recovery

- Each successful mutation advances the locked policy, chained audit and
  checkpoint. The independent file is replaced before PostgreSQL commits.
  A crash or lost commit can leave the file ahead. Stop issuance, preserve
  both states and verify the latest audit checkpoint and offline CRL. Restore
  a matching known-good database with WAL if available. Never delete or
  regenerate the witness from the restored database to make it match.
- If the independent history is lost, compromised or rolled back together with
  the database, the local check cannot establish freshness. Keep issuance
  isolated and rebuild trust under a new authority. The file protects against
  accidental database-only rollback. It does not defend against an administrator
  controlling both stores. Require durable local storage and independent
  immutable copies of the latest approved checkpoints.
- If the signing device is lost, freeze the writer and assess potential key
  disclosure. Recover to a clean isolated device only with verified current
  media, passphrase and independent register. If custody or the latest state
  cannot be verified, migrate to a new root. Never sign from competing copies.
- Monitor the management endpoint and audit `pki.external.*` mutations. Root
  keys, recovery credentials and raw transfer files do not belong in logs.

See the [management protocol](protocol.md) and [test evidence](acceptance.md).
