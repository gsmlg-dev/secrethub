# Rollback and recovery

Use the [full restore procedure](../security/launch-operations.md#backup-and-full-restore)
for production recovery. Keep the original database and volumes intact until
the recovered service passes acceptance and the retention decision is made.

1. Quiesce consumers, queue workers and writers. Record the last good version,
   deployment time, applied migrations and any changes after the backup.
   Preserve redacted diagnostics and the current state for reconciliation.
2. If only configuration changed, restore the exact previous configuration and
   matched credentials. If no migration ran, restore the previous binary and
   run its preflight before startup.
3. If the schema changed, test the old release on a disposable restored copy.
   Reuse the upgraded schema only with proven compatibility and successful
   preflight. The release checks the exact migration set. A detached policy
   cannot safely be interpreted as an unbound global grant by older code.
   Do not bypass a migration refusal, delete migration records or issue a
   blanket down migration. `Release.rollback/2` accepts an inclusive target
   version, not a count.
4. For an incompatible upgrade, restore a verified matching backup to a new
   isolated database, recover its paired runtime inputs, signing history and
   external state, then assess writes since the backup. Resolve potential
   reactivation of revoked credentials before restoring any network access.
   Never initialize a replacement Vault when existing state is expected.
5. Start with writes disabled at the ingress. Verify the expected sealed state,
   manually unseal using the original shares and confirm a known secret,
   audit integrity, Caddy rejection, Agent identity and revoked access.
   Follow the [launch checklist](production-launch-checklist.md) before
   switching traffic. Keep old and restored deployments from issuing
   credentials concurrently.

The standalone entrypoint migrates on startup. Test the chosen image on a
copy of the matching PostgreSQL 16 volume first. Do not start a different
PostgreSQL major version against that data directory.
