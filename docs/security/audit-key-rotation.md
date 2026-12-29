# Audit key rotation and recovery

Run these checks in a separate process with the target Core release, its normal
runtime inputs and the intended database. The Vault may remain sealed. The
verification command starts only the repository and its dependencies. It does
not start Core workers, write a test event, migrate the database or rotate any key.

```sh
bin/secrethub_core eval 'SecretHub.Core.Release.verify_audit()'
```

Exit zero requires a valid active signing key, the exact release schema and a
nonempty verified audit chain. The JSON report contains the role, overall result
and Boolean checks `audit_signing_key`, `database_schema` and `audit_history`.
Invalid runtime inputs can stop the launcher before the report is available.
Treat a missing report or any nonzero exit as a failed check. The normal
`Release.preflight()` permits a newly migrated empty database and does not
scan its history.

Verification reads a repeatable, read-only PostgreSQL snapshot. It streams raw
rows in batches of 256, validates sequence and hash links from `GENESIS`, and
verifies signatures using each record's signature version and key ID. Pruned
access observations still require both their original signatures and signed
retention checkpoints. Checkpoints, anchors and replay metadata stay in memory
during the scan. Rehearse on a restored copy first and allow for the 15-minute
transaction timeout.

## Before a change

1. Verify the current release and existing key set against the intended database.
   Keep a trusted record of the final sequence number and current hash separately
   from that database. A valid prefix can still be missing its newest entries.
   For a restore, compare the restored head against an independently protected
   reference from the same quiescent backup before any writer starts.
2. Retain the active and historical keys separately from the database backup.
   Historical verification material is sensitive. Keep all key files out of
   source control, Nix store paths, command arguments and logs.
3. Prepare a fresh `AUDIT_HMAC_KEY_ID` and `AUDIT_HMAC_KEY_FILE` containing
   32–64 random bytes encoded as standard Base64. Use a distinct ID for every
   generation. Keep `legacy` for unlabelled signature version 1 records.
4. In `AUDIT_HMAC_VERIFICATION_KEYS_FILE`, retain every required previous ID
   mapped to its original Base64-encoded key, including the outgoing active key.
   This file is a single JSON object. Duplicate JSON keys are rejected. If the
   active ID also appears in the history, both must have identical key bytes.
   Follow the [runtime input rules](runtime-contract.md#runtime-inputs), including
   the input size bound. Stop if the required history does not fit.

## Cutover

1. Rehearse with the proposed inputs on an isolated restored copy, first running
   `verify_audit()`, then exercising an audited operation under the new identity.
   Confirm a new entry has the proposed key ID and verify again.
2. Stop all writers, including background workers, and take a consistent backup.
   Recheck the proposed inputs against the quiescent database. Keep the previous
   service configuration available until the cutover is accepted.
3. Apply credentials and restart Core. Verify sealed startup, unseal normally,
   confirm a new signed entry under the new ID and rerun the verification command.
   Keep the change window closed if verification fails.
4. After any new signatures exist, reverting to the old signer requires retaining
   the new key for verification too. Recheck the entire retained chain before
   reopening service. Never rewrite historical signatures or discard checkpoints
   to make a verification failure disappear.

See [backup and restore](launch-operations.md#backup-and-full-restore) for
the remaining Vault, PKI and revocation checks.
