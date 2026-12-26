# External business PKI acceptance

The code is implemented and the isolated host exchange has passed. Real device
qualification and production enablement are pending. Core baseline `2bd4df4`,
issuer implementation `549f8cc`, public format version 1, profile
`intermediate-p384-v1`. The [OpenAPI contract](openapi.yaml) SHA-256 is
`974c46dffb321de33d9c5c721d70397e5463a8476019b27f409260a78382239c`.
Public root, CSR request and intermediate reply samples from the isolated
signer harness passed JSON Schema 2020-12 validation and unknown-field rejection.

This change is a test-domain implementation. No production migration, offline
device attestation or global revocation propagation is claimed. Retain existing
operator acceptance gates when running the V1 regression. Record the tested
commit, runtime, exact command, result and outstanding limitations per exercise.

### Isolated results on 2026-12-26

The focused native exchange run passed 34 Core and 41 Web tests. A separate
selection passed 212 Core and 43 Web tests. The sets overlap. Five Agent
trust tests and four enrollment snapshot and key cases passed separately.
The real Caddy, CLI and PostgreSQL regression passed on loopback with two
simulated phones, mixed 3-of-5 unseal, signed decisions, CLI renewal and
revocation, notification capture, database outage and recovery. No live
notification service was contacted. The deployment preflight rejected the
old release fixture. Both legacy and active-issuer database restores were
blocked after a stop with an independent witness. A pristine migration
rolled down and up. A down migration after registration was rejected.

## Reproduce

Use isolated PostgreSQL databases for both Core and Human. Migrate before
launch. From the umbrella root with `MIX_ENV=test`, run:

```sh
mix format --check-formatted
mix compile --warnings-as-errors
scripts/test_external_pki_release.sh
python3 -B scripts/test_external_pki_restore.py
mix test apps/secrethub_core/test/secrethub_core/pki/external_test.exs \
  apps/secrethub_core/test/secrethub_core/pki/issuance_policy_test.exs \
  apps/secrethub_web/test/secrethub_web_web/external_signer_test.exs
mix test apps/secrethub_agent/test/secrethub_agent/cert_verifier_test.exs --no-start
mix test --only external_issuance
mix test --only csr_snapshot
python3 scripts/test_operator_mtls.py --real-cli --recovery-check
```

The optional cross-repository test needs `SH_OFFLINE_TEST_CLI` set to the
absolute path of a trusted, freshly built host signer harness before running
the Web test. Without it the Web module runs only the simulated fixtures.
The harness creates an ephemeral root and password, restores the archive in
another process, signs a Core request and revokes it. The test validates the
real leaf path, checks that the root has no stored private key, then expects
issuance and legacy root creation to stop. Only public bundles enter the Core
interface. The harness is a development dependency only. Never run it with a
live key or production data.

## Test matrix

| Gate | Evidence on disposable Linux test services | Remaining qualification | Result |
| --- | --- | --- | --- |
| B01 | Separate mobile target, native engine and dependency checks in the signer project | Signed iOS/Android install, physical isolation and observed traffic | BLOCKED |
| B02 | Host engine recovery and cross-process signing | Two independent media and a second isolated device | BLOCKED |
| B03 | ExternalTest and ExternalSignerTest verify frozen downloads, real signatures, repeat import and separate activation | Repeat on target devices | PASS |
| B04 | ExternalTest rejects substitution, invalid purpose and path constraints, wrong pins and private attachments | Keep negative cases on every format update | PASS |
| B05 | IssuancePolicyTest, management controller and enrollment tests verify issuer selection, denied fallback and a sealed restart | Check operator inventory before any deployment | PASS |
| B06 | Agent enrollment, App renewal, runtime chain, rotation and PostgreSQL lock tests | Deployed listener restart, isolated client overlap and actual re-enrollment | BLOCKED |
| B07 | Expired/replayed CRL, real revocation, stale witness and release gate tests | Qualify the actual service supervisor and all existing verifier caches and sockets | BLOCKED |
| B08 | Existing operator tests with V2 disabled | Device-loss rehearsal and complete physical V1 regression | BLOCKED |

## Database recovery exercise

The automated script starts a loopback-only disposable cluster using the
operator test fixture and PostgreSQL client tools. It exercises pre-enrollment
and pre-stop snapshots separately. Run unprivileged on Linux with /proc, the
Python cryptography package and the test build available.

For a manual rehearsal, use two disposable database names and a separate, persistent test witness
directory. Never substitute the production connection. Dump a migrated legacy
database before enrollment. Register a new public root, record the independent
marker and verify migration rollback fails. Restore the dump to the second
database. Keep the current marker and deployment configuration. Expect
`External.status/0` to return `witness_mismatch` and
`IssuancePolicy.with_issuer/3` to refuse even legacy issuance. Keep old and new
artifacts separate until the [recovery checklist](runbook.md) is satisfied.
Test startup of both the current release and a pre-policy release under the
supervisor. The latter must fail before Core runs.
