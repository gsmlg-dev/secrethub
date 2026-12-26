# External business CA protocol v1

This is an offline file exchange administered through the existing management
mTLS site. It grants no capability to machine or phone endpoints. All paths
below are relative to `/admin/api/pki/external`. Send no query parameters.
Use the existing management session and CSRF header on POST. The browser UI
is at `/admin/pki/external`. Do not enable proxy request or response capture.

| Method and path | Body fields | Success (200) |
| --- | --- | --- |
| GET `/roots` | — | Environment, mode, revision, halt state, active request, root and request summaries |
| POST `/roots` | `fingerprint`, `bundle` | Registered public root ID, fingerprint and mode |
| POST `/roots/{root}/crls` | `bundle` | CRL number, nextUpdate and halt status |
| POST `/intermediate-requests` | `root_id` | Request ID, state, digest, SPKI hash and expiration |
| GET `/intermediate-requests/{id}/bundle` | — | Exact immutable JSON bytes, SHA-256 in `x-sh-bundle-sha256` |
| POST `/intermediate-requests/{id}/import` | `bundle` | Candidate state, serial, request and certificate IDs |
| POST `/intermediate-requests/{id}/cancel` | Empty object | Pending key discarded, terminal state |
| GET `/intermediate-requests/{id}/impact` | — | Revision, fingerprints, CRL number, chain PEM, inventory, impact_sha256 |
| POST `/intermediate-requests/{id}/activate` | `expected_revision`, `impact_sha256` | Active request and certificate IDs, state and serial |
| POST `/halt` | `expected_revision` | Halted flag and new revision |

Use UUID strings, a nonnegative integer revision, and lowercase hex SHA-256
digests. `bundle` is a string containing the public file, never an archive,
path, URL or arbitrary JSON object. Unknown POST fields are refused. Reimport
the same response bytes for an idempotent result. A changed response for a
completed request is a conflict. Review a new impact before a retry.
The impact hash is an opaque server confirmation token. The preview inventory
covers persisted certificates only.

Disabled routes return 404. Malformed query usage returns 400. Session and
CSRF failures follow the management pipeline. Domain errors return a single
`error` field. Missing IDs return 404, stale or conflicting mutations 409,
expired requests 410, invalid packages 422, sealed private operations 423,
and unavailable storage, audit or state mismatch 503. Archive or private-key
fields have no valid request shape.

The machine-readable [OpenAPI 3.1 contract](openapi.yaml) describes all ten
management operations and the three public file types. A JSON schema alone
cannot check a signature, a trusted fingerprint or the original byte order.

## Files

Exchange UTF-8 JSON without a BOM. The frozen request is a single compact
ASCII object in the exact order below with no trailing LF. Transfer bytes
without reserialization. Use the full-file digest from Core through a second
trusted channel. All binary fields use standard padded Base64. Hash DER
bytes for certificate, CSR and subjectPublicKeyInfo fingerprints. Times in the
frozen request are Unix seconds in UTC.

- Root/CRL file fields are `format_version`, `environment_id`,
  `root_fingerprint`, `root_der_b64`, `crl_der_b64`. Core accepts only the
  separately pinned self-signed CA and a valid signed numbered CRL.
- The ordered request fields are `format_version`, `environment_id`,
  `request_id`, `root_fingerprint`, `profile`, `csr_der_b64`, `csr_sha256`,
  `spki_sha256`, `subject`, `validity_limit`, `expires_at`.
- The public response contains `format_version`, `environment_id`,
  `request_id`, `root_fingerprint`, `csr_sha256`, `spki_sha256`,
  `certificate_der_b64`, `root_der_b64`. The enclosed root is compared with
  the registered root. It cannot establish new trust.
- The format version is the integer 1. Only `intermediate-p384-v1` is
  supported. Root and intermediate use named P-384, ECDSA/SHA-384, one CN
  (`SecretHub <environment> Root` or `SecretHub <environment> Intermediate`),
  critical CA constraints with path lengths 1 and 0 respectively, critical
  keyCertSign and cRLSign only, SKI and matching AKI. No extra extensions.
  CRLs are valid for at most 30 days. Updates are strictly numbered and
  cumulative. The signer limits the input request to 8 KiB. Core limits
  responses to 16 KiB and public root files to 140,000 bytes.

See [runbook](runbook.md) for backup, rotation, revocation and recovery.
