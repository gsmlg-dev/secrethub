# Read-only SecretHub operator endpoint

This guide describes the file-backed read-only profile. The dedicated loopback
listener is disabled by default. File registration permits only authenticated
status reads. For managed devices, see [pairing and Vault unseal](operator-pairing.md).
Managed features are opt-in and do not grant new rights to file registrations.

## Prerequisites

Run Caddy and Core in the same controlled network namespace. Do not publish
the upstream port. Caddy must independently maintain the server certificate,
the dedicated mobile client trust chain and its revocation policy. Do not add
the mobile CA to the Web Admin trust pool or make operator access depend on
unsealing the same Vault. Preserve the existing separate recovery entrance.

A pre-enrolled device has a clientAuth leaf certificate whose private key
remains on that device. Check its chain, key usage and validity with the
administrator. Obtain its SHA-256 fingerprint over the DER-encoded certificate
as 64 lowercase hex characters, without separators. Record the leaf validity
window or a shorter interval.

## Runtime

| Input | Meaning |
| --- | --- |
| `SECRET_HUB_OPERATOR_ENABLED` | Only `true` or `1` starts this endpoint. Defaults to disabled. Requires the Core role (`core` or `all`). |
| `SECRET_HUB_OPERATOR_PORT` | Local HTTP port, default 4667, always bound to 127.0.0.1. Choose a port separate from the other listeners. |
| `SECRET_HUB_OPERATOR_ORIGIN` | Dedicated HTTPS origin such as `https://operator.example.test`. Use a separate hostname from existing Web and Human sites. |
| `SECRET_HUB_OPERATOR_ENVIRONMENT_ID` | Stable identifier matching the registry and enrolled client, for example `lab`. |
| `SECRET_HUB_OPERATOR_NODE_REF`, `SECRET_HUB_OPERATOR_VAULT_REF` | Stable public node and Vault labels. They identify this deployment, not a live unseal epoch. |
| `SECRET_HUB_OPERATOR_DEVICES_FILE` | Absolute path to the external registry, readable by Core and writable only by the operator. |
| `SECRET_HUB_OPERATOR_PROXY_TOKEN_FILE` | Protected file with 32 independent random bytes encoded as 64 lowercase hex characters. Alternatively supply the value via `SECRET_HUB_OPERATOR_PROXY_TOKEN`. Do not supply both. |

Supply the same dedicated proxy credential to the Caddy process as
`SECRET_HUB_OPERATOR_PROXY_TOKEN` using your runtime credential manager.
Keep it out of clients, source, Caddy access/debug logs and support bundles.
Rotate it by changing both services together. Do not reuse management, audit
or Agent secrets. Missing and conflicting inputs stop startup when enabled.

The standalone [Caddy site example](../../infrastructure/caddy/Caddyfile.operator)
disables Caddy's admin API and automatic HTTP redirects. Use a dedicated
instance to keep its settings independent of the Web and Agent sites. It
requires and verifies a client certificate, forwards only the fixed operator routes
and overwrites both internal request headers. The two POST routes and receipt
route require managed devices. The [authorization routes](operator-authorizations.md)
for requests, access, roles, devices, certificates and audit require additional grants. For a read-only site
allow only the bootstrap and status GET routes. It assumes that leaf revocation
is enforced via the registry below. Configure your CA's handshake revocation
policy separately as needed. Replace the test hostname and TLS paths and
check the site's SNI separation with your Caddy distribution before use.
Caddy must not expose the legacy site to this client chain on any host.
Do not create an HTTP fallback or an unauthenticated health route.

### Device registry

Example with a synthetic fingerprint, for an isolated test environment only.

```json
{
  "environment_id": "lab",
  "devices": [
    {
      "device_id": "test-phone",
      "device_version": 1,
      "leaf_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "state": "active",
      "not_before": "2026-01-01T00:00:00Z",
      "not_after": "2027-01-01T00:00:00Z"
    }
  ]
}
```

Identifiers use 1–64 ASCII letters, digits, periods, underscores or hyphens,
starting with a letter or digit. Versions are positive 32-bit signed integers.
The UTC interval includes the start and excludes the end. Use unique IDs and
fingerprints. An empty list admits no devices. Entries may be `active` or
`revoked`. The whole file is limited to 64 KiB and 128 devices. Invalid input
or an unavailable file prevents reads. Never fall back to a prior allowlist.

To revoke a device, replace the file atomically with its state set to
`revoked`. Every request reads a fresh snapshot, including on a reused TLS
connection. A request already admitted may finish. Revoke the leaf at the
external CA too. Reconcile registry contents against independent revocation
records before restoring a backup. Do not reuse a revoked identifier or
fingerprint. File administration and its change history belong to the host
operator. Registry versions are informational and do not prevent rollback.

## API and verification

Both routes take no query parameters or body and return no-store JSON.
All active file registrations have precisely `status.read`. The instance
rate limit is 60 reads per device per minute. Successful reads require a
persisted audit event containing the device reference and server trace ID.
Filter proxy errors and enforce transport-level connection limits at Caddy.

| Path | Successful data |
| --- | --- |
| GET `/operator/v1/bootstrap` | `protocol_min`, `protocol_max` (both 1), `environment_id`, `device_id`, `device_version`, `capabilities` (only `status.read`), `features` (only `status`), `server_time` |
| GET `/operator/v1/status` | `environment_id`, `node_ref`, `vault_ref`, `state`, `initialized`, `sealed`, `progress`, nullable `threshold` and `total_shares`, `recovery_required`, `server_time` |

The JSON envelope has a fresh `request_trace_id`, UTC `server_time`, and
either `data` or `error` with `code` and `retryable`. A 403 rejects unauthorized
requests. A 404 means the exact method or target is outside this read API.
A 429 includes Retry-After. A 503 indicates unavailable Core, registry or
audit. TLS and routing failures may not have a JSON body. Vault state is
the current in-memory SealState observation. Treat `loading`, `unavailable`
and `recovery_required` distinctly from an empty or operational Vault.
There are no write credentials, CSRF state, enrollment capabilities or
unseal-generation data in this protocol increment.

Run the focused suites in the repository development environment.

```sh
MIX_ENV=test mix test apps/secrethub_web/test/secrethub_web_web/operator_{config,endpoint}_test.exs
caddy adapt --adapter caddyfile --config infrastructure/caddy/Caddyfile.operator >/dev/null
```

Test actual TLS in isolation with an authorized leaf, an unrelated CA, a
trusted but unlisted leaf and no leaf. Check forged internal headers are
overwritten, a revoked device cannot read again, and a raw loopback HTTP client
without the proxy credential cannot supply a fingerprint by itself. Verify
old admin, machine and Agent routes are unreachable through this site, including
when a valid operator certificate is used. Disabling the feature and restarting
Core removes this listener. Do not change other management or recovery routes.
