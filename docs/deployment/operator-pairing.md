# Mobile device pairing and Vault unseal

Use this with the dedicated [SecretHub mobile app](https://github.com/gsmlg-app/secrethub).
Exercise it first with disposable credentials and v4 test shares. Keep the independent
Web recovery route available throughout. Mobile contributions are restricted to a
single Core process. The mobile app cannot initialize a Vault, reconstruct the master
key or administer other devices.

## Prepare a test deployment

1. Apply the Core migration `20261225000000_create_mobile_operator.exs` before enabling
   pairing. Use the normal release migration or `mix ecto.migrate -r SecretHub.Core.Repo`
   in development. The new tables hold invitations, devices, and operation receipts.
   Neither operator decisions, share bytes, salts nor private keys belong in them.
2. Configure the [dedicated listener and proxy](operator-readonly.md) first. The
   external registry is still required. For a managed-only lab, use
   `{"environment_id":"lab","devices":[]}` with a matching environment. Keep managed
   leaf certificates out of the file registry. The two identity sources are independent.
3. Use the [operator Caddy example](../../infrastructure/caddy/Caddyfile.operator)
   on a separate hostname. Require mTLS using only the dedicated mobile client CA.
   Caddy terminates TLS and forwards sensitive bodies over protected loopback. Keep
   the namespace private. Suppress header, body, crash and debug capture, including
   at intermediaries. Do not expose the upstream or the management site on this host.
4. Keep the Web management client trust pool separate. The mobile TLS server chain
   must already be trusted by the device and match the configured root pin. Use a
   lowercase DNS name with an exact SAN. Keep the external mobile issuer and the
   recovery path usable while Core is sealed.
5. Set these additional Core runtime values and restart. The feature flags default
   to off. Start with pairing alone and validate status before enabling contributions.

| Setting | Purpose |
| --- | --- |
| `SECRET_HUB_OPERATOR_PAIRING=true` | Enable the management page and managed device protocol on the enabled operator listener. |
| `SECRET_HUB_OPERATOR_CLIENT_CA` | Absolute path to the **public PEM** of the dedicated mobile client issuer used by Caddy. It signs client leaves directly. |
| `SECRET_HUB_OPERATOR_ROOT_SHA256` | Lowercase SHA-256 hex of the **server TLS root certificate DER**. Confirm on a separate trusted channel. |
| `SECRET_HUB_OPERATOR_SESSION_KEY_FILE` | Protected file containing 32 fresh random bytes encoded as 64 lowercase hex characters. Alternatively set `SECRET_HUB_OPERATOR_SESSION_KEY` alone. Keep separate from the proxy token and every other key. |
| `SECRET_HUB_OPERATOR_AUTHORIZATIONS=true` | Enable [mobile authorization review](operator-authorizations.md) for separately granted managed devices. Requires pairing and an unsealed Vault for use. |
| `SECRET_HUB_OPERATOR_VAULT=true` | Permit explicit grants of `vault.contribute` and signed contributions. Pairing must also be enabled. |
| `SECRET_HUB_OPERATOR_SINGLE_CORE=true` | Explicit deployment assertion required for Vault writes. This flag cannot detect a second process. Route all Web and operator submissions to one SealState. |

Never enable contributions across replicas. The configured node and Vault labels
must be stable and unique to the deployment. Progress, duplicate tracking and
the current epoch are in-memory. A Core restart resets the sealed cycle. Review
the actual status again after any restart or authority change.

## Pair a device

1. On Web Admin open `/admin/operator-devices`. Create an invitation. The same
   15-minute window covers proof, certificate issuance, registration and activation.
   Scan the locally rendered QR code or download the public invitation JSON.
   Both carry exactly the same bytes as the text box. Do not reformat the JSON
   or append a newline. Compare the environment, origin,
   eight-character code and full root fingerprint independently.
2. On the phone generate separate P-256 transport (Kt) and approval (Ka) keys.
   Enter a device label and authorize the public request. Return that request to
   the admin page. The server checks the Kt CSR, Ka proof and invitation binding.
   Compare both complete public key fingerprints with the physical device.
   Possession proofs do not establish hardware attestation.
3. Have the independent mobile issuer sign the verified Kt CSR. Require explicit
   CA false, digitalSignature without keyCertSign, and clientAuth as the sole EKU.
   Return the public leaf PEM or Base64 DER. Never upload the issuing key.
4. Register the device. Leave the grant unchecked for status only. Enable the
   additional contribution permission only when required. Return the public
   registration response (download or exact JSON) to the phone together with
   the public server root. Keep the CA private key offline.
5. Verify identity and permissions on the phone, then activate with a fresh Ka
   signature over the server challenge. Until activation the device can bootstrap
   and complete its activation flow only. Cancel unused invitations. Revoke an
   expired pending registration and pair again with fresh keys and certificate.

## Submit one share

Only an active, authorized device can contribute to a sealed, initialized Vault
with a current v4 share generation. Review the destination, epoch, revision,
generation, progress and threshold. The phone accepts one native input or one
locally protected share. The challenge binds a salted commitment. Only the
approved decision sends the share and salt. A threshold of one unlocks on the
first valid share. With a higher threshold, add independent shares through
Web or other authorized devices. Different phones must use distinct coordinates.

The authenticated API is restricted to these resources under `/operator/v1`.
The legacy file registry still allows only the first two reads.

| Method and resource | Contract |
| --- | --- |
| GET `bootstrap` | Returns device state, identity, grants and a five-minute CSRF token with a secure host-only session cookie for managed devices. |
| GET `status` | Returns current Vault status. Managed devices receive epoch and revision. Only eligible contributors receive the current generation. Send `X-SecretHub-Status: 2` for two additional fields on managed devices. |
| POST `challenges` | Requires cookie and `X-CSRF-Token`. Creates a device-scoped operation with a new client UUID and a challenge valid for at most 90 seconds. |
| POST `decisions` | Requires the same protection and compact ES256 JWS over the exact issued segments. Revalidates device, target and current intent. |
| GET `operations/{client_operation_id}` | Retrieves only the calling device's receipt. This is the recovery path for a lost response. |

The opt-in status response adds `certificate_expires_at` (the registered
credential's effective UTC expiry, the earlier of client leaf and issuer
expiry) and `contributed` (a boolean for the authenticated device in this
exact Vault epoch). Read both from the response data object. The
original status shape is unchanged without the header and for file devices.
On older servers these fields can be absent. Treat missing values as unknown.
When contributed, wait for other holders and keep local share maintenance
available. Core still enforces duplicate-device and duplicate-coordinate checks.

Each accepted contribution must still pass the serialized SealState checks.
Core rechecks the device under lock before committing the receipt and audit.
A revocation committed first prevents publication. An already committed
contribution cannot be withdrawn. A concurrent Web contribution invalidates a
stale review. Duplicate operation IDs, devices or coordinates cannot advance
the same cycle twice.

## Failures and rollback

- Persist the public client UUID before sending. After interruption, read its
  receipt. Never blindly replay a decision. `pending` and `accepted` are nonfinal.
  An expired pending request is rejected. An expired accepted operation with no
  durable outcome is reported as `unknown`. Check actual state and the audit
  trail before starting a new user-confirmed operation. A receipt records an
  event and does not prove the Vault is still unsealed.
- Revoke missing devices through Web Admin, revoke their leaf at the issuer and
  enforce revocation at the TLS boundary. Delete local materials separately.
  If a share may have been exposed, use the independent recovery and rotation
  procedure. Device revocation does not invalidate the underlying share.
- Turn off the Vault flag and restart to stop contributions. Disable pairing
  to leave just the file registry. Disable the listener and remove the Caddy
  site to stop all operator access. Retain receipts and audit records. Avoid
  dropping the migration during an incident.
- Review retention of invitations and receipts in your deployment. Automatic
  pruning, client certificate renewal and cluster coordination are out of scope.

## Verification

Run with test dependencies and a local test database. The separate integration
script starts its own temporary PostgreSQL cluster and requires an unprivileged
Linux account, /proc, memfd, Python 3.11+ with cryptography, PostgreSQL 16 tools
and Caddy 2.10+ on PATH.

```sh
MIX_ENV=test mix compile --warnings-as-errors
MIX_ENV=test mix test apps/secrethub_web/test/secrethub_web_web/operator_*_test.exs apps/secrethub_core/test/secrethub_core/vault/
MIX_ENV=test python3 scripts/test_operator_mtls.py
```

The script uses two simulated holders and a temporary peer with real mTLS, Caddy, Bandit, Core and
PostgreSQL. It mixes their contributions with a call to the existing Web-domain
unseal function in a disposable 3-of-5 Vault. It also checks revocation over an
existing connection. Verify the [physical device matrix](https://github.com/gsmlg-app/secrethub/blob/main/app_plugin/operator_security/README.md#verification-gates)
separately before handling production material.
