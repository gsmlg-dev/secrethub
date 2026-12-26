# Operator approval reminders

Mobile reminders are optional. The inbox remains authoritative. A provider can accept
a message that never appears on a phone. A worker can retry a message that already
appeared. A late message grants no rights. Nothing on the lock screen can approve,
reject, unseal, or select a specific request.

## Staging rollout

1. Keep the independent Web Admin site and recovery shares accessible. Start from
   [managed pairing](operator-pairing.md) and [authorization review](operator-authorizations.md).
   Keep push off. Upgrade Core and Web as a unit and run Core migrations
   `20261226000003` and `20261226000004` using the release migrator or
   `mix ecto.migrate -r SecretHub.Core.Repo`. They add a device generation, encrypted
   destinations and a delivery table. Check the existing Styx migrations as well.
2. Apply [Caddyfile.operator](../../infrastructure/caddy/Caddyfile.operator) on the
   dedicated mTLS host. Add only GET `/operator/v1/push` to the previous allowlist.
   Do not log headers, query parameters, request/response bodies, database binds or
   outbound provider URLs. Disable body capture in traces, crash reports and proxies.
3. Set `SECRET_HUB_OPERATOR_ENABLED`, `SECRET_HUB_OPERATOR_PAIRING` and
   `SECRET_HUB_OPERATOR_AUTHORIZATIONS` to `true`. Configure at least one
   [staging provider](operator-push-providers.md). Set
   `SECRET_HUB_OPERATOR_PUSH_ENABLED=true` on Core, then restart. Check for
   the sanitized invalid-configuration warning. Missing or invalid credentials at
   startup disable reminders without disabling the inbox. Check the Styx
   `operator_push` queue and the minute sweep. Leave production disabled.
4. Register a fresh device from `/admin/operator-devices` with `inbox.read` and
   `push.self`. No existing device gains new rights. Neither grant confers
   approval authority. Activate, unseal through the usual channel, then choose
   **Enable reminders** on the device. Allow the OS prompt and verify the signed
   operation. Test refusal, offline refresh and removal on each platform.
5. Start a disposable CLI login. Check the generic alert, authenticate on tap and
   compare the **live** code to the original terminal. Resolve a second request
   in Web before opening the alert. It must not be actionable on mobile. Repeat
   for Agent registration and a newly reported SSH identity. Heartbeats and
   refreshes should not produce additional alerts. Exercise OS token rotation,
   unlink, device revocation and seal with work queued.

## Protocol and storage

The GET is scoped to the current active device and current CA, requires an unsealed
Vault and returns a revision, enabled environments, binding state and, when bound,
platform, environment and token digest to the native client. No device selector or
token lookup exists. Use the ordinary CSRF-protected challenge, decision and receipt
flow for `push.bind` and `push.unbind`. Each binds the device, revision and Vault
epoch. Bind signs platform, app ID, provider environment and the token commitment.
Only the final bind POST carries the corresponding token as `push_token` over
mTLS. Neither the signature nor the receipt contains the raw token. A changed token
requires an explicit new bind. An uncertain response is reconciled using the
original public operation ID.

Core encrypts the destination with Vault material and verifies its routing context
on use. A live destination cannot be shared across devices. Unlink or revoke the
old device before re-pairing it. Invalid-token feedback clears the ciphertext only
for the exact revision attempted. Jobs carry no credentials. The same business
transaction stores the new pending object, per-device outbox row and Styx wakeup.
A database failure can roll that transaction back. A network failure after commit
cannot roll back the request. A notification contains generic copy and a random
event UUID. Providers still see the destination and timing.

Delivery uses batches of ten, 90-second leases and up to six counted attempts with
jitter. A paused Vault does not consume the retry budget. The minute sweep recovers
missed wakeups. No in-flight message can be recalled. Queued work is checked against
the current pending object, expiry, grant, certificate, device and endpoint revision.
The sweep prunes up to 500 rows per category at a time, including completed,
discarded and invalid-token deliveries after seven days, applied/rejected or unused
pending operations 30 days past expiry, and unreferenced invitations one day past
expiry. Keep failed deliveries and unresolved contributions for investigation.
These sweeps run only with push enabled.

## Monitoring

Subscribe an internal metrics exporter to these Telemetry events. No IDs, tokens,
HTTP paths, exception text or raw provider responses should become metric labels.

| Event suffix after `[:secrethub, :operator]` | Measurements and labels | Suggested first alert |
| --- | --- | --- |
| `[:decision]` | count and duration in native time units by HTTP status | Any 5xx or sustained p95 above two seconds. Investigate repeated 410, 409 or 429 separately |
| `[:push, :backlog]` | pending, failed, oldest_seconds | New failures, no sweep for three minutes while enabled, or oldest above 120 seconds while unsealed |
| `[:push, :delivery]` | count and age_seconds by result | Any failed result, surge in invalid_token, or persistent queued attempts |

Convert native durations with `System.convert_time_unit/3`. A successful HTTP
response may contain a rejected receipt. Reconcile the actual result through
authorized audit and receipt reads. Check clock synchronization, sealed state,
credential validity, provider availability and queue activity before changing
capacity. Avoid blind replay. Ask the operator to refresh the inbox.

## Recovery and rollback

- **Lost or replaced phone.** Revoke the device in independent Web Admin, then
  revoke the client leaf with the issuing CA. Test the old open TLS connection
  and a fresh connection. Device revocation removes the destination even when
  push is off. Clearing local keys or disabling OS alerts alone cannot do this.
  Check audit and unresolved receipts. Rotate affected shares if exposure is
  possible. Previously accepted contributions remain accepted.
- **CA renewal.** Inventory expirations in advance. Stage a separate mobile client
  CA and fresh credentials. Test server trust, Caddy and Core issuer pinning in
  isolation. Keep independent Web access through the cutover. Stop the mobile
  route and push, revoke the old registrations, switch both trust configurations
  together, re-enroll and re-bind. Do not assume a dual-issuer grace period.
- **Recovery or old database.** Keep threshold shares separately held and offline
  with enough material to recover without any phone. Rehearse Web recovery with
  disposable shares. Restore to an isolated network with operator ingress and
  provider egress closed, all operator switches off and jobs stopped. Reconcile
  external revocations, client CA trust, audit continuity, devices, endpoints and
  pending jobs against an independent record. If uncertain, invalidate old
  devices, replace the mobile CA and pair anew before opening ingress. A snapshot
  can resurrect an old binding. Do not trust its revocation state alone.
- **Disable or roll back.** Unlink where possible. Block provider egress, set
  `SECRET_HUB_OPERATOR_PUSH_ENABLED=false` and restart all Core nodes. Remove the
  push route. Verify manual review and independent Web recovery. Stop admission
  and reconcile outstanding operations before a binary downgrade. Keep additive
  migrations, restrict mobile ingress if the previous version cannot read the
  new grants, and revoke affected devices using the current version first.
  Do not restore an old database to roll back the executable. Recheck retained
  pending work and old credential scope before re-enabling.

## Reproduction

Use the isolated test database and run the operator Web suites plus
`apps/secrethub_core/test/secrethub_core/operator/`. On Linux run
`MIX_ENV=test python3 scripts/test_operator_mtls.py --real-cli` as an unprivileged
user with the normal smoke dependencies and a compatible `pg_dump`. Allow a
full rate-limit window. This exercises real loopback Caddy, Core, CLI and PostgreSQL
with disposable identities. Capture observes only event UUIDs. The script checks
synthetic token markers in service output, replies and a data export. The provider
suite separately checks loopback TLS requests. Neither check establishes cloud
delivery, signed mobile installation, hardware key protection or OS snapshot safety.

For the database failure drill, add `--recovery-check` and install a matching
`psql`. The script restores the pre-unlink snapshot into a different database
inside its throwaway cluster. It verifies that the previous destination really
exists there, disables connections to the copy, disconnects the live fixture
and expects a 503 from the operator API. It restores connections only to the
live database and checks that the revoked device still cannot authenticate.
The restored database never serves the API or runs workers. The exercise does
not simulate a production failover or verify off-site backup and CA custody.
