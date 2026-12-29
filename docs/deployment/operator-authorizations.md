# Mobile authorization review

This extension requires the [managed operator listener and pairing](operator-pairing.md).
File-backed clients keep their original two reads. The extension is off by default.
Keep the Web Admin recovery path available. For opt-in reminders, see the
[notification rollout and recovery guide](operator-notifications.md).

## Enable in a test environment

1. Upgrade all Core and Web nodes together. Run the release migration or
   `mix ecto.migrate -r SecretHub.Core.Repo` before serving traffic. The first two
   20261226 migrations add CLI grant digests, role and policy version triggers,
   an Agent decision counter and an index. No devices receive new rights.
2. Apply the GET allowlist in [Caddyfile.operator](../../infrastructure/caddy/Caddyfile.operator)
   on the dedicated mTLS host. Keep Admin, Agent and machine APIs on their own
   hosts. Suppress access logs for the machine CLI claim URL at every proxy.
   The existing polling URL contains a bearer credential.
3. Set `SECRET_HUB_OPERATOR_AUTHORIZATIONS=true` alongside pairing, then restart.
   Business reads and decisions require an active managed device and an
   unsealed Vault. The separate Vault contribution grant is optional.
4. Issue a new invitation under `/admin/operator-devices`. Verify both key
   fingerprints and select the smallest useful set of rights during registration.
   Complete activation on a compatible phone. Changing rights requires new
   enrollment. Revoke the superseded device and retire its client certificate.

| Grant | Scope | Required read grant |
| --- | --- | --- |
| `inbox.read` | Pending CLI, Agent and SSH requests | — |
| `push.self` | Sign this device’s optional notification binding or removal | `inbox.read` |
| `access.read` | CLI grants, enrollment history and SSH identity state | — |
| `cli.decide` | List CLI roles, approve with an explicit role or reject | `inbox.read` |
| `cli.revoke` | Revoke an approved or consumed grant and its renewal chain | `access.read` |
| `agent.decide` | Approve a live registration for CSR submission or reject it | `inbox.read` |
| `ssh.approve` | Approve a pending SSH identity | `inbox.read` |
| `ssh.retire` | Retire an approved SSH identity | `access.read` |
| `device.read` | Managed devices, certificate fingerprints, validity and last bootstrap or status check | — |
| `device.revoke` | Sign revocation of another active managed device in this environment | `device.read` |
| `pki.read` | Business root and intermediate CA metadata | — |
| `audit.read` | Operator device changes, contributions and signed business decisions | — |

Inbox and access reads each span all three domains. A CLI decider can choose any eligible
AppRole. Reserve this grant for trusted administrators. Agent approval leaves
CSR verification and certificate issuance in the existing enrollment flow.
SSH actions manage identities, not individual login attempts. Retirement
changes subsequent authorization decisions and does not terminate active sessions.

## Review and sign

Under `/operator/v1`, GET `requests?kind=cli`, `access?kind=agent` or
`roles?kind=cli`. Requests and access accept `cli`, `agent` or `ssh`. Roles only
accept `cli`. Pages contain up to 20 items ordered by ID. Append `&cursor=`
and the previous page's opaque next cursor. Cursors expire after ten minutes.
Use GET `{section}/{kind}/{id}` to re-read a record. Records are projections,
not full database rows. Unsafe, incomplete or oversized previews require Web Admin.

Use GET `devices`, `certificates` and `audit` for the three independent
security views. Use `?cursor=` for subsequent pages and append `/{id}`
without a query to fetch one item. Certificates and audits are read-only.
Device and audit rows are scoped to the current environment. Certificate
records are the shared business CAs, excluding client and client-auth CA
records. The audit timeline shows recorded changes in descending sequence
order, excluding reads, unregistered invitations and arbitrary event details.
It is a subset of the full Web audit log.

Compare the CLI user code with the requesting terminal. Treat all client names
and host metadata as untrusted. The public record ID is distinct from the CLI
polling credential. A role reference is a database UUID, never the login RoleID.
Verify the policy preview, TTL and source before approving. For Agent and SSH,
compare host and key fingerprints independently and inspect any affected access.

POST `challenges` and `decisions` use the existing managed session, CSRF and
device signature protocol. A signature binds the reviewed record, revision,
operation and options including the selected CLI role revision. State changes,
resets or a new seal epoch invalidate an outstanding review. Refresh and
review again. If a reply is lost, GET `operations/{client_operation_id}` from
the original device. Never automatically resubmit a decision.

## Blocking another phone

Grant `device.revoke` only to an updated, trusted manager. Device inventory
alone remains read-only. After checking the peer ID and client fingerprint, sign
`device.revoke` with target kind `device`, the target UUID, its displayed revision,
empty options and no role. The result is `revoked`. The actor must remain active
and distinct from the target, so a phone cannot remove the last active manager.
Read-only records include the last status check. Actionable peer records omit
it so a polling phone cannot invalidate the review. Signed previews still match
the entire displayed record, including the permissions and certificate dates.
Both devices are locked in UUID order, and an intervening revocation, change of
version or stale preview invalidates a new decision. Exact retries by the current
manager return the original receipt. Push removal, the version increment and
the linked `operator.device.revoke` (actor) and `operator.revoked` (target)
audit records commit with that receipt under the same correlation ID.

Use Web Admin for self-removal, pending registrations, a sealed Vault or loss of
all managers. Revoke the leaf at the issuer separately. Removing the registration
does not erase remote data or retract an accepted share. Review the recovery
plan before rotating any exposed shares. To roll back, retire upgraded registrations
before installing clients that reject unknown capabilities.

## CLI scope and rollback

Mobile-approved CLI tokens support policy-checked Secret data and metadata
paths and renewal. Supported conditions are UTC time of day and IPv4 ranges
based on the connection peer, which can be a proxy. Use Web Admin for other
workflows. Changes to the selected role or bound policy invalidate the mobile
grant, including after values are changed back. Existing Web approvals retain
their original semantics.

To stop new mobile decisions, turn the flag off, restart and remove the extra
GET routes. This does not undo decisions or revoke existing grants. Revoke
outstanding mobile CLI grants, including unclaimed approvals and renewals,
before downgrading to software that lacks these restrictions. Keep the
additive schema in place until every upgraded process has stopped.

## Verification

Run `MIX_ENV=test python3 scripts/test_operator_mtls.py` with the prerequisites
in the pairing guide. It uses temporary identities and exercises the real
Caddy, Bandit and PostgreSQL boundary, including CLI approval, one claim,
renewal and revocation. The Operator HTTP tests cover Agent reset and heartbeat
behavior and verify SSH activation and retirement against runtime authorization.
Pass `--real-cli` to build the CLI escript in a temporary home and drive
login, reads, filtered metadata, renewal and revocation against the loopback
machine HTTP endpoint. Only the operator traffic crosses Caddy mTLS here.
The Agent test uses a loopback HTTPS endpoint for registration, certificate
issuance, mTLS WebSocket join and finalization. Its operator request uses
the signed Plug test client. Run separate Android and iOS device checks
before rollout.
