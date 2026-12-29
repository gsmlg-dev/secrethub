# Static runtime authorization and cutover

## Management cutover checklist

Use the mTLS-protected management interface at `/admin/policies`. In an
authorized Core console, `SecretHub.Core.Policies.runtime_policy_inventory()`
returns the same review list with policy IDs, scopes and validation messages.
Run `SecretHub.Core.AuthorizationVersions.report()` separately to check for
missing or ambiguous subjects. Neither check changes stored grants.

1. Review **global** policies first. Legacy empty bindings without a detached
   marker still apply globally. Bind each policy to its intended subjects or
   explicitly confirm that it should remain global. Saving a new policy with
   no selection requires explicit global confirmation.
2. Review flagged documents before replacing them. Runtime grants use dot
   paths, explicit operations and UTC time restrictions. Existing IP or TTL
   restrictions are preserved until replaced. If the current runtime cannot
   enforce a restriction, keep the grant disabled or detached. Do not remove
   a restriction simply to pass validation. AppRole compatibility policies
   use a separate evaluator.
3. Select Agent or application subjects by their typed IDs. Removing the
   final binding requires confirming **detached** scope and grants nothing.
   Rebind the policy to enable it again. A detached policy cannot be made
   global by editing it. Workload-specific binding safeguards still apply.
4. Simulate both the intended subject and an unrelated subject. The result
   covers this policy only. Check the actual Agent request separately because
   other policies, a second application gate, certificate validity and Vault
   state can still deny it. Reload a stale editor before retrying a change.

Runtime editor writes and deletes require a successful audit append in the
same transaction. Review `policy.runtime_changed` events after changes.
There is no automatic rewrite of existing policy documents or scopes.

## Agent operations and observability

- A connection is local to the serving Core node. Its registry can be
  unavailable even when registration records are readable. An accepted
  disconnect (HTTP 202) means that Core sent a request to the registered
  channel. Check for a later disconnect or reconnect. The Agent may reconnect
  automatically. A missing local channel returns 409.
- Revoke an Agent to stop future authorized requests. Core records the
  revocation and revokes its linked certificate transactionally. Rotate any
  previously delivered credentials as needed. Before deleting a registration,
  remove dependent applications and policy bindings. Deletion also removes
  owned host credentials. Review these dependencies before confirming removal.
- Remote restart, forced reconnect and the unimplemented bulk maintenance
  actions return HTTP 501. Use the host service manager for process control.
- Latency percentiles use up to 512 completed Phoenix endpoint requests on
  this node over the last 60 seconds. The sampler retains only timestamps
  and durations. No samples and unavailable measurements are distinct from
  measured zero. Lease counts include only unexpired, unrevoked records.

## Agent-scoped local reads

The negotiated `local_socket_read_v1` capability enables `secret:read_local`
from the Agent's private Unix socket without application credentials. Core
derives the Agent and certificate from trusted socket assigns and rejects
caller-supplied identity. Under global epoch and Agent subject/entity locks,
it revalidates the current Agent/certificate and evaluates the canonical Agent
policy subject. Typed authorization state, durable Vault readiness, exact
cached revisions, managed-certificate delivery and checked audits are required.

Local reads share Agent permissions. They carry no application ID and use the
existing audit representation `identity_status=unverified`, `attribution=none`;
this describes absent application attribution, while Agent identity is bound
to mTLS. They remain associated with that Agent without adding verified
application access counts. Legacy and application-authentication floor checks
remain in force on their respective paths.

## Application-certificate reads

Application reads derive Agent identity from the authenticated Core-Agent socket,
and derive application identity from the canonical certificate association.
Claims never select an Agent. A durable `typed_runtime_authorization` marker is
required before the typed runtime read path can release any value.

Reads acquire the global epoch, Agent subject, and application subject locks in
that order, then hold entity/certificate/path/current-secret locks through the
transaction. Both typed policy gates must independently allow the canonical dot
path. Explicit deny and malformed applicable conditions fail closed. The Vault
must verify its durable configuration even for exact-revision `not_modified`.
Allow and deny audit appends are required; no secret value enters their metadata.

Mutation statement triggers acquire the global epoch exclusively before entity
DML and bump typed subject versions atomically. Contexts that first lock rows
explicitly acquire the epoch before those rows. This conservative implementation
serializes authorization writers. Direct SQL DML is covered; callers must not
first lock entity rows in an ad hoc transaction before invoking these contexts.
Per-path revisions remain after deletion and advance on recreation and mutation.

`UpgradeGates.activate_app_certificate_v2/1` is the cutover operation. It reruns
canonical and typed preflights under the epoch lock, requires capable fresh
Agents, and requires exact acknowledged snapshots for stale or retired Agents.
It durably raises the minimum UDS authentication version to 2. The database rejects
lowering or deleting that floor, and every runtime read rechecks it under the
shared epoch lock. The post-transaction broadcast is advisory: missing notification
cannot authorize a v1 request after cutover. Agents persist their maximum observed
floor before acknowledgment and must reject a restored Core with an older floor.

The compatibility release retains legacy columns and existing many-app Agent
assignments. A future separately reviewed contract release may remove legacy
authorization only after every deployed node advertises canonical capability and
all preflights have been rerun with zero findings. No destructive contract
migration or production cutover is part of this change.

The focused runtime test fixture uses disposable PostgreSQL databases and real
pool connections. Shared SQL Sandbox transactions cannot validate the separate
Vault process's durable reads or concurrent PostgreSQL locking. The test role
therefore needs permission to create its isolated databases; cleanup drops only
those generated fixtures.
