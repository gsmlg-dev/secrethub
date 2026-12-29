# Deploy SecretHub

This guide covers the single-operator profile from the current source tree. Pin
a matching release or immutable image digest for production. Check the release
notes before using an older package. No desktop keyring, default administrator
password, Redis or distributed Erlang is required.

| Boundary | Endpoint | Who can use it |
| --- | --- | --- |
| Management | Caddy HTTPS with required client certificates | Operators with a certificate from the configured management CA |
| Private backend | `127.0.0.1:4664` in Core's network namespace | Caddy only. Never publish the port |
| Agent and machine API | HTTPS and WSS on `4665` when enabled | Enrollment and machine routes enforce their own proofs. The Agent socket requires a verified Core-issued client certificate |
| Local credentials | Agent Unix socket | Processes allowed to use that identity and its policies |

Before promotion, review [production qualification](testing/production-qualification.md)
for monitoring, recovery timings, rollback limits and continuous test evidence.

## Local Docker Compose installation

Use a new checkout on a trusted Linux host with Docker Compose v2, Python 3,
OpenSSL 3, Bash and OpenSSH. The example builds the current releases for local
use. Its management PKI is for testing and expires after 90 days. For real
deployments use your own Caddy trust boundary and external recovery procedures.

1. From the repository root, run `./docker-dev.sh init` **once**, then
   `./docker-dev.sh up`. The wrapper builds the release, starts PostgreSQL 16,
   runs the migration job, checks the exact schema and starts Core and Caddy.
   There is no Agent listener yet.
2. Trust `.secrethub-compose/server-ca.crt` for this local endpoint. Use
   `client.crt` and `client.key` from the same directory for client authentication.
   For a browser, export them as a password-protected PKCS#12 using
   `openssl pkcs12 -export -in .secrethub-compose/client.crt -inkey .secrethub-compose/client.key -out .secrethub-compose/client.p12`
   and import the result into a dedicated test profile. Verify the connection
   fails without a client certificate. Never import either CA private key.
3. Visit [Vault initialization](https://localhost:8443/vault/init) only for a
   confirmed empty Vault. Distribute the recovery shares securely, then unseal
   through [manual unseal](https://localhost:8443/vault/unseal). Create the
   internal signing CA through PKI management. Keep the operator CA independent.
4. Run `./docker-dev.sh enable-agent` once. It uses the protected management
   API and CSRF token to obtain runtime TLS material for `secrethub-core` and
   `localhost`. Record the displayed SSH fingerprint. Run `./docker-dev.sh up`
   again. The second Compose file now enables Agent TLS and starts the Agent.
   Core restarts sealed. Use the **original shares** to unseal it again.
5. Check the pending host `compose-agent` and fingerprint at
   [pending Agents](https://localhost:8443/admin/pending-agents) before approval.
   Verify the Agent is connected and assign only the required policies. This
   sample leaves the Unix socket inside the container. For a host keyring use
   [NixOS](deployment/nixos-agent.md) or the [Agent guide](deployment/agent-deployment-guide.md)
   with a private host socket directory and the intended UID.

Use `./docker-dev.sh compose ps` to inspect the project and `./docker-dev.sh down`
to stop it without deleting volumes. `up` applies pending migrations, so back
up first when switching revisions. Keep the same Compose project name, PostgreSQL
volume, Agent identity volume and private directory across runs. Set
`SECRETHUB_COMPOSE_DIR` to an absolute path **before** initialization to keep
the material outside the checkout. The wrapper sets the file group to the
invoking user's primary GID. Keep the parent at mode 0700. Only individual
files are mounted. The client key and CA keys stay on the host.

The old development stack used different credentials, schema setup and volume
names. This example creates `core_pg16` and does not adopt `postgres_data`.
For existing data restore a verified backup into an isolated database and
follow the upgrade procedure. An unexpected empty Vault is a stop condition.

## Core with external PostgreSQL

Provision PostgreSQL and a dedicated database role. Keep secrets outside the
checkout, image and Nix store. Each runtime value takes exactly one source,
either the direct name or the corresponding `_FILE` path. Run as the release
service user, with the same inputs and persistent mounts for all three commands.

```bash
export SECRETHUB_ROLE=core PHX_SERVER=true RELEASE_DISTRIBUTION=none
export SECRET_HUB_CLUSTER_NODE_ID=core-a
export SECRET_HUB_MANAGEMENT_ORIGIN=https://admin.example.com
export SECRET_HUB_MANAGEMENT_BIND_IP=127.0.0.1 PORT=4664
export DATABASE_URL_FILE=/run/secrethub/database-url
export SECRET_KEY_BASE_FILE=/run/secrethub/key-base
export AUDIT_HMAC_KEY_FILE=/run/secrethub/audit-key AUDIT_HMAC_KEY_ID=audit-1
bin/secrethub_core eval 'SecretHub.Core.Release.migrate()'
bin/secrethub_core eval 'SecretHub.Core.Release.preflight()'
exec bin/secrethub_core start
```

Keep a stable node ID and a session key of at least 64 bytes. The audit key
is standard Base64 for 32–64 random bytes. Preserve historical verification
keys. See the [runtime contract](security/runtime-contract.md) for key IDs,
origin checks and the optional features. Use `PHX_SERVER=true` or `1` to start
the management server. The management origin must match Caddy's public HTTPS
origin, including any nonstandard port.

The Core image runs as UID 1001. Its entrypoint is `/app/bin/secrethub_core`.
Pass `eval 'SecretHub.Core.Release.migrate()'` and then
`eval 'SecretHub.Core.Release.preflight()'` to separate one-shot containers
before starting the service with its default command. The Compose files show
the corresponding mounts and lifecycle. The [NixOS module](../nix/README.md)
uses systemd credentials and an explicit `secrethub-migrate.service`.

## Caddy and Agent TLS

Caddy must verify client certificates on every management route including
LiveView, initialization and unseal. The [Compose Caddyfile](../infrastructure/caddy/Caddyfile.compose)
shows a dedicated example. Keep other workloads out of the management network
namespace. A local process with access to the private backend is trusted.
The legacy `SECRET_HUB_ADMIN_ENDPOINT_SERVER` option is rejected.

Start with the Agent listener disabled if no server certificate exists.
Once the internal CA exists, provision an appropriate server SAN, key and CA
bundle following [Agent endpoint configuration](deployment/agent-deployment-guide.md#configure-the-core-agent-listener).
Set `SECRET_HUB_AGENT_ENDPOINT_SERVER=true` and supply the `HOST`, `PORT`,
`CERT_PATH`, `KEY_PATH` and `CA_CERT_PATH` settings under that prefix.
Re-run preflight, restart Core, unseal and verify the certificate from an
Agent host. Restrict port 4665 to intended clients. There is no third listener.

## Standalone Core

`core-standalone` runs its own PostgreSQL 16 under `/data/postgres`. Mount
`/data` persistently. Supply the same Core settings except for `DATABASE_URL`
and `DATABASE_URL_FILE`, which cause startup to fail. The wrapper starts as
root to prepare storage and drops privileges for PostgreSQL and Core. Use
files readable by UID 1001. PostgreSQL uses local peer authentication, accepts
no TCP connections and needs no password. The optional `POSTGRES_DATABASE`
defaults to `secrethub`. Retain the original database name on upgrade.

The standalone wrapper automatically applies pending migrations before Core
starts. Test the exact image against a restored copy first. Back up before
replacing it and allow at least 60 seconds for shutdown. This image needs
the same private management boundary and Caddy verification as separate Core.

## Agent and CLI

The [Agent deployment guide](deployment/agent-deployment-guide.md) covers
TOML generation, host key permissions, preflight, systemd, Docker and certificate
rotation. Preserve the entire Agent identity and PKI directories. An interrupted
or partial identity requires recovery before startup. Never mount a Core
database URL, audit key, management client key or recovery shares into the Agent.

Install the matching CLI with `mix escript.install hex secrethub_cli VERSION`.
Use the machine HTTPS endpoint for remote CLI calls. See
[local Agent secrets](user-guides/local-agent-secrets.md) for reads through
the authorized local socket without an application login.

## Upgrade and rollback

Freeze writes, retain the old binaries and inventory external consumers.
Take a restorable PostgreSQL backup and preserve the matching runtime inputs,
operator trust, Vault shares and Agent identities separately. Rehearse on a
disposable copy. Check [policy compatibility](security/runtime-authorization.md#management-cutover-checklist)
and the [Styx transition](styx-migration.md) before migrating. Verify the
target preflight, sealed restart, manual unseal, old ciphertext, audit chain,
authorized reads and denials. A second migration must have no pending work.

Only reuse the migrated database with the old binary if its schema and data
are explicitly compatible. Otherwise restore the matching complete snapshot
in isolation. See [rollback](deployment/rollback-procedures.md) and the
[operations runbook](security/launch-operations.md).

## Public trust and managed certificates

Core packages Mozilla-derived public roots for offline inspection/export and runs
managed Let's Encrypt DNS-01 orders through its own named Styx instance. Apply
the Core migrations before starting a binary containing this feature: they add
Styx schema version 1 and the dedicated ACME tables and retention guards.
Existing Oban v14 queues use the data-preserving
[Styx transition](styx-migration.md); stop queue producers and workers first.
Back up PostgreSQL together with Vault recovery material before upgrading.

Follow the [managed public certificate guide](pki/managed-public-certificates.md)
for explicit account terms acceptance, encrypted Cloudflare/Route 53 credential
references, public zones, renewal, cleanup and exact-version exports. Set
`SECRET_HUB_ACME_ENABLED=false` to stop new issuance/publication while allowing
existing cleanup and pending revocation to finish. Public-root inspection needs
neither network access nor an unsealed Vault; account/key operations need Vault.

Deploy the single combined PEM through the existing authorized Agent secret
read/sink path, then arrange and verify application adoption. Public roots and
server certificates do not change internal machine/client authentication. See
the [execution evidence](pki/secrethub-pki-acme-execution.md) for tested behavior,
live-provider qualification and publication status before rollout.

## Release artifacts

The [release workflow](../.github/workflows/release.yml) publishes Core and
Agent archives, the CLI and SDK packages, and the `core`, `core-standalone`
and `agent` images under `ghcr.io/gsmlg-dev/secrethub/`. Deployment CI builds
local images from source without pushing an image or creating a tag.
