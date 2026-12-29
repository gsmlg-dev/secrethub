# SecretHub

> Enterprise-grade Machine-to-Machine secrets management platform

**Status:** 🚀 v1.0.0-rc9 Released

---

## 🎯 Project Overview

SecretHub is a secure, reliable, and highly automated secrets management platform designed specifically for Machine-to-Machine (M2M) communication. Built in Elixir with a HashiCorp Vault-like architecture, it eliminates hardcoded credentials through centralized management, dynamic generation, and automatic rotation.

### Design Principles

These principles define the intended application and deployment design:

- **Own systems only:** SecretHub serves the owner's own systems. It does not require an application user system, human user accounts, registration, or user management.
- **Caddy protects management access:** The management/admin UI runs behind Caddy with mandatory client-certificate authentication (mTLS). Caddy owns this access boundary; the admin UI does not require an additional application login or authentication layer. Keep the backend reachable only through this protected proxy.
- **Machine security remains required:** Agent certificate identity, enrollment approval, API authentication, and secret-access policies remain part of the machine security model.

### Core Features

| Feature | Description |
|---------|-------------|
| 🔐 **mTLS Everywhere** | Mutual TLS for all Core-Agent communications with PKI-issued certificates |
| 🔑 **Dynamic Secrets** | Short-lived credentials for PostgreSQL, Redis, and AWS STS |
| 🔄 **Automatic Rotation** | Styx-scheduled zero-downtime secret rotation |
| 📝 **Template Rendering** | EEx-based secret injection into configuration files |
| 📊 **Tamper-Proof Audit** | SHA-256 hash-chained logs with HMAC signatures |
| 🛡️ **Vault Seal/Unseal** | Shamir's Secret Sharing for master key protection |
| ⚡ **High Availability** | Multi-node deployment with distributed locking |
| 🔓 **Auto-Unseal** | AWS KMS, Azure Key Vault, GCP KMS integrations |
| 🚨 **Anomaly Detection** | Real-time security anomaly detection and alerting |
| 📋 **Policy Templates** | Pre-built policy templates for common use cases |

---

## 🏗️ Architecture

SecretHub implements a **two-tier architecture** with a central Core service and distributed Agents:

```
┌─────────────────────────────────────────────────────────────────────┐
│                        SecretHub Core                                │
│  ┌───────────┐  ┌───────────┐  ┌───────────┐  ┌───────────┐       │
│  │    PKI    │  │  Policy   │  │  Secret   │  │   Audit   │       │
│  │  Engine   │  │  Engine   │  │  Engines  │  │  Logger   │       │
│  │           │  │           │  │           │  │           │       │
│  │ • Root CA │  │ • JSONB   │  │ • Static  │  │ • Hash    │       │
│  │ • Int. CA │  │ • Glob    │  │ • Dynamic │  │   Chain   │       │
│  │ • CSR     │  │   Match   │  │ • Leases  │  │ • HMAC    │       │
│  └───────────┘  └───────────┘  └───────────┘  └───────────┘       │
│                                                                      │
│  ┌───────────┐  ┌───────────┐  ┌───────────┐  ┌───────────┐       │
│  │  AppRole  │  │   Vault   │  │  Anomaly  │  │   Apps    │       │
│  │   Auth    │  │ Seal/     │  │ Detection │  │  Manager  │       │
│  │           │  │ Unseal    │  │           │  │           │       │
│  └───────────┘  └───────────┘  └───────────┘  └───────────┘       │
│                                                                      │
│              REST API + WebSocket + LiveView Admin                  │
└─────────────────────────────────────────────────────────────────────┘
                              ↕ mTLS WebSocket
┌─────────────────────────────────────────────────────────────────────┐
│                       SecretHub Agent                                │
│  ┌───────────┐  ┌───────────┐  ┌───────────┐  ┌───────────┐       │
│  │ Bootstrap │  │Connection │  │   Cache   │  │  Sinker   │       │
│  │           │  │  Manager  │  │   Layer   │  │           │       │
│  │ • Enroll  │  │           │  │           │  │ • Atomic  │       │
│  │ • CSR Gen │  │ • Reconn  │  │ • TTL     │  │   Write   │       │
│  │ • mTLS ID │  │ • Backoff │  │ • LRU     │  │ • Reload  │       │
│  └───────────┘  └───────────┘  └───────────┘  └───────────┘       │
│                                                                      │
│  ┌───────────┐  ┌───────────┐  ┌───────────────────────────┐       │
│  │ Template  │  │  Lease    │  │   Unix Domain Socket API   │       │
│  │ Renderer  │  │ Renewer   │  │   (for local applications) │       │
│  └───────────┘  └───────────┘  └───────────────────────────┘       │
└─────────────────────────────────────────────────────────────────────┘
                              ↕ UDS + mTLS
                    ┌──────────────────────┐
                    │    Applications      │
                    └──────────────────────┘
```

### Agent Lifecycle

1. **Enrollment Phase**: Host identity discovery → pending enrollment → operator approval → TLS CSR + SSH host-key proof → certificate issuance
2. **Operational Phase**: Core-issued mTLS WebSocket identity → Secret requests → Local caching
3. **Delivery Phase**: EEx template rendering → Atomic file writes → Application reload triggers
4. **Local Access**: Unix Domain Socket API for application secret retrieval

---

## 🔒 Security Architecture

### Encryption

| Layer | Algorithm | Details |
|-------|-----------|---------|
| At Rest | AES-256-GCM | Per-secret nonces, 128-bit auth tags |
| Master Key | Shamir's Secret Sharing | Configurable N shares, K threshold |
| Key Derivation | PBKDF2-SHA256 | 100,000 iterations |

### Authentication Flow

```
┌─────────────┐   pending enrollment     ┌─────────────┐
│   Agent     │ ─────────────────────────▶│    Core     │
│ Enrollment  │   SSH host public key     │  Approval   │
└─────────────┘                           └─────────────┘
       │                                         │
       │       TLS CSR + SSH proof               │
       │ ────────────────────────────────────────▶
       │                                         │
       │       Agent client certificate          │
       │ ◀───────────────────────────────────────│
       │                                         │
       ▼                                         ▼
┌─────────────┐   Core-issued mTLS WS    ┌─────────────┐
│   Agent     │ ◀═══════════════════════▶│    Core     │
│   Runtime   │    certificate identity   │   Runtime   │
└─────────────┘                           └─────────────┘
```

### PKI Hierarchy

- **Root CA**: Self-signed, RSA-4096 or ECDSA P-384
- **Intermediate CA**: Root-signed, issues client certificates
- **Client Certificates**: 1-year validity, auto-renewal 7 days before expiry

---

## 🔑 Secret Engines

### Static Secrets
- Encrypted storage with versioning
- Styx-scheduled rotation
- Template rendering support

### Dynamic Secrets

| Engine | Description | Lease Management |
|--------|-------------|------------------|
| **PostgreSQL** | Temporary users with `VALID UNTIL`, custom SQL templates | Auto-revocation |
| **Redis** | Dynamic ACL-based credentials | Auto-revocation |
| **AWS STS** | Temporary IAM credentials via AssumeRole | TTL-based |

---

## 🚀 Quick Start

### Prerequisites

- **devenv:** [Install from devenv.sh](https://devenv.sh/getting-started/)
- **direnv (optional):** [Install from direnv.net](https://direnv.net/)
- **GNU frontend builds** require glibc 2.43 or newer. Use `devenv shell` for
  the project's Nixpkgs 26.11 toolchain or Ubuntu 26.04 as used in CI.
  See [Nix asset build requirements](nix/README.md).

### Installation

```bash
# Clone the repository
git clone https://github.com/gsmlg-dev/secrethub.git
cd secrethub

# Activate devenv (or use direnv allow)
devenv shell

# Install frontend workspace dependencies through Mix
assets-install

# Start PostgreSQL, Core, and Agent
devenv processes up
```

`assets-install` runs `mix npm.install` from the umbrella root. Commit
`package-lock.json`; CI and release builds use `mix npm.ci` to enforce it.
`assets-build` runs `mix duskmoon_bundler.build secrethub_web --tailwind`.
Development serves modules through DuskmoonBundler with HMR; production layouts
resolve hashed assets through `duskmoon_bundler_runtime` manifests.
Core GNU release archives build on the documented GitHub-hosted
[`ubuntu-26.04` and `ubuntu-26.04-arm` runners](https://github.com/actions/runner-images#available-images),
so deployment hosts must support that GNU runtime baseline.

HTTP callers use `http_fetch`, and the Agent uses `http_web_socket` through
Phoenix Socket Client's public transport. The shared HTTP versions are in `mix.lock`.
TLS 1.2 / TLS 1.3 interoperability and the real Core-Agent mTLS flows pass
with the original verification policy. See the
[HTTP migration status](docs/agents/http-client-migration-preflight.md).
Bandit remains in use pending [Gaoxy's dual-stack prerequisite](docs/agents/gaoxy-migration-preflight.md).

Core starts after PostgreSQL is ready, initializes missing development databases, and applies Core migrations. Agent starts after Core's liveness endpoint is available. Startup preserves existing data; the optional `db-setup` command also runs seeds and may modify existing data.

For background processes, use `devenv processes up -d`. After changing process configuration, restart the manager with `devenv processes down` followed by `devenv processes up`; PostgreSQL and Agent state persist.

**Development endpoints:**

- **Web UI / Admin Dashboard:** http://localhost:4664/admin
- **REST API:** http://localhost:4664/v1
- **Agent runtime:** `wss://localhost:4665/agent/socket/websocket` (Core-issued client certificate required)

On first boot, initialize/unseal the Vault, configure the CA, and approve the Agent in `/admin/pending-agents`. Later starts reuse its certificate and reconnect automatically. See [Trusted Agent Connection](docs/agents/trusted-agent-connection.md).

Development connection settings come from environment variables. The managed `agent` process supplies URL, state directory, and socket defaults when unset, preserving explicit environment values:

| Variable | Default / purpose |
|----------|-------------------|
| `PORT`, `PHX_PORT` | Core HTTP port: `PORT` takes precedence over `PHX_PORT` (default `4664`) |
| `SECRET_HUB_AGENT_CORE_URL` | Optional enrollment API override; otherwise follows Core's HTTP port at `http://localhost:<port>` |
| `SECRET_HUB_AGENT_ENDPOINT_HOST`, `SECRET_HUB_AGENT_ENDPOINT_PORT` | Trusted mTLS runtime host/port: `localhost`, `4665` |
| `SECRET_HUB_AGENT_STATE_DIR` | Persistent Agent material: `$DEVENV_STATE/secrethub-agent` |
| `SECRET_HUB_AGENT_SOCKET_PATH` | Local application socket: `$SECRET_HUB_AGENT_STATE_DIR/agent.sock` |
| `SECRET_HUB_AGENT_HOST_KEY_PATH` | Optional existing RSA/ECDSA SSH host key; otherwise a development RSA key is generated and persisted |

These Agent defaults apply inside the managed process. Running `mix agent.run` directly uses its existing `priv/cert` state directory fallback unless `SECRET_HUB_AGENT_STATE_DIR` is supplied.

Choose `SECRET_HUB_AGENT_ENDPOINT_HOST` and `SECRET_HUB_AGENT_ENDPOINT_PORT` before the first enrollment. An enrolled Agent persists the advertised WSS connection information. To change the trusted runtime host or port afterward, select a fresh `SECRET_HUB_AGENT_STATE_DIR`, preserve the original directory, and complete a new operator-approved enrollment.

### Quick Commands

```bash
# Database
db-setup        # Optional database setup + seeds (may modify existing data)
db-reset        # Reset database (drop, create, migrate, seed)

# Development
devenv processes up          # Start postgres, core, agent
devenv processes up -d       # Start in the background
devenv processes list        # Show process status
devenv processes down        # Stop processes; preserve their state
console                      # Start IEx shell with app loaded

# Testing (devenv defaults to MIX_ENV=dev)
test-all                       # Run all tests with MIX_ENV=test
MIX_ENV=test mix test --cover --export-coverage ci
MIX_ENV=test mix test.coverage
elixir scripts/check_coverage.exs

# Code Quality
quality         # Run format, credo, dialyzer
```

---

The test workflow exports native line coverage for each tested umbrella
application. It publishes HTML and `cover/summary.md`, rejects missing reports
and checks the per-application regression floors in `scripts/check_coverage.exs`.
The initial floors follow measured results on `fda3b8a`, rounded down with
headroom for the larger applications. SDK and Human retain their individual
90% targets and report a warning until those targets are met.

## 📁 Project Structure

```
secrethub/                              # Elixir Umbrella Application
├── apps/
│   ├── secrethub_core/                 # Core Business Logic
│   │   └── lib/secrethub_core/
│   │       ├── auth/app_role.ex        # AppRole authentication
│   │       ├── pki/ca.ex               # PKI/CA management
│   │       ├── policies.ex             # Policy engine
│   │       ├── policy_templates.ex     # Pre-built policy templates
│   │       ├── apps.ex                 # Application management
│   │       ├── audit.ex                # Hash-chained audit logs
│   │       ├── vault/seal_state.ex     # Seal/unseal with Shamir
│   │       ├── engines/dynamic/        # PostgreSQL, Redis, AWS STS
│   │       ├── auto_unseal/providers/  # AWS KMS, Azure KV, GCP KMS
│   │       ├── anomaly_detection.ex    # Security anomaly detection
│   │       ├── alerting.ex             # Multi-channel alerting
│   │       ├── lease_manager.ex        # Lease lifecycle
│   │       └── rotation_manager.ex     # Styx-scheduled rotation
│   │
│   ├── secrethub_web/                  # Phoenix Web Layer
│   │   └── lib/secrethub_web_web/
│   │       ├── controllers/            # REST API endpoints
│   │       ├── live/admin/             # LiveView admin dashboard
│   │       ├── channels/               # Agent WebSocket channels
│   │       └── plugs/                  # Rate limiter, mTLS verification
│   │
│   ├── secrethub_agent/                # Distributed Agent Daemon
│   │   └── lib/secrethub_agent/
│   │       ├── bootstrap.ex            # Legacy AppRole bootstrap guard
│   │       ├── connection.ex           # WebSocket client with reconnect
│   │       ├── cache.ex                # TTL + LRU secret cache
│   │       ├── sinker.ex               # Atomic file writer
│   │       ├── template_renderer.ex    # EEx template engine
│   │       ├── uds_server.ex           # Unix Domain Socket API
│   │       └── lease_renewer.ex        # Auto lease renewal
│   │
│   └── secrethub_shared/               # Shared Code
│       └── lib/secrethub_shared/
│           ├── schemas/                # 20+ Ecto schemas
│           └── crypto/                 # AES-256-GCM, Shamir
│
├── config/                             # Environment configs
├── infrastructure/                     # IaC
│   └── postgres/                       # PostgreSQL init scripts
└── .github/workflows/                  # CI/CD pipelines
```

---

## 🌐 API Reference

### System Endpoints (`/v1/sys`)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/v1/sys/init` | POST | Initialize vault with Shamir shares |
| `/v1/sys/seal` | POST | Seal the vault |
| `/v1/sys/unseal` | POST | Unseal vault with key shares |
| `/v1/sys/seal-status` | GET | Get vault seal status |
| `/v1/sys/health` | GET | Health check |
| `/v1/sys/health/ready` | GET | Kubernetes readiness probe |
| `/v1/sys/health/live` | GET | Kubernetes liveness probe |

### Authentication (`/v1/auth`)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/v1/auth/approle/login` | POST | AppRole login |
| `/v1/auth/approle/role` | GET | List all roles |
| `/v1/auth/approle/role/:role_name` | POST | Create AppRole |
| `/v1/auth/approle/role/:role_name` | DELETE | Delete AppRole |
| `/v1/auth/approle/role/:role_name/role-id` | GET | Get Role ID |
| `/v1/auth/approle/role/:role_name/secret-id` | POST | Generate Secret ID |

### Secrets (`/v1/secrets`)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/v1/secrets/:path` | GET | Read secret |
| `/v1/secrets/:path` | POST | Write secret |
| `/v1/secrets/:path` | DELETE | Delete secret |
| `/v1/secrets/dynamic/postgresql/creds/:role` | POST | Generate PostgreSQL credentials |
| `/v1/secrets/dynamic/redis/creds/:role` | POST | Generate Redis credentials |
| `/v1/secrets/dynamic/aws/creds/:role` | POST | Generate AWS STS credentials |

### PKI (`/v1/pki`)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/v1/pki/ca/root/generate` | POST | Generate Root CA |
| `/v1/pki/ca/intermediate/generate` | POST | Generate Intermediate CA |
| `/v1/pki/issue` | POST | Issue certificate |
| `/v1/pki/sign-request` | POST | Sign a CSR |
| `/v1/pki/certificates` | GET | List certificates |
| `/v1/pki/certificates/:id` | GET | Get certificate details |
| `/v1/pki/certificates/:id/revoke` | POST | Revoke certificate |
| `/v1/pki/app/issue` | POST | Issue app certificate (bootstrap) |
| `/v1/pki/app/renew` | POST | Renew app certificate |

### Applications (`/v1/apps`)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/v1/apps` | GET | List applications |
| `/v1/apps` | POST | Register application |
| `/v1/apps/:id` | GET | Get application details |
| `/v1/apps/:id` | PUT | Update application |
| `/v1/apps/:id` | DELETE | Delete application |
| `/v1/apps/:id/suspend` | POST | Suspend application |
| `/v1/apps/:id/activate` | POST | Activate application |
| `/v1/apps/:id/certificates` | GET | List app certificates |

### Leases (`/v1/sys/leases`)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/v1/sys/leases` | GET | List active leases |
| `/v1/sys/leases/stats` | GET | Get lease statistics |
| `/v1/sys/leases/renew` | POST | Renew a lease |
| `/v1/sys/leases/revoke` | POST | Revoke a lease |

---

## 🖥️ Admin Dashboard

The intended access model for `/admin` is Caddy mTLS, with no additional in-app admin authentication or human user system.

The LiveView-based admin dashboard (`/admin`) provides:

### Core Management
- **Dashboard**: System overview, health metrics, quick stats
- **Secrets**: Secret browser, version history, bulk operations
- **Policies**: Policy editor, entity bindings, simulator
- **Policy Templates**: Pre-built templates for common scenarios

### Security & PKI
- **PKI**: Root/Intermediate CA management, certificate issuance
- **Certificates**: Certificate browser, revocation, renewal
- **AppRoles**: Role management, secret ID rotation

### Infrastructure
- **Agents**: Connected agents, status monitoring, health checks
- **Dynamic Engines**: PostgreSQL/Redis engine configuration
- **Engine Health**: Real-time engine status dashboard
- **Leases**: Active lease management, bulk revocation

### Operations
- **Audit**: Log viewer, search, CSV export
- **Rotations**: Rotation schedules, history, manual triggers
- **Templates**: Secret template management

### Cluster & Monitoring
- **Cluster**: Node health, distributed state, deployment status
- **Auto-Unseal**: KMS provider configuration
- **Alerts**: Alert rules, notification channels
- **Anomalies**: Anomaly detection rules, triggered alerts
- **Performance**: Performance metrics dashboard

---

## 🚨 Anomaly Detection

SecretHub includes a built-in anomaly detection engine with rules for:

| Rule Type | Description |
|-----------|-------------|
| Failed Logins | Detect brute-force authentication attempts |
| Bulk Deletion | Alert on mass secret deletion |
| Unusual Access Time | Detect access outside business hours |
| Mass Secret Access | Alert on abnormal secret read patterns |
| Credential Export Spike | Detect unusual credential generation |
| Rotation Failures | Alert on failed secret rotations |
| Policy Violations | Detect policy bypass attempts |

### Alert Channels

- Email notifications
- Slack webhooks
- Generic webhooks
- PagerDuty integration
- Opsgenie integration

---

## 📋 Policy Templates

Pre-built policy templates for common scenarios:

| Template | Description |
|----------|-------------|
| `business_hours` | Access restricted to business hours (9-5) |
| `ip_restricted` | Access limited to specific IP ranges |
| `read_only` | Read-only access to secrets |
| `emergency_access` | Break-glass emergency access |
| `dev_environment` | Development environment access |
| `production_readonly` | Production read-only access |
| `time_limited` | Time-limited access with expiration |
| `multi_region` | Multi-region access policies |

---

## 🚢 Deployment

Start with the [deployment guide](docs/deploy.md) for current Core, Agent, and CLI deployment steps. The detailed production runbook and operational checklists live under [docs/deployment](docs/deployment/).

### Release Artifacts

| Artifact | Platforms | Includes |
|----------|-----------|----------|
| `secrethub_core-<tag>-linux-*.tar.gz` | Linux amd64, Linux arm64 | Core + Web + Shared |
| `secrethub_agent-<tag>-*.tar.gz` | Linux, macOS, FreeBSD | Agent + Shared |
| `secrethub_agent-<tag>-windows-amd64.zip` | Windows amd64 | Agent + Shared |
| `secrethub_cli` | Hex.pm package | CLI escript |

### Docker Images

For a new local installation run `./docker-dev.sh init` once, then
`./docker-dev.sh up`. Follow [the deployment guide](docs/deploy.md) to
configure client certificates, initialize and unseal Vault, create the
runtime CA and run `./docker-dev.sh enable-agent`. Restart with
`./docker-dev.sh up`, unseal and verify the pending host fingerprint.
The management origin is `https://localhost:8443`. Port 4664 stays private.

The three image targets are `core`, `core-standalone` and `agent`. Use an
immutable build with the matching configuration. Separate Core needs an
explicit migration and preflight. Standalone owns its PostgreSQL volume
and applies migrations on startup. Back up before replacing either version.

### Agent configuration

Agent builds containing TOML support read `/etc/secrethub/agent.toml` by
default; select another file with `SECRET_HUB_AGENT_CONFIG_FILE`. Generate a
template, edit it for the host, and validate the file:

```bash
/path/to/built-or-new-release/bin/secrethub_agent config generate > agent.toml
# Edit agent.toml for this host.
/path/to/built-or-new-release/bin/secrethub_agent config validate agent.toml
```

Generation needs no existing configuration and prints only TOML. Validation
checks the file independently of per-option environment overrides, without
starting the Agent or connecting to Core. Prepare host-key access and writable
persistent directories before starting:

```bash
SECRET_HUB_AGENT_CONFIG_FILE=./agent.toml \
  /path/to/built-or-new-release/bin/secrethub_agent start
```

See the [Agent configuration guide](docs/deployment/agent-deployment-guide.md)
for validation file selection and exit codes, the full option table, environment
precedence, preflight, and Docker/systemd examples. Earlier published releases
need an upgrade to gain TOML support.

For production, run migrations before starting Core, serve the management/admin UI through Caddy with mandatory mTLS, expose the trusted Agent mTLS endpoint, and persist Agent state. The Core web backend must not be publicly accessible around Caddy. See [docs/deploy.md](docs/deploy.md).

### Required Runtime Environment

| Service | Required |
|---------|----------|
| Core | `PHX_SERVER=true`, `DATABASE_URL`, `SECRET_KEY_BASE`, `SECRET_HUB_CLUSTER_NODE_ID`, `AUDIT_HMAC_KEY`, `AUDIT_HMAC_KEY_ID`, `SECRET_HUB_MANAGEMENT_ORIGIN`, `RELEASE_DISTRIBUTION=none` |
| Core trusted Agent endpoint | `SECRET_HUB_AGENT_ENDPOINT_SERVER=true`, endpoint cert/key/CA paths |
| Caddy management proxy | Mandatory mTLS client-certificate verification; private connectivity to the Core web backend |
| Agent | TOML or environment inputs for Core HTTPS URL, SSH host-key path, persistent state, socket, and client-auth bundle directory; [configuration reference](docs/deployment/agent-deployment-guide.md#options-and-environment-overrides) |

Use runtime `_FILE` inputs for secrets. Omit the database URL for standalone. The legacy duplicate admin endpoint is rejected. See the [runtime contract](docs/security/runtime-contract.md).

`SECRET_HUB_CLUSTER_NODE_ID` must be stable across restarts and unique to each
concurrently running Core replica.

---

## 🧪 Development Status

### ✅ Completed Features

- [x] Umbrella project structure with 4 apps
- [x] PostgreSQL 16 with UUID, pgcrypto extensions (Unix socket support)
- [x] AppRole authentication (RoleID/SecretID)
- [x] Full PKI engine (Root CA, Intermediate CA, CSR)
- [x] Vault seal/unseal with Shamir's Secret Sharing
- [x] Policy engine with glob patterns and conditions
- [x] Policy templates for common scenarios
- [x] Tamper-evident audit logging (hash chains + HMAC)
- [x] Dynamic secret engines (PostgreSQL, Redis, AWS STS)
- [x] Auto-unseal providers (AWS KMS, Azure Key Vault, GCP KMS)
- [x] Agent bootstrap and mTLS WebSocket connection
- [x] Secret caching with TTL and LRU eviction
- [x] Template rendering and atomic file writes
- [x] Lease management with auto-renewal
- [x] Styx-scheduled secret rotation
- [x] Application management system
- [x] Anomaly detection engine
- [x] Multi-channel alerting (Email, Slack, PagerDuty, Opsgenie)
- [x] LiveView admin dashboard (20+ pages)
- [x] CI/CD with GitHub Actions
- [x] Multi-arch Docker images (amd64/arm64)
- [x] Production deployment guide and operational runbooks

---

## 📝 Contributing

### Commit Convention

```
type(scope): subject

Types: feat, fix, docs, style, refactor, test, chore
```

**Example:**
```
feat(core): implement AWS STS dynamic secret engine

- Add AssumeRole credential generation
- Implement lease management
- Add integration tests
```

---

## 📄 License

MIT License

---

## 🔗 Links

- **Repository:** https://github.com/gsmlg-dev/secrethub
- **Latest Release:** [v1.0.0-rc9](https://github.com/gsmlg-dev/secrethub/releases/tag/v1.0.0-rc9)
- **Deployment Guide:** [docs/deploy.md](docs/deploy.md)
- **Read Local Agent Secrets:** [docs/user-guides/local-agent-secrets.md](docs/user-guides/local-agent-secrets.md)
- **Docker Images:** `ghcr.io/gsmlg-dev/secrethub/core` | `ghcr.io/gsmlg-dev/secrethub/core-standalone` | `ghcr.io/gsmlg-dev/secrethub/agent`
