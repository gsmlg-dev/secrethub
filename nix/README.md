# SecretHub on NixOS

## Core service

Import `secrethub.nixosModules.default` in the host flake. Add these settings
to a host module. For first activation, keep `autoStart` off until the schema
is ready. Provision PostgreSQL 16 and the database separately. Use a dedicated
host where the only trusted management proxy is local Caddy enforcing operator
mTLS. Keep untrusted processes off that host because loopback is trusted.

```nix
{
  services.secrethub = {
    enable = true;
    autoStart = false;
    nodeId = "core-a";
    managementOrigin = "https://admin.example.com";
    databaseUrlFile = "/run/keys/secrethub/database-url";
    secretKeyBaseFile = "/run/keys/secrethub/secret-key-base";
    auditHmacKeyFile = "/run/keys/secrethub/audit-hmac-key";
    auditHmacKeyId = "audit-1";
  };
}
```

Use quoted, absolute runtime paths to root-only files outside the Nix store.
Ensure the files exist before either unit runs, including after reboot. Keep
them out of the flake source. Systemd `LoadCredential` makes private copies for
each invocation. Changes to the source files take effect on restart. The
[production runtime contract](../docs/security/runtime-contract.md) specifies
the secret encodings and the management boundary.

| Input | Required contents |
| --- | --- |
| `databaseUrlFile` | PostgreSQL URL for the provisioned database |
| `secretKeyBaseFile` | Stable Phoenix secret of at least 64 bytes |
| `auditHmacKeyFile` | Standard Base64 encoding of 32–64 random bytes |
| `auditHmacKeyId` | Public identifier of the active key, 1–64 letters, digits, dots, underscores or hyphens |
| `auditHmacVerificationKeysFile` (optional) | JSON mapping old key IDs to Base64 material, including `legacy` for version 1 signatures |

Management HTTP always listens on `127.0.0.1`, port `4664` by default. Route
the canonical `managementOrigin` through the existing operator mTLS Caddy
configuration to that loopback address. The module leaves the firewall closed
and does not install Caddy. Match the external HTTPS origin exactly, including
a nonstandard port. `nodeId` is stable across restarts.

### First activation and schema upgrades

1. Back up the database and preserve signing material separately before an
   upgrade. Stop the old Core with `sudo systemctl stop secrethub.service`.
2. Activate the new generation with `autoStart = false`. Ensure the database
   exists, the migration role has DDL access and all runtime files are present.
3. Run `sudo systemctl start secrethub-migrate.service` once. Check its exit
   status and journal before proceeding. This explicit oneshot applies pending
   migrations. Boot and normal starts never run migrations or seeds.
4. Run `sudo systemctl start secrethub.service`. Its read-only preflight checks
   the exact packaged schema and runtime inputs before Core starts. A missing
   or extra migration version blocks startup. Investigate the mismatch before
   retrying. A Nix generation rollback alone cannot revert a schema change.
5. Set `autoStart = true` and activate the host configuration for future boots.
   A sealed Core can pass preflight. Initialize or unseal the Vault and provision
   the Agent CA through the protected operator flow before enrolling Agents.

### Agent and machine TLS listener

After [issuing server material](../docs/deployment/runtime-server-certificate.md),
add the following to the host module. The listener is disabled by default.
Enabling it binds a dual-stack wildcard TLS socket. `host` is the advertised
certificate identity. Only set `openFirewall` here when host-wide inbound access
to this port is intended. Otherwise configure a narrower rule separately.

```nix
{
  services.secrethub.agentEndpoint = {
    enable = true;
    host = "core.example.com";
    port = 4665;
    certificateFile = "/run/keys/secrethub/server.pem";
    keyFile = "/run/keys/secrethub/server-key.pem";
    caFile = "/run/keys/secrethub/agent-ca.pem";
    openFirewall = false;
  };
}
```

Enrollment HTTPS, machine APIs and Agent WSS share this port. Use TLS directly
or TCP passthrough. See the [NixOS Agent guide](../docs/deployment/nixos-agent.md)
for the host identity, enrollment CA and runtime mTLS requirements.

### Upgrade from the earlier Core module

- Replace inline `databaseUrl` with `databaseUrlFile` and rotate any password
  previously exposed to the Nix store. Convert `secretKeyBaseFile` path literals
  to quoted runtime paths. Preserve the original secret, node ID and audit keys.
  Supply the active audit key file and ID. Verify existing signatures with the
  historical keyring before changing the active key.
- `host` still derives the default origin as `https://<host>`. `port` remains the
  private transport port. Remove any top-level `openFirewall = true` setting.
  Only the optional `agentEndpoint.openFirewall` can open a port.
- The flake OCI images run as UID/GID `1001:1001` for Core and `1002:1002` for
  Agent. Adjust mounted file ownership accordingly. The Agent needs writable
  `/var/lib/secrethub` and `/var/run/secrethub`. Both use private `/app/tmp`.
  Supply `start` or `eval` as the image command. Core's OCI port metadata
  advertises only the optional TLS port, which remains disabled by default.

### Verification

Run `nix build --no-link -L .#checks.x86_64-linux.agent-module` to evaluate both
modules and execute the packaged Agent preflights and Core's migration and
preflight scripts against an isolated PostgreSQL database. This check maps
systemd credentials and directories into the build sandbox. The separate
`host-keyring-live` VM check covers the combined deployment and host consumers.

## Asset build inputs

The Core package builds frontend assets with `mix npm.ci` and
`mix duskmoon_bundler.build secrethub_web --tailwind`. Asset compilation does not
start SecretHub or load production runtime configuration.

The published Vize 10.1.19 GNU compiler requires glibc 2.43 or newer.
Linux development and release builds use Nixpkgs 26.11 with glibc 2.44.
The development shell provides Elixir 1.18, OTP 28 and PostgreSQL 16 from
that stable input. Run `devenv update` after changing the inputs, then
`devenv shell -- assets-build` to compile the frontend locally.

The release flake also uses 26.11 for Apple Silicon. Its Intel Mac packages
and shell use the 26.05 Darwin branch, the last Nixpkgs release supporting
`x86_64-darwin`.

Core GNU release builds on GitHub Actions use the hosted
[`ubuntu-26.04` and `ubuntu-26.04-arm` images](https://github.com/actions/runner-images#available-images).
The [upstream maintainer documents the GNU compiler baseline](https://github.com/duskmoon-dev/duskmoon-bundler/issues/9#issuecomment-6396025627).
The Alpine Docker builders use separate musl native artifacts.

`npm-cache.nix` fetches packages using the integrity values in the root
`package-lock.json`. `tailwind-runtime.json` pins the bundler's separate compiler
runtime to Tailwind 4.3.5 and the typography dependency graph.
`prepare-tailwind-runtime.exs` links that runtime from the cache without registry
resolution. Update the runtime graph when the bundler's Tailwind requirements
change.

`native-artifacts.json` records archive URLs and SHA-256 checksums from the
published native dependency checksum files for every supported flake system.
Update these records when DuskmoonBundler, MDEx Native or LazyHTML versions
change. RustlerPrecompiled, ZiglerPrecompiled and ElixirMake receive the
resulting offline cache.

After changing Mix dependencies, regenerate the `fetchMixDeps` hash and build the
Core package to verify the asset cache and native artifacts together. A syntax
check or dependency hash alone does not qualify the complete Nix package.
