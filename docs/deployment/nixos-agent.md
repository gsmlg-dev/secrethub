# Deploy an Agent with NixOS flakes

Import `secrethub.nixosModules.agent` into the existing NixOS host configuration.
It builds the native Agent release and runs `secrethub-agent.service` as an
unprivileged dynamic user. Supported module targets are `x86_64-linux` and
`aarch64-linux`.

For manually managed releases, see the [TOML configuration reference](agent-deployment-guide.md).
The NixOS module supplies the required values through environment variables,
which take precedence over a present Agent TOML file.

## Core prerequisites

For Core on NixOS, import `secrethub.nixosModules.default` on its host. Follow
the [Core deployment and upgrade steps](../../nix/README.md#core-service) for
the private management proxy, explicit migration, startup preflight and
`services.secrethub.agentEndpoint`. The Agent module can run independently on
a different host. It never needs Core database or signing credentials.

Core must be initialized, unsealed, and configured with its Agent PKI. The host
needs outbound access to one Agent URL, such as `https://core.example.com:4665`.
This Core listener serves enrollment HTTPS, existing machine HTTP APIs, and
runtime WSS. Core's other service listener remains management on `4664`, behind
Caddy's mandatory operator mTLS. There is no `4668` listener; retired
`SECRET_HUB_MACHINE_*` variables cannot enable one.

Enable `SECRET_HUB_AGENT_ENDPOINT_SERVER=true` and set
`SECRET_HUB_AGENT_ENDPOINT_HOST` and `SECRET_HUB_AGENT_ENDPOINT_PORT` (`4665`)
with `SECRET_HUB_AGENT_ENDPOINT_CERT_PATH`, `SECRET_HUB_AGENT_ENDPOINT_KEY_PATH`,
and `SECRET_HUB_AGENT_ENDPOINT_CA_CERT_PATH`. Preserve TLS to Core directly or
through TCP passthrough. The listener supports TLS 1.2 and 1.3, verifies presented
client certificates, and permits enrollment without a client certificate.
Runtime connections still require valid Core-issued Agent certificates; existing
machine API token/proof authorization is unchanged.

Provision server material first using the existing
[protected issuance operation](runtime-server-certificate.md). The server SANs
must match the advertised host, and the server/client CA must be the same
internal signing CA used for runtime certificates. Explicit server material lets
the listener start independently of issuance availability. For a private CA,
provision its public certificate out of band to the Agent and set
`enrollmentCaPath` before startup. Server-chain and hostname verification remain
enabled. A fresh Agent cannot use the operator-only management URL.

Core advertises runtime settings during enrollment; `coreUrl` is the one HTTPS
Agent URL. Agent ID and runtime identity come from Core. See the
[Agent deployment guide](agent-deployment-guide.md#configure-the-core-agent-listener)
for Core setup and the fresh-development Vault/CA initialization and Core restart
requirement, and the [runtime contract](../security/runtime-contract.md) for
listener boundaries.

## Host flake

Add the input and module to your existing host flake. Keep the host's existing
hardware, boot, and filesystem configuration in `configuration.nix`.

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/release-26.11";
    secrethub.url = "github:gsmlg-dev/secrethub";
  };

  outputs = { nixpkgs, secrethub, ... }: {
    nixosConfigurations.agent-host = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux"; # or aarch64-linux
      modules = [
        ./configuration.nix
        secrethub.nixosModules.agent
        {
          services.secrethub-agent = {
            enable = true;
            coreUrl = "https://core.example.com:4665";
            hostKeyPath = "/etc/ssh/ssh_host_rsa_key";

            # Public CA certificate provisioned out of band for a private Agent CA:
            # enrollmentCaPath = "/etc/secrethub/enrollment-ca.pem";
          };
        }
      ];
    };
  };
}
```

Pin the SecretHub input in `flake.lock` to a revision containing this module
update. To try an unpublished local checkout, override the input when building:

```bash
nixos-rebuild build --flake .#agent-host \
  --override-input secrethub git+file:///absolute/path/to/secrethub
```

The configured host key must already exist and be an unencrypted RSA or ECDSA
SSH private key. Ed25519 is not supported for Agent enrollment. When NixOS
OpenSSH is enabled, the Agent waits for its host-key generation service. For
hosts without OpenSSH, provision a stable supported host key before activation.
Keep its source permissions private; systemd `LoadCredential` makes a private
copy readable by the Agent. Always use a **quoted runtime path**, as above,
rather than a Nix path literal or `builtins.readFile` for the private key.

The optional enrollment CA also uses a credential copy. Omitting it uses the
normal trust store; configuring it retains HTTPS peer verification. It is
separate from the Core-issued CA chain used for runtime mTLS.

## Activate and enroll

Build the host configuration first, then activate it on the target host:

```bash
nixos-rebuild build --flake .#agent-host
sudo nixos-rebuild switch --flake .#agent-host
sudo systemctl status secrethub-agent.service
sudo journalctl -u secrethub-agent.service -f
```

For a local checkout, use the same `--override-input` on both commands.

1. The Agent submits a pending enrollment using the host's SSH public identity.
2. Open `/admin/pending-agents` through the existing Caddy mTLS management URL.
   Verify the hostname and SSH fingerprint, then approve the enrollment.
3. The Agent generates its own TLS keypair, obtains its certificate, connects to
   Core's advertised mTLS endpoint, and finalizes enrollment.
4. Confirm the Agent is connected in `/admin/agents` and its heartbeat advances.
   A running systemd unit or local socket alone does not prove Core connectivity.

No AppRole credentials or manually selected `agentId` are required. The old
`agentId` option is accepted with a deprecation warning and ignored.

## State and local consumers

| Path | Purpose |
|------|---------|
| `/var/lib/secrethub-agent` | Persistent identity, certificate, key, CA chain, and connect-info; mode `0700` |
| `/var/lib/secrethub-agent/client-auth` | Persistent client-auth PKI bundles |
| `/run/secrethub-agent/agent.sock` | Local Agent socket |
| `/run/secrethub-agent` | Writable release runtime files; recreated on boot |

systemd owns these directories. Enrollment identity survives restarts and
package upgrades; preserve the state directory when replacing a host. Changing
`coreUrl` does not rewrite the runtime endpoint saved in `connect-info.json`.
Damaged
or partial identity fails preflight and is not automatically replaced by a new
enrollment. Erlang distribution is disabled and the service creates a temporary
process cookie outside the Nix store.

The Agent socket is mode `0600`, and its runtime directory is private. Local
consumers need the Agent UID or root access; shared Agent-scoped reads need no
application certificate, while consumers that explicitly present an application
certificate keep using application auth-v2. Adding a consumer to a group does
not grant socket access. No inbound Agent firewall port is opened.

## Host credentials for services and users

Values are fetched from Core at runtime; only binding IDs appear in Nix
expressions. See the [host credentials guide](../user-guides/host-keyring.md).

| Option | Effect |
|--------|--------|
| `credentialProviders.<name>.entryId` (`field`, `units`) | Agent serves `/run/secrethub-credentials/<name>.sock` for `LoadCredential=`; only UID 0 (systemd) may connect |
| `serviceCredentials.<unit>` (`credentials`, `environment`, `command`) | Adds `LoadCredential=` and an `ExecStart=` through `secrethub-exec`, which refuses missing or empty credentials before the program starts |
| `credentialReadyTimeoutSec` | Bounded wait for negotiated runtime and provider readiness before credential acquisition; default 10 seconds, configurable from 1 to 60 |
| `installCli` | Puts `secrethub`, `secrethub-exec` and the Git/Docker helpers on PATH without changing Git/Docker configuration |
| `userAgent.enable` | Per-user Agent (systemd user service) with its own key, state, client-auth bundle directory and `$XDG_RUNTIME_DIR/secrethub/agent.sock` |
| `cliPackage` | Package providing the launcher and helpers |

```nix
services.secrethub-agent = {
  credentialProviders.billing-db.entryId = "<binding UUID>";
  serviceCredentials.billing = {
    credentials.db = "billing-db";
    environment.DATABASE_PASSWORD = "db";
    command = [ "${billing}/bin/billing" "serve" ];
  };
};
```

Starting a consumer also starts the Agent if necessary. Before systemd acquires
the consumer's credentials, a separate `secrethub-credentials-ready.service`
oneshot waits for the current Core connection, negotiated `host_credentials_v1`
capability and initialized provider listeners. The probe exchanges only
readiness metadata over the private Agent socket. An existing socket alone is
insufficient. Each activation runs a fresh probe; a previous success is not
retained.

The wait is bounded by `credentialReadyTimeoutSec`. A timeout fails the consumer
dependency and reports enrollment, Core connectivity and negotiation checks in
the readiness unit's journal. The Agent remains running so first-boot enrollment
or reconnection can finish; start the consumer again afterward. A masked or
failed Agent also prevents consumer startup.

Readiness does not grant secret access. Every `LoadCredential=` acquisition
still gets a fresh Core decision, and the main `ExecStart` launcher validates
its own credential copies before starting the program. A denial or unavailable
required credential prevents activation. Credentials are activation snapshots;
restart the service to apply a rotated value.

The user profile prepares its required client-auth bundle directory under
`%S/secrethub-agent/client-auth` with mode `0700`, alongside its own enrollment
key and persistent state. It does not use the system Agent's directories.

## Verify the package and module

From the SecretHub checkout:

```bash
nix build .#secrethub-agent
nix build .#checks.x86_64-linux.agent-module
nix build .#checks.x86_64-linux.host-keyring-systemd
nix build --no-link -L .#checks.x86_64-linux.host-keyring-live
```

`host-keyring-systemd` boots a NixOS VM. A test entry point runs preflight,
the local socket server, credential providers, cache and audit journal from
the packaged Agent. A fixture replaces the Core connection and controls its
readiness and lookup responses. The installed readiness helper and native
launcher run under systemd. The VM exercises cold startup, timeout and
recovery, unit allowlists, static and dynamic UIDs, and denial between
`ExecStartPre=` and the main process. A running service retains its environment
and credential file across a rotation and SIGHUP, then gets the new bytes on
restart. A login user also reads a credential through the packaged Python
keyring backend using that user's private Agent socket.

Use `aarch64-linux` for the check on an ARM host. The `agent-module` check evaluates the
NixOS service and runs the packaged Agent's real preflight for both system and
user profiles, including the user-owned enrollment key and required bundle
directory. System-profile checks cover public and private enrollment CAs. It
also exercises the installed `secrethub_agent wait-credentials` helper without
loading deployment configuration.

`host-keyring-live` boots two disposable NixOS guests on a KVM builder.
The packaged system Agent enrolls with a freshly provisioned Core and
reconnects over mTLS using its persisted identity. The test runs Git, Docker,
Python keyring, `secrethub exec` and a systemd service against that Agent.
It checks rotation, loss of authorization, network interruption, Core restart
and unseal, audit records and certificate revocation. It needs no production
endpoint or credentials. See the [verification evidence](../testing/host-keyring-evidence.md#live-deployment-check)
for the boundaries of the test.
