# Single-host deployment

Follow the [current Compose installation](../deploy.md#local-docker-compose-installation)
for a disposable Linux installation. It builds Core and Agent releases and uses
Caddy with mandatory client certificates. The bootstrap state has no machine
listener. After initialization and unseal, provision the internal CA and enable
the Agent on 4665. Verify its SSH fingerprint before granting access.

The previous development stack and its PostgreSQL volume are incompatible
with this procedure. Preserve existing data and follow the
[upgrade runbook](production-runbook.md) before changing versions. Never
initialize a replacement Vault to repair missing data.

For Git, Docker, Python keyring and systemd on the host, deploy a
[local Agent](nixos-agent.md) with an authorized Unix socket. A socket inside
the sample container is not automatically a host socket.

See the [runtime contract](../security/runtime-contract.md) for required
inputs and [launch checklist](production-launch-checklist.md) before rollout.
