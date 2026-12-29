# This script runs in the NixOS test driver. Never return credentials, private
# keys or Vault shares to the driver, even for negative assertions.
import json
import re
import shlex
import time

agent_service = "secrethub-agent.service"
consumer = "keyring-consumer.service"
state = "/var/lib/secrethub-agent"
sock = "/run/secrethub-agent/agent.sock"
wait_ready = f"secrethub_agent wait-credentials --socket {sock} --timeout-ms "
cli = f"secrethub credential get --agent-socket {sock} --field value "
owned = "--namespace generic --service live-canary --account service"


def control(action, **fields):
    command = shlex.quote(json.dumps(dict(action=action, **fields)))
    return json.loads(core.succeed("vm-operator " + command, timeout=60))


def operator(action, **fields):
    result = control(action, **fields)
    assert result["ok"], (action, result)
    return result


def eventually(action, **fields):
    deadline = time.monotonic() + 100
    while True:
        reply = control(action, **fields)
        if reply["ok"]:
            return reply
        if time.monotonic() > deadline or reply["reason"] not in (
            "pending", "not_connected", "not_finalized"
        ):
            raise AssertionError((action, reply))
        time.sleep(1)


def wait_core():
    core.wait_for_unit("secrethub.service", timeout=180)
    core.wait_until_succeeds("test -S /run/secrethub/operator.sock", timeout=180)
    assert operator("status")["state"] == "sealed"


def pid(unit):
    value = int(agent.succeed("systemctl show -p MainPID --value " + unit))
    assert value > 0
    return value


def identity():
    agent.succeed(wait_ready + "60000", timeout=75)
    current = eventually("connected", agent_id=public_id, fingerprint=host_fp)
    assert current["mtls_connected"] and current["tls_key_distinct"]
    assert current["enrollment_id"] == approved["enrollment_id"]
    agent.succeed(f"test ! -e {state}/pending.json && test $(stat -c %a {state}/agent-key.pem) = 600")
    digest = agent.succeed(f"openssl x509 -in {state}/agent-cert.pem -outform DER | sha256sum").split()[0]
    assert current["certificate_sha256"] == digest
    return current["certificate_id"]


def service_digest(name, expected):
    agent.wait_until_succeeds(
        f"test \"$(cat /run/keyring-consumer/{name})\" = {expected}", timeout=15
    )


def activate(expected):
    agent.succeed(f"systemctl restart {consumer}", timeout=30)
    service_digest("initial", expected)
    return pid(consumer)


def blocked():
    # Type=exec may return as soon as systemd launches the outer validator.
    # Wait for its final result and verify the target never recorded bytes.
    agent.execute(f"systemctl restart {consumer}", timeout=30)
    agent.wait_until_succeeds(f"systemctl is-failed {consumer}", timeout=20)
    agent.fail("test -e /run/keyring-consumer/initial")


def rejected(selector, reason):
    agent.succeed(
        f"umask 077; if {cli}{selector} >/run/answer 2>/run/refusal; then exit 1; fi; "
        "test ! -s /run/answer && "
        f"grep -qxF 'secrethub: credential operation failed: {reason}' /run/refusal || "
        "{ grep -xE 'secrethub: credential operation failed: ([A-Z_]+|Agent unavailable)' "
        "/run/refusal; exit 1; }",
        timeout=30,
    )


def accessible():
    agent.succeed(f"set -o pipefail; {cli}{owned} | cmp -s - /run/owned", timeout=30)


def websocket_status(cert=False):
    auth = f"--cert {state}/agent-cert.pem --key {state}/agent-key.pem " if cert else ""
    return agent.succeed(
        "curl -sS --max-time 5 --http1.1 --cacert /run/issuer.pem " + auth
        + "-H 'Connection: Upgrade' -H 'Upgrade: websocket' "
        + "-H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "
        + "-o /dev/null -w '%{http_code}' 'https://core:4665/agent/socket/websocket?vsn=2.0.0'"
    ).strip()


start_all()
with subtest("legacy schema refusal, scoped upgrade, Vault recovery and unsafe rollback refusal"):
    core.wait_until_succeeds("test -f /run/keyring-core/upgrade-verified", timeout=300)

with subtest("fresh install, idempotent migration, sealed boot, explicit unseal and HTTPS trust"):
    wait_core()
    assert operator("unseal")["state"] == "unsealed"
    agent.wait_for_unit("multi-user.target")
    ca = core.succeed("base64 -w0 /run/keyring-core/ca.pem").strip()
    agent.succeed("echo " + shlex.quote(ca) + " | base64 -d >/run/issuer.pem")
    agent.succeed("curl -fsS --cacert /run/issuer.pem https://core:4665/v1/sys/health/live -o /dev/null")
    assert websocket_status() == "403"
    agent.succeed("ssh-keygen -q -t rsa -b 2048 -N '' -f /run/host-key")
    host_fp = agent.succeed("ssh-keygen -E sha256 -lf /run/host-key.pub").split()[1]

with subtest("approve the SSH host key, finalize the distinct TLS identity and authorize it"):
    agent.succeed(f"systemctl start {agent_service}")
    approved = eventually("approve", hostname="agent", fingerprint=host_fp)
    public_id = approved["agent_id"]
    leaf = identity()
    seed = operator("seed", agent_id=public_id)
    initial = seed["systemd"]
    entry = initial["entry_id"]
    assert re.fullmatch("[0-9a-f-]{36}", entry)
    agent.succeed(f"echo {entry} > /run/binding-id")
    agent.succeed(f"systemctl restart {agent_service}")
    assert identity() == leaf
    agent_pid = pid(agent_service)

with subtest("real LoadCredential delivery and activation-scoped rotation"):
    before = activate(initial["sha256"])
    rotated = operator("rotate", agent_id=public_id, entry_id=entry)["systemd"]
    assert rotated["version"] > initial["version"]
    assert rotated["sha256"] != initial["sha256"]
    agent.succeed(f"systemctl kill --kill-whom=main --signal=HUP {consumer}")
    service_digest("after-hup", initial["sha256"])
    assert pid(consumer) == before
    assert activate(rotated["sha256"]) != before
    operator("disable_reference", agent_id=public_id, entry_id=entry)
    rejected("--entry-id " + entry, "NOT_FOUND")
    blocked()
    operator("enable_reference", agent_id=public_id, entry_id=entry)
    activate(rotated["sha256"])

with subtest("an owned credential never survives the loss of its grant"):
    agent.succeed(
        "umask 077; openssl rand -hex 24 | tr -d '\\n' >/run/owned; "
        f"secrethub credential put --agent-socket {sock} {owned} </run/owned >/dev/null"
    )
    accessible()
    accessible()
    assert not operator("revoke_policy", agent_id=public_id)["granted"]
    rejected(owned, "FORBIDDEN")
    blocked()
    assert operator("grant", agent_id=public_id)["policy_id"] == seed["policy_id"]
    accessible()
    activate(rotated["sha256"])

with subtest("network partition refuses cached material, then the same Agent reconnects"):
    agent.succeed(
        "nft 'add table inet keyring_test'; "
        "nft 'add chain inet keyring_test out { type filter hook output priority -100; }'; "
        "nft 'add rule inet keyring_test out tcp dport 4665 reject with tcp reset'"
    )
    try:
        agent.fail("curl -fsS --max-time 3 --cacert /run/issuer.pem https://core:4665/v1/sys/health/live")
        rejected(owned, "UNAVAILABLE")
        agent.wait_until_succeeds("! " + wait_ready + "500", timeout=60)
        agent.fail("systemctl start secrethub-credentials-ready.service", timeout=20)
    finally:
        agent.succeed("nft delete table inet keyring_test")
    assert identity() == leaf and pid(agent_service) == agent_pid
    accessible()
    activate(rotated["sha256"])

with subtest("Core process restart requires unseal before credentials can be delivered"):
    core.succeed("systemctl restart secrethub.service", timeout=100)
    wait_core()
    assert identity() == leaf and pid(agent_service) == agent_pid
    rejected(owned, "VAULT_SEALED")
    blocked()
    assert operator("unseal")["state"] == "unsealed"
    accessible()
    activate(rotated["sha256"])

with subtest("installed Git, Docker, Python keyring and exec consumers on the same host"):
    agent.wait_for_unit("docker-registry.service")
    agent.succeed("docker info >/dev/null")
    print(agent.succeed("check-host-consumers", timeout=420))

with subtest("Core and Agent agree on signed success and denial observations"):
    required = {"credential_read", "credential_write", "credential_delete", "credential_list"}
    deadline = time.monotonic() + 100
    while True:
        evidence = operator("evidence", agent_id=public_id)
        if required <= evidence["joined_success_operations"].keys() and evidence["joined_denied_count"]:
            break
        assert time.monotonic() < deadline, evidence
        time.sleep(2)
    assert evidence["chain_valid"] and evidence["all_core_events_chained"], evidence
    assert evidence["canary_versions_checked"] >= 2 and not evidence["contains_secret_material"]
    # grep returns 1 on no matches and 2 on error. Do not let a missing WAL,
    # unreadable pattern or failed journal query count as a clean scan.
    wal = f"{state}/access-audit/observations.wal"
    agent.succeed(f"test -s /run/owned && test -s {wal}")
    agent.succeed(f"set +e; grep -aF -f /run/owned {wal} >/dev/null; test $? = 1")
    agent.succeed(
        "set +e; journalctl -u secrethub-agent.service -u keyring-consumer.service "
        "| grep -aF -f /run/owned >/dev/null; test \"${PIPESTATUS[*]}\" = '0 1'"
    )

with subtest("revocation blocks live reads and rejects the previously accepted client certificate"):
    accessible()
    revoked = operator("revoke_agent", agent_id=public_id)
    assert revoked["certificate_revoked"] and revoked["certificate_id"] == leaf
    assert revoked["revocation_audited"]
    assert websocket_status(cert=True) == "403"
    agent.wait_until_succeeds("! " + wait_ready + "500", timeout=60)
    rejected(owned, "UNAVAILABLE")
    agent.succeed(f"systemctl stop {consumer}")
    agent.fail(f"systemctl start {consumer}", timeout=20)
    agent.fail("test -e /run/keyring-consumer/initial")
    agent.succeed("rm -f /run/owned /run/answer /run/refusal")
