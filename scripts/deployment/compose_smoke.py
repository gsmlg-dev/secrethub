"""Disposable Docker acceptance. No HTTP payloads, shares or container logs in CI."""
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import time
import uuid

from issue_runtime import management
import recovery
import fleet
import qualification
from acceptance import Client, Harness, command, require


def compose(*args):
    override = os.environ.get('SH_RECOVERY_OVERRIDE')
    extra = ['-f', override] if override else []
    return command(['./docker-dev.sh', 'compose', *extra, *args]).strip()


def wait_for(check, timeout=120):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            result = check()
            if result:
                return result
        except (ConnectionError, TimeoutError):
            pass
        time.sleep(2)
    raise TimeoutError('fixture did not reach expected state')


def start(with_agent=False):
    # Exercise the documented wrapper, including image selection and Compose
    # dependency ordering. The production layers are in the local build cache.
    subprocess.run(['./docker-dev.sh', 'up'], check=True)
    for service in ['postgres', 'secrethub-core', 'caddy', 'secrethub-agent']:
        if service == 'secrethub-agent' and not with_agent:
            continue
        container = compose('ps', '-q', service)
        info = json.loads(command(['docker', 'inspect', container]))[0]
        bindings = info['HostConfig']['PortBindings'] or {}
        expected = {}
        if service == 'secrethub-core':
            for port in (['8443', '4665'] if with_agent else ['8443']):
                expected[port + '/tcp'] = [{'HostIp': '127.0.0.1', 'HostPort': port}]
        require(bindings == expected)


def check_management(root, state):
    client = wait_for(lambda: management(root).session())
    try:
        management(root, authenticated=False).request('/v1/sys/health/live')
    except ssl.SSLError:
        pass
    else:
        raise AssertionError('unauthenticated handshake accepted')
    require(client.request('/v1/sys/health/live')[0] == 200)
    require(client.request('/v1/sys/health/ready')[0] == 503)
    require(client.json('/v1/sys/seal-status')[2]['state'] == state)
    return client


def unseal(client, shares):
    for share in shares[:3]:
        require(client.json('/v1/sys/unseal', 'POST', {'share': share})[0] == 200)
    require(client.json('/v1/sys/seal-status')[2]['sealed'] is False)


def approve(root, shares):
    # One disposable project only. Use the same local operator check as the VM.
    fingerprint = command(['ssh-keygen', '-lf', root / 'agent-host-key.pub', '-E', 'sha256']).split()[1]
    sql = "SELECT count(*) FROM agent_enrollments WHERE status='pending_registered'"
    wait_for(lambda: compose('exec', '-T', 'postgres', 'psql', '-U', 'secrethub', '-Atc', sql) == '1')
    harness = operator_harness(root, shares)
    result = operator(harness, 'approve', fingerprint=fingerprint, hostname='compose-agent')
    return result['agent_id'], harness


def operator_harness(root, shares):
    core = compose('ps', '-q', 'secrethub-core')
    name = command(['docker', 'inspect', '--format', '{{.Name}}', core]).strip().lstrip('/')
    require(name.startswith(os.environ['COMPOSE_PROJECT_NAME'] + '-'))
    image = command(['docker', 'image', 'inspect', '--format', '{{.Id}}', 'secrethub-core:local']).strip()
    harness = Harness(dict(core_container=name, core_image_id=image, provisional=True,
                           platform='linux/amd64', management_origin='https://localhost:8443',
                           management_ca=root / 'server-ca.crt', operator_cert=root / 'client.crt',
                           operator_key=root / 'client.key'), root / ('checks-' + uuid.uuid4().hex))
    harness.shares = shares
    command(['docker', 'cp', 'nix/tests/host-keyring-operator.exs', core + ':/app/tmp/operator.exs'])
    return harness


def operator(harness, action, **fields):
    request = json.dumps(dict(action=action, **fields))
    result = harness.evaluate('Code.require_file("/app/tmp/operator.exs"); '
                              'SecretHub.Test.HostKeyringOperator.run(Jason.decode!(~S|' + request + '|))',
                              unseal=True)
    require(isinstance(result, dict) and result.get('ok'))
    return result


def exercise(root):
    print('Fresh database, migration, mTLS and bootstrap', flush=True)
    start()
    client = check_management(root, 'not_initialized')
    status, _, data = client.json('/v1/sys/init', 'POST', {'secret_shares': 5, 'secret_threshold': 3})
    require(status == 200)
    shares = data['shares']
    unseal(client, shares)
    require(client.request('/v1/pki/ca/root/generate', 'POST',
                           {'common_name': 'Local smoke', 'organization': 'SecretHub CI',
                            'key_size': 2048})[0] == 201)
    print('Issue runtime TLS, restart sealed and recover with original shares', flush=True)
    command(['./docker-dev.sh', 'enable-agent'])
    start(with_agent=True)
    client = check_management(root, 'sealed')
    unseal(client, shares)
    machine = Client('https://localhost:4665', ssl.create_default_context(cafile=root / 'runtime/ca.crt'))
    require(machine.request('/v1/sys/health/live')[0] == 200)
    require(machine.request('/admin/dashboard')[0] in (400, 404))
    wrong_ca = Client('https://localhost:4665', ssl.create_default_context(cafile=root / 'server-ca.crt'))
    try:
        wrong_ca.request('/v1/sys/health/live')
    except ssl.SSLCertVerificationError:
        pass
    else:
        raise AssertionError('management trust accepted on the Agent endpoint')
    print('Verify pending host key, approve fixture and reconnect using persisted identity', flush=True)
    agent_id, harness = approve(root, shares)

    def connected():
        status, _, value = client.json('/admin/api/dashboard/agents')
        return status == 200 and any(a['id'] == agent_id and a['status'] == 'connected' for a in value['data'])

    wait_for(connected)
    compose('stop', 'secrethub-agent')
    wait_for(lambda: not connected())
    compose('up', '--no-build', '-d', '--wait', '--no-deps', '--force-recreate', 'secrethub-agent')
    wait_for(connected)
    compose('exec', '-T', 'secrethub-agent', '/app/bin/secrethub_agent', 'eval', 'SecretHub.Agent.Preflight.run()')

    print('Seed an authorized host credential and compare only its digest', flush=True)
    seed = operator(harness, 'seed', agent_id=agent_id)
    expected = seed['systemd']['sha256']
    wait_for(lambda: recovery.issue_read(compose) == expected)
    recovery.renew(compose, wait_for, expected)
    owned = recovery.database_fault(compose, client, wait_for, expected, unseal, shares)
    recovery.core_fault(compose, root, shares, check_management, unseal, wait_for, expected)
    qualification.transition(root, compose, check_management, shares, unseal, wait_for,
                             recovery.issue_read, expected, recovery.identity)
    client = management(root).session()
    qualification.check_ingress(machine, root, client)
    recovery.soak(compose, wait_for, expected, client)
    # Use a fresh operator session after any extended qualification run.
    client = management(root).session()
    report = fleet.exercise(root, compose, wait_for, operator_harness(root, shares), operator, client)
    require(int(recovery.sql(compose, 'SELECT count(*) FROM agents')) == report['additional_agents'] + 1)

    def check_policy():
        print('Verify restored owned credential, revoke access and require a fresh grant', flush=True)
        restored = operator_harness(root, shares)
        require(recovery.credential(compose, recovery.OWNED) == owned)
        require(operator(restored, 'revoke_policy', agent_id=agent_id)['granted'] is False)
        require(recovery.credential(compose, recovery.OWNED) == 'FORBIDDEN')
        require(recovery.issue_read(compose) == 'FORBIDDEN')
        require(operator(restored, 'grant', agent_id=agent_id)['policy_id'] == seed['policy_id'])
        require(recovery.credential(compose, recovery.OWNED) == owned)
        require(recovery.issue_read(compose) == expected)

    recovery.recover(root, compose, wait_for, check_management, unseal, shares, expected,
                     agent_id, check_policy, lambda: fleet.verify_restored(compose, report))


def standalone(root, name):
    print('Standalone first boot and retained PostgreSQL volume', flush=True)
    volume = name + '-data'
    # su-exec drops supplementary groups. The private fixture directory is 0700.
    for key in ('key-base', 'audit-key'):
        (root / key).chmod(0o444)
    command(['docker', 'volume', 'create', volume])
    try:
        for attempt in range(2):
            command(['docker', 'run', '-d', '--name', name, '--stop-timeout', '60',
                     '-v', volume + ':/data',
                     '-v', str(root / 'key-base') + ':/key-base:ro',
                     '-v', str(root / 'audit-key') + ':/audit-key:ro',
                     '-e', 'SECRET_KEY_BASE_FILE=/key-base', '-e', 'AUDIT_HMAC_KEY_FILE=/audit-key',
                     '-e', 'AUDIT_HMAC_KEY_ID=test-1', '-e', 'SECRET_HUB_CLUSTER_NODE_ID=standalone',
                     '-e', 'SECRET_HUB_MANAGEMENT_ORIGIN=https://localhost:8443',
                     '-e', 'SECRET_HUB_ACME_ENABLED=false', 'secrethub-standalone:local'])
            wait_for(lambda: command(['docker', 'inspect', '-f', '{{.State.Health.Status}}', name]).strip() == 'healthy')
            sql = 'CREATE TABLE smoke_marker (id integer)' if attempt == 0 else 'SELECT id FROM smoke_marker'
            command(['docker', 'exec', '-u', 'postgres', name, 'psql', '-h', '/run/postgresql',
                     '-d', 'postgres', '-v', 'ON_ERROR_STOP=1', '-c', sql])
            command(['docker', 'stop', name])
            command(['docker', 'rm', name])
    finally:
        subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
        command(['docker', 'volume', 'rm', volume])


if __name__ == '__main__':
    os.chdir(Path(__file__).resolve().parents[2])
    os.environ.pop('SH_RECOVERY_OVERRIDE', None)
    os.environ['SECRET_HUB_CORE_CREDENTIAL_TIMINGS'] = '1'
    project = 'secrethub-prelaunch-' + uuid.uuid4().hex[:12]
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary) / 'material'
        os.environ.update(COMPOSE_PROJECT_NAME=project, SECRETHUB_COMPOSE_DIR=str(root))
        command(['./docker-dev.sh', 'init'])
        try:
            exercise(root)
        finally:
            compose('down', '--volumes', '--remove-orphans')
        standalone(root, project + '-standalone')
        qualification.record('deployment_complete', passed=1)
