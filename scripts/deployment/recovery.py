"""Destructive drills exclusively for compose_smoke's disposable local project."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time
import uuid

from acceptance import command, require


def sql(compose, query):
    return compose('exec', '-T', 'postgres', 'psql', '-X', '-v', 'ON_ERROR_STOP=1',
                   '-U', 'secrethub', '-d', 'secrethub', '-Atc', query)


def observe(compose):
    # Independently held by the driver, never reconstructed from the archive.
    # No writers, no post-snapshot changes to reconcile in this fixture.
    tables = ('vault_config', 'policies', 'secrets', 'certificates', 'agent_enrollments',
              'agents', 'client_auth_authorities', 'client_auth_crls', 'upgrade_gates')
    anchor = sql(compose, 'SELECT sequence_number,current_hash FROM audit_logs '
                          'ORDER BY sequence_number DESC LIMIT 1')
    require(anchor and '|' in anchor)
    result = {'audit_head': anchor}
    for table in tables:
        value = sql(compose, f"SET TIME ZONE 'UTC'; SELECT row_to_json(t) FROM {table} t "
                            "ORDER BY row_to_json(t)::text")
        # Canonicalize output across PostgreSQL dump/restore. Keep only a digest.
        result[table] = hashlib.sha256(value.encode()).digest()
    return result


def issue_read(compose):
    request = {'action': 'credential_get', 'request_id': str(uuid.uuid4()),
               'params': {'namespace': 'generic', 'service': 'nixos-systemd-host-keyring',
                          'account': 'service'}}
    result = subprocess.run(['./docker-dev.sh', 'compose', 'exec', '-T', 'secrethub-agent',
                             'socat', '-t15', '-T15', '-', 'UNIX-CONNECT:/var/run/secrethub/agent.sock'],
                            input=(json.dumps(request) + '\n').encode(), capture_output=True, timeout=25)
    if result.returncode or not result.stdout:
        return 'NO_RESPONSE'
    reply = json.loads(result.stdout)
    require(reply['request_id'] == request['request_id'])
    if reply['status'] == 'ok':
        return hashlib.sha256(reply['data']['value'].encode()).hexdigest()
    require('data' not in reply)
    return reply['error']['code']


def identity(compose):
    return compose('exec', '-T', 'secrethub-agent', 'sh', '-ec',
                   'cd "$SECRET_HUB_AGENT_STATE_DIR"; '
                   'sha256sum agent-cert.pem agent-key.pem ca-chain.pem identity.json connect-info.json')


def database_fault(compose, client, wait_for, expected):
    print('Stop PostgreSQL, reject cached reads, recover database connections', flush=True)
    wait_for(lambda: client.request('/v1/sys/health/ready')[0] == 200)
    compose('stop', 'postgres')
    try:
        require(client.request('/v1/sys/health/live')[0] == 200)
        for service in ('management', 'ready'):
            status, _, data = client.json('/v1/sys/health/' + service)
            require(status == 503 and data['ready'] is False)
            require(data['checks']['database']['reason'] == 'database_unavailable')
        require(issue_read(compose) in ('UNAVAILABLE', 'AUDIT_UNAVAILABLE', 'NO_RESPONSE'))
    finally:
        compose('start', 'postgres')
    wait_for(lambda: client.request('/v1/sys/health/ready')[0] == 200)
    wait_for(lambda: issue_read(compose) == expected)


def renew(compose, wait_for, expected):
    print('Renew the Agent leaf and replace its key with no second enrollment', flush=True)
    previous = identity(compose).splitlines()
    previous_id = sql(compose, 'SELECT certificate_id FROM agents')
    compose('exec', '-T', 'secrethub-agent', 'sh', '-ec',
            'cd "$SECRET_HUB_AGENT_STATE_DIR"; umask 077; '
            'openssl x509 -in agent-cert.pem -outform DER | sha256sum | cut -c1-64 > renew-certificate')
    def committed():
        state = compose('exec', '-T', 'secrethub-agent', 'sh', '-ec',
                        'cd "$SECRET_HUB_AGENT_STATE_DIR"; '
                        'if [ ! -e renew-certificate ] && [ ! -e agent-certificate-renewal.json ]; '
                        'then echo committed; fi')
        return state == 'committed'
    wait_for(committed, timeout=180)
    current = identity(compose).splitlines()
    require(previous[0] != current[0] and previous[1] != current[1] and previous[2] == current[2])
    require(sql(compose, 'SELECT certificate_id FROM agents') != previous_id)
    require(sql(compose, 'SELECT count(*) FROM agent_enrollments') == '1')
    wait_for(lambda: issue_read(compose) == expected)


def archive(directory, project, image, restore=False):
    network = project + '_database'
    script = 'restore-database.sh' if restore else 'backup-database.sh'
    key = 'RESTORE_DATABASE_URL_FILE' if restore else 'DATABASE_URL_FILE'
    args = ['docker', 'run', '--rm', '--network', network, '--user', f'{os.getuid()}:{os.getgid()}',
            '-v', str(Path.cwd() / 'scripts') + ':/tools:ro',
            '-v', str(directory / 'database-url') + ':/database-url:ro',
            '-v', str(directory / 'backup') + ':/backup',
            '-e', key + '=/database-url', '-e', 'BACKUP_DIR=/backup',
            '-e', 'BACKUP_DEPLOYMENT_REF=disposable-compose',
            '-e', 'BACKUP_RECOVERY_INVENTORY_REF=driver-memory',
            '-e', 'BACKUP_ARTIFACT_DIGEST=' + image,
            '--entrypoint', '/bin/bash', 'secrethub-recovery-tools:local', '/tools/' + script]
    if restore:
        args.append('/backup/latest-backup.json')
    subprocess.run(args, check=True, timeout=180)


def verify(expected):
    result = subprocess.run(['./docker-dev.sh', 'compose', '-f', os.environ['SH_RECOVERY_OVERRIDE'],
                             'run', '--no-deps', '--rm', '-T', 'migrate', 'eval',
                             'SecretHub.Core.Release.verify_audit()'],
                            capture_output=True, timeout=120)
    reports = [json.loads(line) for line in result.stdout.splitlines() if line.startswith(b'{"')]
    require(result.returncode == (0 if expected else 1) and len(reports) == 1)
    require(reports[0]['passed'] is expected and reports[0]['checks']['audit_history'] is expected)


def recover(root, compose, wait_for, check_management, unseal, shares, expected, agent_id):
    original = os.environ['COMPOSE_PROJECT_NAME']
    require(re.fullmatch('secrethub-prelaunch-[0-9a-f]{12}', original))
    replacement = original + '-restored'
    image = command(['docker', 'inspect', '--format', '{{.Image}}', compose('ps', '-q', 'secrethub-core')]).strip()
    original_leaf = identity(compose)
    compose('stop', 'secrethub-agent', 'caddy', 'secrethub-core')
    print('Quiesced source, save independent inventory and archive PostgreSQL', flush=True)
    anchor = observe(compose)
    (root / 'backup').mkdir(mode=0o700)
    archive(root, original, image)
    require(observe(compose) == anchor)
    compose('down')  # preserve the source volumes until the entire drill passes

    override = root / 'audit-rotation.yml'
    override.write_text("""services:
  migrate: &rotated
    environment:
      AUDIT_HMAC_KEY_ID: compose-2
      AUDIT_HMAC_KEY_FILE: /run/secrets/next-key
      AUDIT_HMAC_VERIFICATION_KEYS_FILE: /run/secrets/history
    secrets: [next-key, history]
  secrethub-core: *rotated
secrets:
  next-key:
    file: ${SH_DIR}/next-key
  history:
    file: ${SH_DIR}/history
""")
    (root / 'next-key').write_bytes(base64.b64encode(secrets.token_bytes(32)))
    (root / 'next-key').chmod(0o440)
    (root / 'history').write_text('{}')
    (root / 'history').chmod(0o440)

    os.environ.update(COMPOSE_PROJECT_NAME=replacement, SH_RECOVERY_OVERRIDE=str(override))
    try:
        print('Restore into an independent PostgreSQL cluster with fresh storage', flush=True)
        compose('up', '--no-build', '-d', '--wait', 'postgres')
        archive(root, replacement, image, restore=True)
        require(observe(compose) == anchor)
        report = json.loads((root / 'backup/latest-restore.json').read_text())
        require(report['status'] == 'database_restored')
        print('Audit key rotation rejects missing history before serving', flush=True)
        verify(False)
        replacement_file = root / 'populated-history'
        replacement_file.write_text(json.dumps({'compose-1': (root / 'audit-key').read_text().strip()}))
        replacement_file.chmod(0o440)
        replacement_file.replace(root / 'history')
        verify(True)
        require(observe(compose) == anchor)
        # Independent private state, copied only from the quiescent Agent. No
        # automatic enrollment, identity reset, CA replacement or share reset.
        # Initialize the destination volume using the regular service UID.
        compose('run', '--no-deps', '--rm', '-T', '--entrypoint', 'true', 'secrethub-agent')
        command(['docker', 'run', '--rm', '--network', 'none', '--entrypoint', 'sh',
                 '--mount', 'source=' + original + '_agent_identity,target=/source,readonly',
                 '--mount', 'source=' + replacement + '_agent_identity,target=/var/lib/secrethub',
                 'secrethub-agent:local', '-ec',
                 'test -s /source/agent/identity.json; cp -a /source/* /var/lib/secrethub/'])
        compose('up', '--no-build', '-d', '--wait', '--wait-timeout', '180')
        client = check_management(root, 'sealed')
        unseal(client, shares)
        wait_for(lambda: client.request('/v1/sys/health/ready')[0] == 200)
        wait_for(lambda: issue_read(compose) == expected)
        require(identity(compose) == original_leaf)
        require(sql(compose, 'SELECT agent_id FROM agents') == agent_id)
        require(sql(compose, 'SELECT count(*) FROM agent_enrollments') == '1')
        print('Original ciphertext, Agent identity and policy recovered. Verify PKI signer and both audit keys', flush=True)
        # Operator issuance proves the restored internal CA is usable. Verify
        # the newly issued certificate against the pre-backup trust bundle.
        status, _, data = client.json('/admin/api/pki/runtime-server-certificate', 'POST',
                                      {'advertised_host': 'secrethub-core'})
        require(status == 201)
        command(['openssl', 'verify', '-CAfile', root / 'runtime/ca.crt', '-verify_hostname',
                 'secrethub-core'], data['data']['certificate_pem'].encode())
        require(sql(compose, 'SELECT DISTINCT signing_key_id FROM audit_logs ORDER BY 1') ==
                'compose-1\ncompose-2')
        verify(True)
        print('Recovery and signature continuity verified', flush=True)
    finally:
        try:
            compose('down', '--volumes', '--remove-orphans')
        finally:
            os.environ.pop('SH_RECOVERY_OVERRIDE', None)
            os.environ['COMPOSE_PROJECT_NAME'] = original


def core_fault(compose, root, shares, check_management, unseal, wait_for, expected):
    print('Abrupt Core exit, deny reads until manual recovery', flush=True)
    before = identity(compose)
    compose('rm', '--stop', '--force', 'caddy')
    compose('kill', '-s', 'SIGKILL', 'secrethub-core')
    require(issue_read(compose) in ('UNAVAILABLE', 'AUDIT_UNAVAILABLE', 'NO_RESPONSE'))
    compose('up', '--no-build', '-d', '--wait', '--wait-timeout', '180', 'caddy')
    client = check_management(root, 'sealed')
    require(issue_read(compose) in ('UNAVAILABLE', 'AUDIT_UNAVAILABLE', 'NO_RESPONSE', 'FORBIDDEN', 'UNAUTHORIZED'))
    unseal(client, shares)
    wait_for(lambda: issue_read(compose) == expected)
    require(identity(compose) == before)


def sample(compose, service):
    # PID 1 is the release VM in the regular images. Never collect argv or env.
    values = compose('exec', '-T', service, 'sh', '-ec',
                     """awk '/^(VmRSS|Threads):/ {print $2}' /proc/1/status
                        ls -1 /proc/1/fd | wc -l""")
    rss, threads, descriptors = map(int, values.split())
    require(rss > 0 and threads > 0 and descriptors > 0)
    return rss, threads, descriptors


def soak(compose, wait_for, expected):
    seconds = int(os.environ.get('SH_SOAK_SECONDS', '90'))
    require(60 <= seconds <= 7200)
    start = time.monotonic()
    count = 0
    services = ['secrethub-core', 'secrethub-agent']
    baseline = {service: sample(compose, service) for service in services}
    leaf = identity(compose)
    peak = baseline.copy()
    print(f'Observe repeated real credential reads and reconnects for {seconds}s', flush=True)
    until = start + seconds
    next_restart = start + min(30, seconds // 3)
    restarts = 0
    while time.monotonic() < until:
        require(issue_read(compose) == expected)
        count += 1
        if time.monotonic() >= next_restart:
            compose('restart', 'secrethub-agent')
            wait_for(lambda: issue_read(compose) == expected)
            require(identity(compose) == leaf)
            next_restart = time.monotonic() + min(300, seconds // 3)
            restarts += 1
        for service in services:
            current = sample(compose, service)
            peak[service] = tuple(map(max, zip(peak[service], current)))
        time.sleep(2)
    require(restarts >= 1 and count >= 3)
    print(f'Completed {count} reads and {restarts} restarts', flush=True)
    for service in services:
        growth = [p - b for p, b in zip(peak[service], baseline[service])]
        print(f'{service} peak increase: RSS {growth[0]} KiB, threads {growth[1]}, FDs {growth[2]}', flush=True)
        # Smoke tripwires against runaway growth. These are not production SLOs.
        require(all(delta <= limit for delta, limit in zip(growth, (256 * 1024, 64, 128))))
