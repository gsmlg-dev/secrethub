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
from qualification import elapsed, record, scrape


def sql(compose, query):
    return compose('exec', '-T', 'postgres', 'psql', '-X', '-v', 'ON_ERROR_STOP=1',
                   '-U', 'secrethub', '-d', 'secrethub', '-Atc', query)


def observe(compose):
    # Independently held by the driver, never reconstructed from the archive.
    # No writers, no post-snapshot changes to reconcile in this fixture.
    tables = ('vault_config', 'policies', 'secrets', 'certificates', 'agent_enrollments',
              'agents', 'client_auth_authorities', 'client_auth_crls', 'upgrade_gates',
              'host_credential_bindings', 'secret_path_revisions', 'authorization_epochs', 'authorization_subject_versions')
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


REFERENCE = 'nixos-systemd-host-keyring'
OWNED = 'live-canary'
OFFLINE_ERRORS = {'UNAVAILABLE', 'AUDIT_UNAVAILABLE'}


def credential(compose, service, value=None):
    return credential_for(compose('ps', '-q', 'secrethub-agent'), service, value)


def credential_for(container, service, value=None):
    params = {'namespace': 'generic', 'service': service, 'account': 'service'}
    if value is not None:
        params['value'] = value
    request = {'action': 'credential_get' if value is None else 'credential_put',
               'request_id': str(uuid.uuid4()), 'params': params}
    # Keep stdin open until the asynchronous UDS reply arrives. An early EOF
    # can cause a half-close while Core is still authorizing the operation.
    args = ['docker', 'exec', '-i', container, 'socat', '-T15', '-',
            'UNIX-CONNECT:/var/run/secrethub/agent.sock']
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as reader:
        try:
            reader.stdin.write((json.dumps(request) + '\n').encode())
            reader.stdin.flush()
            frame = reader.stdout.readline(65537)
            reader.stdin.close()
            reader.wait(timeout=8)
        finally:
            if reader.poll() is None:
                reader.kill()
    if not frame:
        return 'NO_RESPONSE'
    require(frame.endswith(b'\n') and len(frame) <= 65536)
    reply = json.loads(frame)
    require(reply['request_id'] == request['request_id'])
    if reply['status'] == 'ok':
        if value is not None:
            return reply['data']['status']
        return hashlib.sha256(reply['data']['value'].encode()).hexdigest()
    require(reply['status'] == 'error' and 'data' not in reply)
    code = reply['error']['code']
    if code in {'UNAVAILABLE', 'AUDIT_UNAVAILABLE', 'VAULT_SEALED', 'FORBIDDEN', 'UNAUTHORIZED',
                'INVALID_REQUEST', 'INCOMPATIBLE_VERSION', 'ENROLLMENT_IN_PROGRESS', 'BUSY',
                'SOURCE_UNAVAILABLE', 'NOT_FOUND', 'UNCONFIRMED'}:
        print('Credential request returned ' + code, flush=True)
    return code


def issue_read(compose):
    return credential(compose, REFERENCE)


def seed_owned(compose):
    value = secrets.token_hex(24)
    require(credential(compose, OWNED, value) == 'created')
    expected = hashlib.sha256(value.encode()).hexdigest()
    for _ in range(2):
        require(credential(compose, OWNED) == expected)
    return expected


def identity(compose):
    return compose('exec', '-T', 'secrethub-agent', 'sh', '-ec',
                   'cd "$SECRET_HUB_AGENT_STATE_DIR"; '
                   'sha256sum agent-cert.pem agent-key.pem ca-chain.pem identity.json connect-info.json')


def database_fault(compose, client, wait_for, expected, unseal, shares):
    print('Stop PostgreSQL, reject cached reads, recover database connections', flush=True)
    wait_for(lambda: client.request('/v1/sys/health/ready')[0] == 200)
    cached_digest = seed_owned(compose)
    start = time.monotonic()
    compose('stop', 'postgres')
    try:
        require(client.request('/v1/sys/health/live')[0] == 200)
        for service in ('management', 'ready'):
            status, _, data = client.json('/v1/sys/health/' + service)
            require(status == 503 and data['ready'] is False)
            require(data['checks']['database']['reason'] == 'database_unavailable')
        require(credential(compose, OWNED) in OFFLINE_ERRORS)
        require(issue_read(compose) in OFFLINE_ERRORS)
    finally:
        compose('start', 'postgres')
    # The readiness probe revalidates the key against durable Vault state.
    # A failed check discards the in-memory key even if Core never restarted.
    wait_for(lambda: client.request('/v1/sys/health/management')[0] == 200)
    seal = client.json('/v1/sys/seal-status')[2]
    require(seal['state'] == 'sealed' and seal['initialized'] and not seal['recovery_required'])
    require(client.request('/v1/sys/health/ready')[0] == 503)
    require(credential(compose, OWNED) in OFFLINE_ERRORS | {'VAULT_SEALED'})
    print('PostgreSQL recovered, manually unseal the original Vault before resuming reads', flush=True)
    unseal(client, shares)
    wait_for(lambda: client.request('/v1/sys/health/ready')[0] == 200)
    wait_for(lambda: issue_read(compose) == expected)
    require(credential(compose, OWNED) == cached_digest)
    record('postgres_recovery', seconds=elapsed(start))
    return cached_digest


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
    old = uuid.UUID(previous_id)
    require(sql(compose, f"SELECT revoked FROM certificates WHERE id = '{old}'") == 't')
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
    subprocess.run(args, check=True, timeout=1800)


def verify(expected):
    result = subprocess.run(['./docker-dev.sh', 'compose', '-f', os.environ['SH_RECOVERY_OVERRIDE'],
                             'run', '--no-deps', '--rm', '-T', 'migrate', 'eval',
                             'SecretHub.Core.Release.verify_audit()'],
                            capture_output=True, timeout=960)
    reports = [json.loads(line) for line in result.stdout.splitlines() if line.startswith(b'{"')]
    require(result.returncode == (0 if expected else 1) and len(reports) == 1)
    require(reports[0]['checks']['database_schema'] and reports[0]['checks']['audit_signing_key'])
    require(reports[0]['passed'] is expected and reports[0]['checks']['audit_history'] is expected)


def damaged_identity(root, project):
    print('Reject an incomplete identity on a network-isolated copy', flush=True)
    args = ['docker', 'run', '--rm', '--network', 'none', '--entrypoint', 'sh',
            '--group-add', str(os.getgid()),
            '--mount', 'source=' + project + '_agent_identity,target=/source,readonly',
            '-v', str(root / 'agent-host-key') + ':/run/secrets/agent-host-key:ro',
            '-v', str(root / 'runtime/ca.crt') + ':/run/secrets/runtime-ca:ro',
            '-e', 'SECRET_HUB_AGENT_CORE_URL=https://secrethub-core:4665',
            '-e', 'SECRET_HUB_AGENT_HOST_KEY_PATH=/run/secrets/agent-host-key',
            '-e', 'SECRET_HUB_AGENT_ENROLLMENT_CA_PATH=/run/secrets/runtime-ca',
            'secrethub-agent:local', '-ec', """
        cd "$SECRET_HUB_AGENT_STATE_DIR"
        cp -a /source/agent/. .
        rm agent-key.pem
        before=$(sha256sum agent-cert.pem identity.json connect-info.json ca-chain.pem)
        rc=0
        /app/bin/secrethub_agent eval 'SecretHub.Agent.Preflight.run()' || rc=$?
        test "$rc" -eq 1
        test ! -e agent-key.pem
        test "$before" = "$(sha256sum agent-cert.pem identity.json connect-info.json ca-chain.pem)"
        """]
    reports = [json.loads(line) for line in command(args).splitlines() if line.startswith('{"')]
    require(len(reports) == 1 and reports[0]['passed'] is False)
    require([key for key, passed in reports[0]['checks'].items() if not passed] == ['identity'])


def recover(root, compose, wait_for, check_management, unseal, shares, expected,
            agent_id, check_policy, check_fleet):
    original = os.environ['COMPOSE_PROJECT_NAME']
    require(re.fullmatch('secrethub-prelaunch-[0-9a-f]{12}', original))
    replacement = original + '-restored'
    image = command(['docker', 'inspect', '--format', '{{.Image}}', compose('ps', '-q', 'secrethub-core')]).strip()
    original_leaf = identity(compose)
    agent_query = 'SELECT agent_id FROM agents ORDER BY agent_id'
    enrollment_query = 'SELECT id FROM agent_enrollments ORDER BY id'
    agents = sql(compose, agent_query)
    enrollments = sql(compose, enrollment_query)
    require(agent_id in agents.splitlines() and len(agents.splitlines()) == len(enrollments.splitlines()))
    compose('stop', 'secrethub-agent', 'caddy', 'secrethub-core')
    damaged_identity(root, original)
    print('Quiesced source, save independent inventory and archive PostgreSQL', flush=True)
    anchor = observe(compose)
    (root / 'backup').mkdir(mode=0o700)
    backup_start = time.monotonic()
    archive(root, original, image)
    record('backup', seconds=elapsed(backup_start))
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
        restore_start = time.monotonic()
        compose('up', '--no-build', '-d', '--wait', 'postgres')
        archive(root, replacement, image, restore=True)
        restored = observe(compose)
        for table, expected_digest in anchor.items():
            if restored[table] != expected_digest:
                raise AssertionError('Restored state mismatch in ' + table)
        report = json.loads((root / 'backup/latest-restore.json').read_text())
        require(report['status'] == 'database_restored')
        confirmed = check_fleet()
        record('database_restored', seconds=elapsed(restore_start),
               import_seconds=report['duration_seconds'], checked_anchors=len(anchor),
               fleet_agents=len(agents.splitlines()) - 1, fleet_confirmed_reads=confirmed)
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
        require(sql(compose, agent_query) == agents)
        require(sql(compose, enrollment_query) == enrollments)
        record('restore_first_read', seconds=elapsed(restore_start), identities=len(agents.splitlines()))
        print('Original ciphertext, Agent identity and policy recovered. Verify PKI signer and both audit keys', flush=True)
        # Operator issuance proves the restored internal CA is usable. Verify
        # the newly issued certificate against the pre-backup trust bundle.
        status, _, data = client.json('/admin/api/pki/runtime-server-certificate', 'POST',
                                      {'advertised_host': 'secrethub-core',
                                       'subject_alt_names': ['secrethub-core', 'localhost']})
        require(status == 201)
        command(['openssl', 'verify', '-CAfile', root / 'runtime/ca.crt', '-verify_hostname',
                 'secrethub-core'], data['data']['certificate_pem'].encode())
        check_policy()
        require(sql(compose, 'SELECT DISTINCT signing_key_id FROM audit_logs ORDER BY 1') ==
                'compose-1\ncompose-2')
        verify(True)
        record('restore_verified', seconds=elapsed(restore_start))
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
    start = time.monotonic()
    compose('kill', '-s', 'SIGKILL', 'secrethub-core')
    require(issue_read(compose) in OFFLINE_ERRORS)
    compose('up', '--no-build', '-d', '--wait', '--wait-timeout', '180', 'caddy')
    client = check_management(root, 'sealed')
    require(issue_read(compose) in OFFLINE_ERRORS | {'VAULT_SEALED'})
    unseal(client, shares)
    wait_for(lambda: issue_read(compose) == expected)
    require(identity(compose) == before)
    record('core_recovery', seconds=elapsed(start))


def sample(compose, service):
    # PID 1 is the release VM in the regular images. Never collect argv or env.
    values = compose('exec', '-T', service, 'sh', '-ec',
                     """awk '/^(VmRSS|Threads):/ {print $2}' /proc/1/status
                        ls -1 /proc/1/fd | wc -l""")
    rss, threads, descriptors = map(int, values.split())
    require(rss > 0 and threads > 0 and descriptors > 0)
    return rss, threads, descriptors


def resources(snapshot):
    return {service.removeprefix('secrethub-') + '_' + field: value
            for service, values in snapshot.items()
            for field, value in zip(('rss_kib', 'threads', 'fds'), values)}


def soak(compose, wait_for, expected, client):
    seconds = int(os.environ.get('SH_SOAK_SECONDS', '90'))
    require(60 <= seconds <= 259200)
    count = 0
    services = ['secrethub-core', 'secrethub-agent']
    baseline = {service: sample(compose, service) for service in services}
    leaf = identity(compose)
    peak = baseline.copy()
    beam = scrape(client)
    require(min(beam['agent_expiry'], beam['server_expiry']) > time.time() + seconds)
    high = beam.copy()
    record('soak_start', requested_seconds=seconds, **resources(baseline), **beam)
    start = time.monotonic()
    interval = min(300, max(15, seconds // 100))
    next_sample = start + interval
    reconnect_max = 0
    sample_count = 1
    print(f'Observe repeated real credential reads and reconnects for {seconds}s', flush=True)
    until = start + seconds
    next_restart = start + min(30, seconds // 3)
    restarts = 0
    while time.monotonic() < until:
        require(issue_read(compose) == expected)
        count += 1
        if time.monotonic() >= next_restart:
            restart = time.monotonic()
            compose('restart', 'secrethub-agent')
            wait_for(lambda: issue_read(compose) == expected)
            require(identity(compose) == leaf)
            reconnect_max = max(reconnect_max, elapsed(restart))
            next_restart = time.monotonic() + min(3600, seconds // 3)
            restarts += 1
        now = time.monotonic()
        if now >= next_sample or seconds <= 300:
            snapshot = {service: sample(compose, service) for service in services}
            for service in services:
                peak[service] = tuple(map(max, zip(peak[service], snapshot[service])))
        if now >= next_sample:
            current = scrape(client)
            sample_count += 1
            for name in beam:
                high[name] = max(high[name], current.get(name, 0))
            record('soak_sample', seconds=elapsed(start), reads=count, restarts=restarts,
                   **resources(snapshot), **current)
            next_sample = now + interval
        time.sleep(2)
    require(restarts >= 1 and count >= 3 and sample_count >= 2)
    record('soak_complete', seconds=elapsed(start), reads=count, restarts=restarts,
           max_restart_seconds=reconnect_max, samples=sample_count,
           **{'peak_' + key: value for key, value in resources(peak).items()},
           **{'peak_' + key: high[key] for key in ('processes', 'ports', 'tables', 'memory_bytes', 'ets_bytes')})
    for name, budget in [('processes', 2048), ('ports', 512), ('tables', 256),
                         ('memory_bytes', 256 * 1024 * 1024), ('ets_bytes', 128 * 1024 * 1024)]:
        require(high[name] - beam[name] <= budget)
    print(f'Completed {count} reads and {restarts} restarts', flush=True)
    for service in services:
        growth = [p - b for p, b in zip(peak[service], baseline[service])]
        print(f'{service} peak increase: RSS {growth[0]} KiB, threads {growth[1]}, FDs {growth[2]}', flush=True)
        # Smoke tripwires against runaway growth. These are not production SLOs.
        require(all(delta <= limit for delta, limit in zip(growth, (256 * 1024, 64, 128))))
