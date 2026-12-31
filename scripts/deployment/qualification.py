"""Only aggregate observations from the disposable Compose qualification."""
import json
import os
from pathlib import Path
import re
import subprocess
import uuid
import time

from acceptance import command, require
from issue_runtime import management


def record(event, **numbers):
    # Keep one bounded record per interval. Never serialize HTTP, SQL, client
    # responses, environment or exceptions into build logs or artifacts.
    require(re.fullmatch(r'[a-z_]+|(?:core|fleet)_repeat_[1-3]_(?:8|16|32)_(?:burst|paced)', event))
    require(all(re.fullmatch(r'[a-z0-9_]+', name) and type(value) in (int, float)
                for name, value in numbers.items()))
    line = json.dumps(dict(event=event, timestamp=int(time.time()), **numbers),
                      allow_nan=False, sort_keys=True)
    print(line, flush=True)
    if os.environ.get('SH_QUALIFICATION_REPORT'):
        with Path(os.environ['SH_QUALIFICATION_REPORT']).open('a', encoding='ascii') as target:
            target.write(line + '\n')


def elapsed(start):
    return round(time.monotonic() - start, 3)


def scrape(client):
    # No credentials, labels, IDs or unrecognized keys are stored.
    status, headers, body = client.request('/admin/metrics', headers={'accept': 'text/plain'})
    require(status == 200 and headers.get('content-type', '').startswith('text/plain'))
    allowed = {
        'beam_processes': 'processes', 'beam_ports': 'ports', 'beam_ets_tables': 'tables',
        'beam_memory_bytes{kind="ets"}': 'ets_bytes', 'beam_memory_bytes{kind="total"}': 'memory_bytes',
        'agents_connected': 'connected', 'agent_registry_available': 'registry',
        'database_size_bytes': 'db_bytes', 'audit_pending_events': 'audit_pending',
        'readiness{service="secrets"}': 'ready', 'readiness{service="management"}': 'management',
        'certificate_expiry_timestamp_seconds{kind="agent"}': 'agent_expiry',
        'certificate_expiry_timestamp_seconds{kind="runtime_server"}': 'server_expiry',
    }
    samples = {}
    for line in body.decode('ascii').splitlines():
        if line.startswith('secrethub_'):
            name, value = line.split()
            if name[10:] in allowed:
                key = allowed[name[10:]]
                require(key not in samples)
                samples[key] = int(float(value))
    require(samples['ready'] == samples['management'] == samples['registry'] == 1)
    require(min(samples[key] for key in ['connected', 'db_bytes', 'memory_bytes',
                                         'tables', 'processes', 'ports', 'ets_bytes']) > 0)
    require(min(samples['agent_expiry'], samples['server_expiry']) > time.time())
    return samples


CORE_STAGES = ('read', 'principal', 'identity', 'policies', 'decision', 'effect',
               'observation', 'chain', 'query', 'queue', 'access_lock', 'append_lock',
               'batch', 'batch_query', 'batch_queue', 'batch_access_lock', 'batch_append_lock', 'batch_admission',
               'namespace_lock', 'batch_namespace_lock', 'read_admission', 'append_window')
TIMING_NAMES = {'calls': 'count', 'duration_microseconds': 'us', 'slow_calls': 'slow'}
AGENT_STAGES = ('queue', 'handler', 'journal', 'upstream', 'send', 'finish')


def profile(compose):
    client = management(Path(os.environ['SECRETHUB_COMPOSE_DIR']))
    status, _, body = client.request('/admin/metrics', headers={'accept': 'text/plain'})
    require(status == 200)
    values = {}
    for line in body.decode('ascii').splitlines():
        match = re.fullmatch(r'secrethub_credential_([a-z_]+)_total\{stage="([a-z_]+)"\} ([0-9]+)', line)
        if match:
            metric, stage, value = match.groups()
            if stage in CORE_STAGES and metric in TIMING_NAMES:
                key = stage + '_' + TIMING_NAMES[metric]
                require(key not in values)
                values[key] = int(value)
    require(len(values) == len(CORE_STAGES) * len(TIMING_NAMES))
    # Same cluster throughout each workload. WAL includes background activity.
    output = compose('exec', '-T', 'postgres', 'psql', '-X', '-v', 'ON_ERROR_STOP=1',
                     '-U', 'secrethub', '-Atc',
                     "SELECT pg_wal_lsn_diff(pg_current_wal_insert_lsn(), '0/0')::bigint")
    values['wal_bytes'] = int(output)
    return values


def fleet_resources(compose, containers):
    # Capture one sample of each container's PID 1. The docker client
    # retrieves only /proc numbers, never inspect output or environment.
    core = compose('ps', '-q', 'secrethub-core')
    def usage(cid):
        output = command(['docker', 'exec', cid, 'sh', '-ec',
                          "awk '/^(VmRSS|Threads):/ {print $2}' /proc/1/status; ls -1 /proc/1/fd | wc -l"])
        row = tuple(map(int, output.split()))
        require(len(row) == 3 and min(row) > 0)
        return row
    rss, threads, fds = usage(core)
    data = [usage(cid) for cid in containers]
    record('fleet_resources', agents=len(data), core_rss_kib=rss, core_threads=threads,
           core_fds=fds, agent_total_rss_kib=sum(row[0] for row in data),
           agent_max_rss_kib=max(row[0] for row in data),
           agent_max_fds=max(row[2] for row in data),
           agent_max_threads=max(row[1] for row in data))


def finish_profile(compose, before, phase):
    after = profile(compose)
    delta = {name: after[name] - value for name, value in before.items()}
    require(min(delta.values()) >= 0 and delta['read_count'] > 0)
    # Every successful reference read records two Core observations and
    # an additional host-credential audit entry inside the transaction.
    reads = delta['read_count']
    require(all(delta[key + '_count'] == reads for key in
                ('principal', 'identity', 'policies', 'decision', 'effect', 'read_admission', 'append_window')))
    require(delta['observation_count'] == 2 * reads)
    # The decision precedes extraction. Access evidence shares the second append
    # with host_credential.read. Both observations share the transaction's namespace lock.
    require(delta['access_lock_count'] == delta['namespace_lock_count'] == reads)
    require(delta['append_lock_count'] == delta['chain_count'] == 2 * reads)
    record('core_' + phase, **delta)


def agent_profile(container, phase):
    # Probe one measured participant using its private fixture socket. A
    # synchronous response can precede the terminal journal confirmation.
    request = {'action': 'credential_timings', 'request_id': str(uuid.uuid4()), 'params': {}}
    args = ['docker', 'exec', '-i', container, 'socat', '-T10', '-',
            'UNIX-CONNECT:/var/run/secrethub/agent.sock']
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as reader:
        try:
            reader.stdin.write((json.dumps(request) + '\n').encode())
            reader.stdin.flush()
            frame = reader.stdout.readline(65537)
            reader.stdin.close()
            reader.wait(timeout=10)
        finally:
            if reader.poll() is None:
                reader.kill()
    require(frame.endswith(b'\n') and len(frame) <= 65536)
    reply = json.loads(frame)
    require(reply['status'] == 'ok' and reply['request_id'] == request['request_id'])
    data = reply['data']
    require(set(data) == {key + unit for key in AGENT_STAGES for unit in ('_count', '_us')})
    require(all(type(n) is int and n >= 0 for n in data.values()))
    require(min(data[k + '_count'] for k in AGENT_STAGES) > 0)
    record('agent_' + phase, **data)


def check_ingress(machine, root, client):
    status, _, _ = machine.request('/admin/metrics', headers={'accept': 'text/plain'})
    require(status in (400, 404))
    try:
        management(root, authenticated=False).request('/admin/metrics', headers={'accept': 'text/plain'})
    except OSError:
        # The positive scrape below must still work while unauthenticated
        # requests fail in TLS before reaching the management router.
        pass
    else:
        raise AssertionError('Metrics available without a client certificate')
    record('metrics', **scrape(client))


def transition(root, compose, check_management, shares, unseal, wait_for, read, expected, identity):
    """Smoke-test this specific same-schema Core pair on synthetic data only."""
    if os.environ.get('SH_PHASE3_BASELINE') != '1':
        return
    require(re.fullmatch(r'secrethub-prelaunch-[a-f0-9]{12}', os.environ['COMPOSE_PROJECT_NAME']))
    require('SH_RECOVERY_OVERRIDE' not in os.environ)
    previous = 'secrethub-core:phase3'
    current = 'secrethub-core:local'
    def image_id(name):
        return command(['docker', 'image', 'inspect', '--format', '{{.Id}}', name]).strip()

    require(image_id(previous) != image_id(current))
    leaf = identity(compose)
    for event, image in [('rollback', previous), ('upgrade', current)]:
        started = time.monotonic()
        print('Verify compatible Core ' + event, flush=True)
        try:
            compose('rm', '--stop', '--force', 'caddy', 'secrethub-core', 'migrate')
            if image == previous:
                override = root / 'compatible-core.yml'
                override.write_text(f'services:\n  migrate:\n    image: {image}\n'
                                    f'  secrethub-core:\n    image: {image}\n')
                os.environ['SH_RECOVERY_OVERRIDE'] = str(override)
            # Reject any unexpected schema before starting the older binary.
            # No down migrations or restoration of an earlier snapshot.
            compose('run', '--no-deps', '--rm', '-T', 'migrate', 'eval',
                    'SecretHub.Core.Release.verify_audit()')
            compose('up', '--no-build', '-d', '--wait', '--wait-timeout', '180', 'caddy')
            actual = command(['docker', 'inspect', '--format', '{{.Image}}',
                              compose('ps', '-q', 'secrethub-core')]).strip()
            require(actual == image_id(image))
            client = check_management(root, 'sealed')
            unseal(client, shares)
            wait_for(lambda: client.request('/v1/sys/health/ready')[0] == 200)
            wait_for(lambda: read(compose) == expected)
            require(identity(compose) == leaf)
            record(event, seconds=elapsed(started))
        finally:
            os.environ.pop('SH_RECOVERY_OVERRIDE', None)
