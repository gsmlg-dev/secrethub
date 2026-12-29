"""Exercise distinct disposable Agent releases against the Compose fixture's Core."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
import math
import os
import re
import select
import subprocess
import threading
import time
import uuid

from acceptance import command, require
from qualification import record, scrape
from recovery import REFERENCE, credential_for, sql

SOCKET = '/var/run/secrethub/agent.sock'


def _launch(root, project, index, cleanup):
    hostname = f'fleet-agent-{index}'
    host_key = root / (hostname + '.key')
    command(['ssh-keygen', '-q', '-t', 'ecdsa', '-b', '256', '-m', 'PEM', '-N', '',
             '-f', host_key])
    host_key.chmod(0o440)
    fingerprint = command(['ssh-keygen', '-lf', str(host_key) + '.pub', '-E', 'sha256']).split()[1]
    # The writable layer belongs to this one container only. Stop/start retains
    # the enrolled identity. Never mount the original Agent's state or host key.
    container = command([
        'docker', 'run', '-d', '--pull', 'never', '--name', project + '-' + hostname,
        '--hostname', hostname, '--network', project + '_runtime', '--group-add', str(os.getgid()),
        '-v', str(host_key) + ':/run/secrets/agent-host-key:ro',
        '-v', str(root / 'runtime/ca.crt') + ':/run/secrets/runtime-ca:ro',
        '-e', 'SECRET_HUB_AGENT_CORE_URL=https://secrethub-core:4665',
        '-e', 'SECRET_HUB_AGENT_HOST_KEY_PATH=/run/secrets/agent-host-key',
        '-e', 'SECRET_HUB_AGENT_ENROLLMENT_CA_PATH=/run/secrets/runtime-ca',
        'secrethub-agent:local']).strip()
    require(re.fullmatch('[0-9a-f]{64}', container))
    cleanup.callback(command, ['docker', 'rm', '-f', '-v', container])
    return container, hostname, fingerprint


def _online(client):
    status, _, body = client.json('/admin/api/dashboard/agents')
    require(status == 200)
    return {row['id'] for row in body['data'] if row['status'] == 'connected'}


def _ready(agent):
    # The Compose image has no optional systemd provider sockets. Confirm
    # negotiated read readiness with an actual request to this Agent's UDS.
    container, _, expected = agent

    reply = credential_for(container, REFERENCE)
    if reply in {'INCOMPATIBLE_VERSION', 'ENROLLMENT_IN_PROGRESS', 'NO_RESPONSE', 'UNAVAILABLE'}:
        return False
    require(reply == expected)
    return True


def _leaf(container):
    return command(['docker', 'exec', container, 'sh', '-ec',
                    'cd "$SECRET_HUB_AGENT_STATE_DIR"; sha256sum agent-cert.pem agent-key.pem ca-chain.pem'])


def _read(pipe, entry_id, digest):
    request_id = str(uuid.uuid4())
    request = {'action': 'credential_get', 'request_id': request_id,
               'params': {'namespace': 'generic', 'service': REFERENCE, 'account': 'service'}}
    payload = (json.dumps(request) + '\n').encode()
    start = time.monotonic()
    pipe.stdin.write(payload)
    pipe.stdin.flush()
    # A response is required for every request, including the final one. Never
    # log partial frames, credential values, entry IDs or response diagnostics.
    frame = bytearray()
    while not frame.endswith(b'\n'):
        remaining = start + 20 - time.monotonic()
        require(remaining > 0 and select.select([pipe.stdout], [], [], remaining)[0])
        fragment = os.read(pipe.stdout.fileno(), 65537 - len(frame))
        require(fragment)
        frame.extend(fragment)
        require(len(frame) <= 65536)
    elapsed = time.monotonic() - start
    reply = json.loads(frame)
    require(reply['request_id'] == request_id and reply['status'] == 'ok')
    data = reply['data']
    require(data['entry_id'] == entry_id and data['source_kind'] == 'reference')
    require(hashlib.sha256(data['value'].encode()).hexdigest() == digest)
    return elapsed


def _stream(agent, barrier, count):
    container, entry_id, digest = agent
    args = ['docker', 'exec', '-i', container, 'socat', '-T30', '-', 'UNIX-CONNECT:' + SOCKET]
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as pipe:
        try:
            _read(pipe, entry_id, digest)  # warm the transport before measurement
            barrier.wait(timeout=30)
            start = time.monotonic()
            samples = [_read(pipe, entry_id, digest) for _ in range(count)]
            return start, time.monotonic(), samples
        finally:
            if pipe.poll() is None:
                pipe.stdin.close()
                try:
                    pipe.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pipe.kill()


def _burst(pool, agents, count):
    barrier = threading.Barrier(len(agents))
    tasks = [pool.submit(_stream, agent, barrier, count) for agent in agents]
    results = [task.result() for task in tasks]
    duration = max(end for _, end, _ in results) - min(begin for begin, _, _ in results)
    times = sorted(elapsed for _, _, samples in results for elapsed in samples)
    require(len(times) == len(agents) * count and duration > 0)
    return {'reads': len(times), 'seconds': round(duration, 3),
            'reads_per_second': round(len(times) / duration, 2),
            **{f'p{p}_ms': round(1000 * times[math.ceil(p * len(times) / 100) - 1], 2)
               for p in (50, 95, 99, 100)}}


def _sustain(pool, agents, seconds):
    # Pace extended checks to bound the amount of ledger data per Agent.
    # Keep aggregate results only, without retaining per-request samples.
    start = time.monotonic()
    deadline = start + seconds
    reads = 0
    worst = 0
    next_report = start + 300
    while time.monotonic() < deadline:
        tick = time.monotonic()
        batch = _burst(pool, agents, 1)
        reads += batch['reads']
        worst = max(worst, batch['p100_ms'])
        if tick >= next_report:
            print(f'Fleet observed {reads} measured reads in {int(tick - start)} seconds', flush=True)
            next_report = tick + 300
        time.sleep(max(0, min(tick + 10, deadline) - time.monotonic()))
    return {'seconds': round(time.monotonic() - start, 2), 'reads': reads, 'max_ms': worst}


def _drained(compose, expected, size):
    # Every read, including unmeasured warmups, must have a committed Core
    # decision and a committed Agent delivery before destroying the extra hosts.
    query = """
        SELECT count(*), count(DISTINCT r.agent_id)
        FROM access_audit_requests r JOIN agents a ON a.agent_id = r.agent_id
        WHERE a.hostname LIKE 'fleet-agent-%' AND r.operation = 'credential_read'
          AND r.core_outcome = 'success' AND r.delivery_outcome = 'success'
          AND NOT r.incomplete AND NOT r.contradictory
    """
    return sql(compose, query) == f'{expected}|{size}'


def exercise(root, compose, wait_for, harness, operator, client):
    """Enroll, load and restart additional Agents, leaving the primary online."""
    project = os.environ['COMPOSE_PROJECT_NAME']
    require(re.fullmatch('secrethub-prelaunch-[0-9a-f]{12}', project))
    size = int(os.getenv('SH_FLEET_AGENTS', '2'))
    count = int(os.getenv('SH_FLEET_REQUESTS', '32'))
    seconds = int(os.getenv('SH_FLEET_SECONDS', '0'))
    require(2 <= size <= 8 and 1 <= count <= 1000 and 0 <= seconds <= 259200)
    print(f'Enroll {size} additional Agents with independent identities and grants', flush=True)
    initial = _online(client)
    require(len(initial) == 1)
    with ExitStack() as cleanup, ThreadPoolExecutor(max_workers=size) as pool:
        fleet = [_launch(root, project, i, cleanup) for i in range(size)]
        require(len({fingerprint for _, _, fingerprint in fleet}) == size)
        pending = "SELECT count(*) FROM agent_enrollments WHERE status = 'pending_registered'"
        wait_for(lambda: sql(compose, pending) == str(size))
        ids = [operator(harness, 'approve', hostname=host, fingerprint=fp)['agent_id']
               for _, host, fp in fleet]
        expected = initial.union(ids)
        require(len(expected) == size + 1)
        wait_for(lambda: _online(client) == expected)
        containers = [container for container, _, _ in fleet]
        require(scrape(client)['connected'] == size + 1)
        agents = []
        for container, agent_id in zip(containers, ids):
            seed = operator(harness, 'seed', agent_id=agent_id)['systemd']
            agents.append((container, seed['entry_id'], seed['sha256']))
        require(len({digest for _, _, digest in agents}) == size)
        require(len({entry for _, entry, _ in agents}) == size)

        def wait_ready(agent):
            wait_for(lambda: _ready(agent))

        list(pool.map(wait_ready, agents))
        leaves = list(pool.map(_leaf, containers))
        require(len(set(leaves)) == size)
        print('Exercise concurrent reads with identical selectors and per-Agent values', flush=True)
        report = {'additional_agents': size, 'before_restart': _burst(pool, agents, count)}
        record('fleet_before_restart', agents=size, **report['before_restart'])
        if seconds:
            report['sustained'] = _sustain(pool, agents, seconds)
            record('fleet_sustained', agents=size, **report['sustained'])
        total = size * (count + 2) + 2 * report.get('sustained', {}).get('reads', 0)
        wait_for(lambda: _drained(compose, total, size), timeout=120 + 2 * count)
        print('Restart the fleet together and verify the original registrations and grants', flush=True)
        list(pool.map(lambda cid: command(['docker', 'stop', cid]), containers))
        wait_for(lambda: _online(client) == initial)
        start = time.monotonic()
        list(pool.map(lambda cid: command(['docker', 'start', cid]), containers))
        wait_for(lambda: _online(client) == expected)
        list(pool.map(wait_ready, agents))
        report['all_ready_seconds'] = round(time.monotonic() - start, 3)
        record('fleet_reconnect', agents=size, seconds=report['all_ready_seconds'])
        require(scrape(client)['connected'] == size + 1)
        require(list(pool.map(_leaf, containers)) == leaves)
        require(sql(compose, 'SELECT count(*) FROM agent_enrollments') == str(size + 1))
        report['after_restart'] = _burst(pool, agents, count)
        record('fleet_after_restart', agents=size, **report['after_restart'])
        total += size * (count + 2)
        wait_for(lambda: _drained(compose, total, size), timeout=120 + 2 * count)
        record('fleet_audit', agents=size, confirmed_reads=total)
    wait_for(lambda: _online(client) == initial)
    return report
