"""Exercise distinct disposable Agent releases against the Compose fixture's Core."""
from array import array
from concurrent.futures import ThreadPoolExecutor, as_completed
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

import qualification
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
        # A fixed, small scheduler topology keeps 32 VMs independent of the
        # host CPU count. Limit only the extra synthetic Agent containers.
        '--pids-limit', '128', '--memory', '512m',
        '-e', 'ERL_FLAGS=+S 2:2 +SDcpu 1 +SDio 2 +sbwt none +sbwtdcpu none +sbwtdio none',
        '-e', 'SECRET_HUB_AGENT_CREDENTIAL_TIMINGS=1',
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


def _scheduled(seconds, interval_ms, size):
    return (seconds * 1000 * size + interval_ms - 1) // interval_ms


def _paced(read, stop, start, seconds, interval_ms, index, size):
    # Spread one read per worker per period across the same monotonic clock.
    # An overrun skips missed slots instead of introducing a catch-up burst.
    period = interval_ms / 1000
    deadline = start + seconds
    samples = array('d')
    for slot in range(index, _scheduled(seconds, interval_ms, size), size):
        when = start + slot * period / size
        if stop.wait(max(0, when - time.monotonic())):
            break
        if time.monotonic() >= min(deadline, when + period):
            continue
        samples.append(read())
    return samples


def _stream(agent, barrier, stop, started, index, count, seconds, interval_ms):
    container, entry_id, digest = agent
    args = ['docker', 'exec', '-i', container, 'socat', '-T90', '-', 'UNIX-CONNECT:' + SOCKET]
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as pipe:
        try:
            def read():
                return _read(pipe, entry_id, digest)

            read()  # exactly one unmeasured transport warmup per phase
            barrier.wait(timeout=60)
            if seconds:
                samples = _paced(read, stop, started[0], seconds, interval_ms, index, barrier.parties)
            else:
                samples = array('d')
                for _ in range(count):
                    if stop.is_set():
                        break
                    samples.append(read())
            require(samples)
            return time.monotonic(), samples
        finally:
            if pipe.poll() is None:
                pipe.stdin.close()
                try:
                    pipe.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pipe.kill()


def _percentile_ms(times, p):
    return round(1000 * times[math.ceil(p * len(times) / 100) - 1], 2)


def _workload(pool, agents, count, seconds=0, interval_ms=1000, diagnostics=False):
    size = len(agents)
    started = []
    barrier = threading.Barrier(size, action=lambda: started.append(time.monotonic()))
    stop = threading.Event()

    tasks = []
    try:
        for index, agent in enumerate(agents):
            tasks.append(pool.submit(_stream, agent, barrier, stop, started, index, count,
                                     seconds, interval_ms))
        for task in as_completed(tasks):
            task.result()  # propagate the first failure without waiting for the slowest stream
    except BaseException:
        stop.set()
        barrier.abort()
        raise
    results = [task.result() for task in tasks]  # restore enrollment order for per-Agent counts
    if seconds:
        stop.wait(max(0, started[0] + seconds - time.monotonic()))
    duration = max(seconds, max(end for end, _ in results) - started[0])
    completed = [len(samples) for _, samples in results]
    times = sorted(elapsed for _, samples in results for elapsed in samples)
    require(duration > 0 and min(completed) > 0)
    metrics = {'reads': len(times), 'seconds': round(duration, 3),
               'reads_per_second': round(len(times) / duration, 2),
               **{f'p{p}_ms': _percentile_ms(times, p) for p in (50, 95, 99, 100)}}
    if diagnostics:
        # Count slow reads before rounding. Compare streams without emitting any
        # host identifier or losing the slowest participant in a pooled percentile.
        metrics.update(slow_reads_100ms=sum(t >= 0.1 for t in times),
                       slow_reads_1000ms=sum(t >= 1 for t in times),
                       slow_streams_100ms=sum(max(s) >= 0.1 for _, s in results),
                       stream_max_p95_ms=max(_percentile_ms(sorted(s), 95) for _, s in results),
                       min_stream_reads=min(completed), max_stream_reads=max(completed))
    if seconds:
        scheduled = _scheduled(seconds, interval_ms, size)
        require(scheduled >= len(times))
        metrics.update(interval_ms=interval_ms, scheduled_reads=scheduled,
                       missed_reads=scheduled - len(times))
    else:
        require(completed == [count] * size)
    return metrics, completed


def _drained(compose, expected):
    # Compare per-Agent counts, so one host cannot silently make up for lost
    # audit deliveries on another. Only this fixture creates fleet-agent-N.
    query = """
        SELECT a.hostname, count(*)
        FROM access_audit_requests r JOIN agents a ON a.agent_id = r.agent_id
        WHERE a.hostname LIKE 'fleet-agent-%' AND r.operation = 'credential_read'
          AND r.core_outcome = 'success' AND r.delivery_outcome = 'success'
          AND NOT r.incomplete AND NOT r.contradictory
        GROUP BY a.hostname
    """
    return sorted(sql(compose, query).splitlines()) == sorted(
        f'fleet-agent-{i}|{n}' for i, n in enumerate(expected))


def verify_restored(compose, report):
    # Use the pre-backup counts in enrollment order, never counts derived from
    # the replacement database itself. No writers are live at this point.
    expected = report['expected_reads']
    require(len(expected) == report['additional_agents'] and _drained(compose, expected))
    return sum(expected)


def _repeat(measure, expected_reads, seconds, interval_ms):
    # Leave every Agent online. Rotate both the order of the three loads and
    # the active identities so each size appears first, second and last once.
    previous = sum(expected_reads)
    measured = warmups = scheduled = missed = 0
    for round_number, sizes in enumerate(((8, 16, 32), (16, 32, 8), (32, 8, 16)), 1):
        offset = 8 * (round_number - 1)
        for size in sizes:
            indices = [(offset + i) % 32 for i in range(size)]
            for kind, duration in [('burst', 0), ('paced', seconds)]:
                key = f'repeat_{round_number}_{size}_{kind}'
                result = measure(key, key, duration, indices)
                measured += result['reads']
                warmups += size
                if duration:
                    scheduled += result['scheduled_reads']
                    missed += result['missed_reads']
    confirmed = sum(expected_reads) - previous
    require(confirmed == measured + warmups)
    record('fleet_repeat_audit', agents=32, rounds=3, paced_seconds=seconds, interval_ms=interval_ms,
           measured_reads=measured, warmup_reads=warmups, scheduled_reads=scheduled, missed_reads=missed,
           confirmed_reads=confirmed, cumulative_confirmed_reads=sum(expected_reads))


def exercise(root, compose, wait_for, harness, operator, client):
    """Enroll, load and restart additional Agents, leaving the primary online."""
    project = os.environ['COMPOSE_PROJECT_NAME']
    require(re.fullmatch('secrethub-prelaunch-[0-9a-f]{12}', project))
    size = int(os.getenv('SH_FLEET_AGENTS', '2'))
    count = int(os.getenv('SH_FLEET_REQUESTS', '32'))
    seconds = int(os.getenv('SH_FLEET_SECONDS', '0'))
    repeats = os.getenv('SH_FLEET_REPEATS', '0')
    interval_ms = int(os.getenv('SH_FLEET_INTERVAL_MS', '1000' if seconds <= 3600 else '10000'))
    require(2 <= size <= 32 and 1 <= count <= 1000 and 0 <= seconds <= 259200)
    require(100 <= interval_ms <= 10000)
    require(repeats == '0' or (repeats == '3' and size == 32 and 1 <= seconds <= 1800))
    # Bound exact percentile storage to 32,768 doubles per Agent.
    require(not seconds or interval_ms <= seconds * 1000 <= 32768 * interval_ms)
    print(f'Enroll {size} additional Agents with independent identities and grants', flush=True)
    initial = _online(client)
    require(len(initial) == 1)
    with ExitStack() as cleanup, ThreadPoolExecutor(max_workers=size) as pool:
        # Keep approval wait below the Agent enrollment deadline for larger fleets.
        fleet, ids = [], []
        pending = "SELECT count(*) FROM agent_enrollments WHERE status = 'pending_registered'"
        for first in range(0, size, 8):
            group = [_launch(root, project, i, cleanup) for i in range(first, min(first + 8, size))]
            fleet.extend(group)
            wait_for(lambda: sql(compose, pending) == str(len(group)))
            ids.extend(operator(harness, 'approve', hostname=host, fingerprint=fp)['agent_id']
                       for _, host, fp in group)
        require(len({fingerprint for _, _, fingerprint in fleet}) == size)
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
        report = {'additional_agents': size}
        expected_reads = [1] * size  # one successful readiness read per Agent

        def measure(key, phase, duration=0, indices=None):
            repeating = indices is not None
            if not repeating:
                indices = range(size)
            participants = [agents[i] for i in indices]
            per_agent = 512 // len(indices) if repeating else count
            before = qualification.profile(compose)
            metrics, completed = _workload(pool, participants, per_agent, duration, interval_ms,
                                           diagnostics=repeating)
            qualification.finish_profile(compose, before, phase)
            for index, reads in zip(indices, completed, strict=True):
                expected_reads[index] += reads + 1  # per-connection warmup
            drain_start = time.monotonic()
            # Verify cumulative per-host totals, including idle participants.
            timeout = 120 + 2 * per_agent + 5 * size
            wait_for(lambda: _drained(compose, expected_reads), timeout=timeout)
            metrics['drain_seconds'] = round(time.monotonic() - drain_start, 3)
            if repeating:
                metrics['cumulative_confirmed_reads'] = sum(expected_reads)
            report[key] = metrics
            record('fleet_' + key, agents=len(indices), **metrics)
            return metrics

        measure('before_restart', 'burst')
        if seconds:
            measure('sustained', 'paced', seconds)
        qualification.agent_profile(containers[0], 'initial')
        qualification.fleet_resources(compose, containers)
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
        expected_reads = [reads + 1 for reads in expected_reads]  # post-restart readiness
        measure('after_restart', 'restarted')
        qualification.agent_profile(containers[0], 'restarted')
        record('fleet_audit', agents=size, confirmed_reads=sum(expected_reads))
        if repeats == '3':
            _repeat(measure, expected_reads, seconds, interval_ms)
            require(_online(client) == expected)
        report['expected_reads'] = tuple(expected_reads)
    wait_for(lambda: _online(client) == initial)
    return report
