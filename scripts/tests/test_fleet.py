"""Fleet qualification regressions. No Docker daemon or live credentials needed."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/prelaunch'))
sys.path.insert(0, str(ROOT / 'scripts/deployment'))
import fleet
from acceptance import CheckFailed


class FleetTest(unittest.TestCase):
    def test_mismatched_identity_or_value_rejects_entire_burst(self):
        digest = hashlib.sha256(b'alpha').hexdigest()
        for identifier, value in [('other', 'alpha'), ('host', 'other')]:
            with self.subTest(identifier=identifier), self.assertRaises(CheckFailed):
                fleet._read(Responder(self, identifier, value), 'host', digest)

    def test_async_request_ids_and_digests_must_match(self):
        digest = hashlib.sha256(b'alpha').hexdigest()
        self.assertGreaterEqual(fleet._read(Responder(self, 'host', 'alpha'), 'host', digest), 0)
        for mode in ['wrong_id', 'partial', 'denied']:
            with self.subTest(mode=mode), self.assertRaises(CheckFailed):
                fleet._read(Responder(self, 'host', 'alpha', mode), 'host', digest)

    def test_concurrent_burst_counts_completed_requests_and_shared_wall_time(self):
        def stream(agent, gate, stop, started, index, count, seconds, interval):
            gate.wait(timeout=2)
            return started[0] + agent, [0.01 * agent] * count

        with ThreadPoolExecutor(max_workers=2) as pool, patch.object(fleet, '_stream', stream):
            result, completed = fleet._workload(pool, [1, 2], 25)
        self.assertEqual(completed, [25, 25])
        self.assertEqual(result, {'reads': 50, 'seconds': 2, 'reads_per_second': 25,
                                  'p50_ms': 10, 'p95_ms': 20, 'p99_ms': 20, 'p100_ms': 20})

    def test_paced_reads_stagger_agents_skip_missed_slots_and_use_one_connection(self):
        clock = [0.0]
        arrivals = []

        def wait(seconds):
            clock[0] += seconds
            return False

        def read():
            arrivals.append(clock[0])
            clock[0] += 2.1 if len(arrivals) == 1 else 0.1
            return 0.1

        stop = Mock(wait=wait)
        with patch.object(fleet.time, 'monotonic', lambda: clock[0]):
            samples = fleet._paced(read, stop, 0, 4, 1000, 1, 2)
        self.assertEqual(len(samples), 3)
        self.assertEqual(arrivals, [0.5, 2.6, 3.5])

        with patch.object(fleet.subprocess, 'Popen') as popen, \
                patch.object(fleet, '_read', return_value=0.005) as observe:
            gate = fleet.threading.Barrier(1)
            clock[0] = 0.0
            with patch.object(fleet.time, 'monotonic', lambda: clock[0]):
                _, samples = fleet._stream(('host', 'entry', 'digest'), gate, stop, [0.0], 0, 10, 4, 1000)
        self.assertEqual(popen.call_count, 1)
        self.assertEqual(observe.call_count, 5)
        self.assertEqual(len(samples), 4)

    def test_abort_on_failed_warmup_stops_peers(self):
        observed = []

        def stream(agent, gate, stop, started, *args):
            if agent == 1:
                raise CheckFailed()
            observed.append(stop.wait(1))
            return 1, []

        with ThreadPoolExecutor(max_workers=2) as pool, patch.object(fleet, '_stream', stream):
            with self.assertRaises(CheckFailed):
                fleet._workload(pool, [1, 2], 123)
        self.assertEqual(observed, [True])

    def test_drain_compares_successful_reads_per_agent(self):
        with patch.object(fleet, 'sql', return_value='fleet-agent-1|25\nfleet-agent-0|23'):
            self.assertTrue(fleet._drained(None, [23, 25]))
            self.assertFalse(fleet._drained(None, [24, 24]))
            self.assertFalse(fleet._drained(None, [48]))

    def test_full_synthetic_fleet_tracks_each_phase_and_reconciles_warmups(self):
        size = 32
        env = {'COMPOSE_PROJECT_NAME': 'secrethub-prelaunch-' + 'a' * 12,
               'SH_FLEET_AGENTS': str(size), 'SH_FLEET_REQUESTS': '10', 'SH_FLEET_SECONDS': '2'}
        online = {'primary'} | set(range(size))

        def wait(check, **kwargs):
            self.assertTrue(check())

        def operator(harness, action, **opts):
            if action == 'approve':
                return {'agent_id': opts['fingerprint']}
            i = opts['agent_id']
            return {'systemd': {'entry_id': i, 'sha256': i}}

        def stream(agent, gate, stop, started, index, count, seconds, interval):
            gate.wait(timeout=5)
            n = (2 - index % 2) if seconds else count
            return started[0] + 2, [0.1] * n

        drains = []
        with ExitStack() as ctx:
            ctx.enter_context(patch.dict(os.environ, env, clear=True))
            ctx.enter_context(patch.multiple(
                fleet, _launch=lambda root, project, i, cleanup: (i, str(i), i),
                _online=Mock(side_effect=[{'primary'}, online, {'primary'}, online, {'primary'}]),
                _leaf=lambda container: container, _ready=lambda agent: True,
                command=Mock(), sql=Mock(side_effect=['8'] * 4 + ['33']),
                _stream=stream, scrape=lambda client: {'connected': size + 1},
                _drained=lambda compose, expected: not drains.append(expected.copy())))
            ctx.enter_context(patch.object(fleet.qualification, 'profile', create=True))
            finish = ctx.enter_context(patch.object(fleet.qualification, 'finish_profile', create=True))
            sample = ctx.enter_context(patch.object(fleet.qualification, 'agent_profile', create=True))
            ctx.enter_context(patch.object(fleet.qualification, 'fleet_resources'))
            report = ctx.enter_context(patch.object(fleet, 'record'))
            result = fleet.exercise(None, None, wait, None, operator, None)
        self.assertEqual(drains, [[12] * size, [15, 14] * 16, [27, 26] * 16])
        steady = result['sustained']
        self.assertEqual((steady['scheduled_reads'], steady['reads'], steady['missed_reads']), (64, 48, 16))
        self.assertEqual(steady['reads_per_second'], 24)
        self.assertEqual([c.args[-1] for c in finish.call_args_list], ['burst', 'paced', 'restarted'])
        self.assertEqual([c.args for c in sample.call_args_list], [(0, 'initial'), (0, 'restarted')])
        report.assert_called_with('fleet_audit', agents=size, confirmed_reads=848)

    def test_readiness_retries_startup_errors_but_rejects_another_hosts_digest(self):
        with patch.object(fleet, 'credential_for', side_effect=['UNAVAILABLE', 'good', 'wrong']):
            agent = ('fixture', 'id', 'good')
            self.assertFalse(fleet._ready(agent))
            self.assertTrue(fleet._ready(agent))
            with self.assertRaises(CheckFailed):
                fleet._ready(agent)

    def test_rejects_non_fixture_and_unbounded_work_before_any_side_effects(self):
        for settings in [{'COMPOSE_PROJECT_NAME': 'live'}, {'SH_FLEET_AGENTS': '0'},
                         {'SH_FLEET_AGENTS': '33'}, {'SH_FLEET_REQUESTS': '1001'},
                         {'SH_FLEET_INTERVAL_MS': '0'}, {'SH_FLEET_INTERVAL_MS': '10001'},
                         {'SH_FLEET_SECONDS': '259200', 'SH_FLEET_INTERVAL_MS': '100'},
                         {'SH_FLEET_SECONDS': '259201'}]:
            env = {'COMPOSE_PROJECT_NAME': 'secrethub-prelaunch-' + 'a' * 12, **settings}
            with patch.dict(os.environ, env, clear=True), self.assertRaises(CheckFailed):
                fleet.exercise(None, None, None, None, None, None)


class Responder:
    """A one-response pipe correlating the generated UDS request."""
    def __init__(self, case, entry_id, value, mode='success'):
        self.case = case
        self.stdin = self
        self.entry_id, self.value, self.mode = entry_id, value, mode

    def write(self, payload):
        request = json.loads(payload)
        frame = json.dumps({'request_id': request['request_id'] if self.mode != 'wrong_id' else 'old',
                            'status': 'error' if self.mode == 'denied' else 'ok',
                            'data': {'value': self.value, 'entry_id': self.entry_id,
                                     'source_kind': 'reference'}}).encode()
        rd, wr = os.pipe()
        self.stdout = os.fdopen(rd, 'rb')
        self.case.addCleanup(self.stdout.close)
        with os.fdopen(wr, 'wb') as writer:
            writer.write(frame if self.mode == 'partial' else frame + b'\n')

    def flush(self):
        pass
