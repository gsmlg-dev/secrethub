"""Fleet qualification regressions. No Docker daemon or live credentials needed."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import itertools
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/prelaunch'))
sys.path.insert(0, str(ROOT / 'scripts/deployment'))
import fleet
import recovery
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

    def test_tail_counts_use_unrounded_latency_and_each_streams_percentile(self):
        def stream(agent, gate, stop, started, index, count, seconds, interval):
            gate.wait(timeout=2)
            return started[0] + 2, agent

        samples = [[0.099999] * 20, [0.01] * 18 + [1, 0.1]]
        with ThreadPoolExecutor(max_workers=2) as pool, patch.object(fleet, '_stream', stream):
            result, _ = fleet._workload(pool, samples, 20, diagnostics=True)
        self.assertEqual(result['slow_reads_100ms'], 2)
        self.assertEqual(result['slow_reads_1000ms'], 1)
        self.assertEqual(result['slow_streams_100ms'], 1)
        self.assertEqual(result['stream_max_p95_ms'], 100)
        self.assertEqual(result['p99_ms'], 1000)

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

    def test_restore_checks_each_original_host_even_when_grand_total_matches(self):
        report = {'additional_agents': 2, 'expected_reads': (24, 25)}
        with patch.object(fleet, 'sql', return_value='fleet-agent-1|25\nfleet-agent-0|24'):
            self.assertEqual(fleet.verify_restored(None, report), 49)
        for restored in ('fleet-agent-1|24\nfleet-agent-0|25', 'fleet-agent-1|49',
                         'fleet-agent-1|25\nfleet-agent-2|24', 'fleet-agent-1|25\nfleet-agent-0|23'):
            with patch.object(fleet, 'sql', return_value=restored), self.assertRaises(CheckFailed):
                fleet.verify_restored(None, report)

    def test_restore_rejects_mismatch_before_starting_core_or_serving_reads(self):
        project = 'secrethub-prelaunch-' + 'a' * 12
        compose = Mock()
        record, verify, read = Mock(), Mock(), Mock()

        def archive(root, _project, _image, restore=False):
            if restore:
                (root / 'backup/latest-restore.json').write_text('{"status":"database_restored"}')

        def reject_fleet():
            self.assertEqual(os.environ['COMPOSE_PROJECT_NAME'], project + '-restored')
            compose.assert_called_with('up', '--no-build', '-d', '--wait', 'postgres')
            raise CheckFailed()

        check_fleet = Mock(side_effect=reject_fleet)
        with tempfile.TemporaryDirectory() as folder, \
                patch.dict(os.environ, {'COMPOSE_PROJECT_NAME': project}, clear=True), \
                patch.multiple(recovery, command=Mock(return_value='image'), identity=Mock(),
                               sql=Mock(return_value='primary\na\nb'), damaged_identity=Mock(),
                               archive=archive, observe=Mock(return_value={'audit_head': 'anchor'}),
                               record=record, verify=verify, issue_read=read):
            root = Path(folder)
            with self.assertRaises(CheckFailed):
                recovery.recover(root, compose, None, None, None, None, None, 'primary', None, check_fleet)
            check_fleet.assert_called_once_with()
            self.assertEqual(os.environ['COMPOSE_PROJECT_NAME'], project)
            self.assertEqual([c.args[0] for c in record.call_args_list], ['backup'])
            verify.assert_not_called()
            read.assert_not_called()

    def _exercise(self, repeats='0'):
        size = 32
        env = {'COMPOSE_PROJECT_NAME': 'secrethub-prelaunch-' + 'a' * 12,
               'SH_FLEET_AGENTS': str(size), 'SH_FLEET_REQUESTS': '10', 'SH_FLEET_SECONDS': '2',
               'SH_FLEET_REPEATS': repeats}
        online = {'primary'} | set(range(size))
        states = [{'primary'}, online, {'primary'}, online]
        if repeats == '3':
            states.append(online)
        states.append({'primary'})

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
                _online=Mock(side_effect=states),
                _leaf=lambda container: container, _ready=lambda agent: True,
                command=Mock(), sql=Mock(side_effect=['8'] * 4 + ['33']),
                time=Mock(monotonic=itertools.count(step=2).__next__),
                _stream=stream, scrape=lambda client: {'connected': size + 1},
                _drained=lambda compose, expected: not drains.append(expected.copy())))
            ctx.enter_context(patch.object(fleet.qualification, 'profile', create=True))
            finish = ctx.enter_context(patch.object(fleet.qualification, 'finish_profile', create=True))
            sample = ctx.enter_context(patch.object(fleet.qualification, 'agent_profile', create=True))
            ctx.enter_context(patch.object(fleet.qualification, 'fleet_resources'))
            report = ctx.enter_context(patch.object(fleet, 'record'))
            result = fleet.exercise(None, None, wait, None, operator, None)
        return result, drains, finish, sample, report

    def test_full_synthetic_fleet_tracks_each_phase_and_reconciles_warmups(self):
        result, drains, finish, sample, report = self._exercise()
        self.assertEqual(drains, [[12] * 32, [15, 14] * 16, [27, 26] * 16])
        self.assertEqual(result['expected_reads'], tuple(drains[-1]))
        steady = result['sustained']
        self.assertEqual((steady['scheduled_reads'], steady['reads'], steady['missed_reads']), (64, 48, 16))
        self.assertEqual(steady['reads_per_second'], 24)
        self.assertEqual([c.args[-1] for c in finish.call_args_list], ['burst', 'paced', 'restarted'])
        self.assertEqual([c.args for c in sample.call_args_list], [(0, 'initial'), (0, 'restarted')])
        report.assert_called_with('fleet_audit', agents=32, confirmed_reads=848)

    def test_three_interleaved_rounds_rotate_active_hosts_and_check_all_drain_counts(self):
        result, drains, finish, _, report = self._exercise('3')
        report.assert_any_call('fleet_audit', agents=32, confirmed_reads=848)
        expected = [27, 26] * 16
        labels = []
        for number, sizes in enumerate(((8, 16, 32), (16, 32, 8), (32, 8, 16)), 1):
            for size in sizes:
                for kind in ('burst', 'paced'):
                    key = f'repeat_{number}_{size}_{kind}'
                    for i in range(size):
                        reads = 512 // size if kind == 'burst' else 2 - i % 2
                        expected[(8 * (number - 1) + i) % 32] += reads + 1
                    self.assertEqual(drains[3 + len(labels)], expected)
                    self.assertEqual(result[key]['cumulative_confirmed_reads'], sum(expected))
                    self.assertEqual(result[key]['slow_streams_100ms'], size)
                    self.assertEqual(result[key]['max_stream_reads'], 512 // size if kind == 'burst' else 2)
                    labels.append(key)
        self.assertEqual([c.args[-1] for c in finish.call_args_list][3:], labels)
        self.assertEqual(result['expected_reads'], tuple(expected))
        self.assertEqual([c.args[0] for c in report.call_args_list if c.args[0].startswith('fleet_repeat_')],
                         ['fleet_' + label for label in labels] + ['fleet_repeat_audit'])
        report.assert_called_with('fleet_repeat_audit', agents=32, rounds=3, measured_reads=4860,
                                  warmup_reads=336, scheduled_reads=336, missed_reads=84,
                                  confirmed_reads=5196, cumulative_confirmed_reads=6044,
                                  paced_seconds=2, interval_ms=1000)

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
                         {'SH_FLEET_REPEATS': '2'}, {'SH_FLEET_REPEATS': '3', 'SH_FLEET_SECONDS': '15'},
                         {'SH_FLEET_REPEATS': '3', 'SH_FLEET_AGENTS': '32'},
                         {'SH_FLEET_REPEATS': '3', 'SH_FLEET_AGENTS': '32', 'SH_FLEET_SECONDS': '1801'},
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
