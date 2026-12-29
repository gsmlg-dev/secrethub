"""Fleet qualification regressions. No Docker daemon or live credentials needed."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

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
        def stream(agent, gate, count):
            gate.wait(timeout=2)
            return agent, 3, [0.01 * agent] * count
        with ThreadPoolExecutor(max_workers=2) as pool, patch.object(fleet, '_stream', stream):
            result = fleet._burst(pool, [1, 2], 25)
        self.assertEqual(result, {'reads': 50, 'seconds': 2, 'reads_per_second': 25,
                                  'p50_ms': 10, 'p95_ms': 20, 'p99_ms': 20, 'p100_ms': 20})

    def test_readiness_retries_startup_errors_but_rejects_another_hosts_digest(self):
        with patch.object(fleet, 'credential_for', side_effect=['UNAVAILABLE', 'good', 'wrong']):
            agent = ('fixture', 'id', 'good')
            self.assertFalse(fleet._ready(agent))
            self.assertTrue(fleet._ready(agent))
            with self.assertRaises(CheckFailed):
                fleet._ready(agent)

    def test_rejects_non_fixture_and_unbounded_work_before_any_side_effects(self):
        for settings in [{'COMPOSE_PROJECT_NAME': 'live'}, {'SH_FLEET_AGENTS': '0'},
                         {'SH_FLEET_AGENTS': '9'}, {'SH_FLEET_REQUESTS': '1001'},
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
