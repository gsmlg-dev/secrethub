"""Test the report validator. The generated records are synthetic, not elapsed tests."""
from pathlib import Path
import json
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'qualification'))
from check_soak import check


class ReportTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'measurements.jsonl'
        self.rows = [
            dict(event='postgres_recovery', seconds=5), dict(event='core_recovery', seconds=9),
            dict(event='soak_start', timestamp=1, requested_seconds=600),
            dict(event='soak_sample', seconds=300, reads=100, restarts=1,
                 processes=12, ports=8, tables=24, memory_bytes=20, ets_bytes=12,
                 connected=1, ready=1, registry=1, management=1, timestamp=301,
                 core_rss_kib=21000, agent_rss_kib=12000, core_threads=30,
                 agent_threads=20, core_fds=60, agent_fds=27),
            dict(event='soak_complete', seconds=600, timestamp=601, samples=2, reads=200, restarts=2),
            dict(event='fleet_before_restart', agents=2, reads=64),
            dict(event='fleet_reconnect', agents=2, seconds=4),
            dict(event='fleet_after_restart', agents=2, reads=64),
            dict(event='fleet_audit', agents=2, confirmed_reads=136),
            dict(event='backup', seconds=3),
            dict(event='database_restored', checked_anchors=14, seconds=10),
            dict(event='restore_first_read', identities=3, seconds=27),
            dict(event='restore_verified', seconds=36),
            dict(event='deployment_complete', passed=1),
        ]

    def validate(self, rows):
        self.path.write_text(''.join(json.dumps(row) + '\n' for row in rows))
        return check(self.path, 600)

    def test_full_run_and_unfinished_or_concatenated_reports(self):
        self.assertEqual(self.validate(self.rows), 200)
        for rows in [self.rows[:-1], self.rows + self.rows, self.rows[:3] + self.rows[4:]]:
            with self.assertRaises(ValueError):
                self.validate(rows)

    def test_require_both_transitions_when_baseline_was_built(self):
        self.validate(self.rows)
        with self.assertRaises(ValueError):
            check(self.path, 600, rollback=True)
        steps = [dict(event='rollback', seconds=13), dict(event='upgrade', seconds=15)]
        self.validate(self.rows[:2] + steps + self.rows[2:])
        self.assertEqual(check(self.path, 600, rollback=True), 200)

    def test_paced_run_tracks_skipped_slots_without_double_counting_warmups(self):
        rows = self.rows.copy()
        rows[8] = dict(rows[8], confirmed_reads=156)
        rows.insert(6, dict(event='fleet_sustained', agents=2, seconds=10,
                            scheduled_reads=20, missed_reads=2, reads=18))
        self.assertEqual(self.validate(rows), 200)
        rows[6]['missed_reads'] = 0
        with self.assertRaises(ValueError):
            self.validate(rows)

    def test_wall_clock_pauses_counts_and_unavailable_readiness(self):
        for pos, change in [(2, {'requested_seconds': 90}), (3, {'seconds': 370}),
                            (3, {'ready': 0}), (3, {'reads': 201}), (3, {'processes': float('nan')}),
                            (4, {'timestamp': 400}), (4, {'restarts': 0}), (4, {'samples': 8}),
                            (3, {'agent_fds': 0}), (3, {'timestamp': 390}),
                            (8, {'confirmed_reads': 128}), (10, {'checked_anchors': 0}),
                            (11, {'identities': 1}), (12, {'seconds': 18})]:
            rows = self.rows.copy()
            rows[pos] = {**rows[pos], **change}
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.validate(rows)
