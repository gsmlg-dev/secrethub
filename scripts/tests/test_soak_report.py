"""Test the report validator. The generated records are synthetic, not elapsed tests."""
from pathlib import Path
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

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

    def _rotating_run(self):
        rows = self.rows.copy()
        for index in (5, 6, 7, 8):
            rows[index] = dict(rows[index], agents=32)
        rows[5]['reads'] = rows[7]['reads'] = 512
        rows[8]['confirmed_reads'] = 1664
        rows[10] = dict(rows[10], fleet_agents=32, fleet_confirmed_reads=9119)
        rows[11] = dict(rows[11], identities=33)
        rows.insert(6, dict(event='fleet_sustained', agents=32, seconds=15, interval_ms=1000,
                            scheduled_reads=480, missed_reads=0, reads=480))
        repeats = []
        cumulative = 1664
        for n, sizes in enumerate(((8, 16, 32), (16, 32, 8), (32, 8, 16)), 1):
            for size in sizes:
                for phase in ('burst', 'paced'):
                    name = f'repeat_{n}_{size}_{phase}'
                    paced = phase == 'paced'
                    reads = 15 * size - 1 if paced else 512
                    cumulative += reads + size
                    repeats.append(dict(event='core_' + name, read_count=reads + size,
                                        query_count=1000, access_lock_count=reads + size))
                    row = dict(event='fleet_' + name, agents=size, reads=reads, seconds=15,
                               drain_seconds=2, reads_per_second=round(reads / 15, 2),
                               min_stream_reads=14 if paced else 512 // size,
                               max_stream_reads=15 if paced else 512 // size,
                               p50_ms=10, p95_ms=50, p99_ms=150, p100_ms=1200,
                               slow_reads_100ms=3, slow_reads_1000ms=1, slow_streams_100ms=2,
                               stream_max_p95_ms=100, cumulative_confirmed_reads=cumulative)
                    if paced:
                        row.update(interval_ms=1000, scheduled_reads=15 * size, missed_reads=1)
                    repeats.append(row)
        repeats.append(dict(event='fleet_repeat_audit', agents=32, rounds=3, interval_ms=1000,
                            paced_seconds=15, scheduled_reads=2520, missed_reads=9, measured_reads=7119,
                            warmup_reads=336, confirmed_reads=7455, cumulative_confirmed_reads=9119))
        return rows[:10] + repeats + rows[10:]

    def test_new_reports_require_fleet_counts_before_the_first_restored_read(self):
        with patch.dict(os.environ, {'SH_FLEET_REPEATS': '0'}):
            with self.assertRaises(ValueError):
                self.validate(self.rows)
            self.rows[10].update(fleet_agents=2, fleet_confirmed_reads=136)
            self.assertEqual(self.validate(self.rows), 200)
            self.rows[10]['fleet_agents'] = 1
            with self.assertRaises(ValueError):
                self.validate(self.rows)
        rows = self._rotating_run()
        restored = next(row for row in rows if row['event'] == 'database_restored')
        restored['fleet_confirmed_reads'] = 1664  # base only, omitting the repeats
        with self.assertRaises(ValueError):
            self.validate(rows)

    def test_repeat_evidence_is_complete_ordered_and_independently_checkable(self):
        rows = self._rotating_run()
        self.assertEqual(self.validate(rows), 200)
        with patch.dict(os.environ, {'SH_FLEET_REPEATS': '3'}):
            self.assertEqual(self.validate(rows), 200)
            with self.assertRaises(ValueError):
                self.validate(self.rows)
        for invalid in (rows[:10] + rows[11:], rows[:10] + rows[10:12] + rows[10:],
                        rows[:10] + rows[12:14] + rows[10:12] + rows[14:], rows[:46] + rows[47:]):
            with self.assertRaises(ValueError):
                self.validate(invalid)

    def test_repeat_evidence_rejects_inconsistent_profiles_tails_drains_and_summary(self):
        for index, change in [(10, {'read_count': 512}), (11, {'min_stream_reads': 63}),
                              (11, {'p99_ms': 1500}), (11, {'slow_streams_100ms': 8}),
                              (13, {'missed_reads': 0}), (13, {'interval_ms': 500}),
                              (13, {'cumulative_confirmed_reads': 2300}), (46, {'warmup_reads': 335}),
                              (46, {'scheduled_reads': 2521}), (46, {'cumulative_confirmed_reads': 9118})]:
            rows = self._rotating_run()
            rows[index].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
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
