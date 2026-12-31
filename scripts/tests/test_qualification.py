"""Contract tests for safe qualification measurements."""
import contextlib
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/deployment'), str(ROOT / 'scripts/prelaunch')]
from acceptance import CheckFailed
import qualification


class QualificationTest(unittest.TestCase):
    def test_report_never_accepts_arbitrary_strings(self):
        with tempfile.TemporaryDirectory() as temp:
            report = Path(temp) / 'counts.jsonl'
            with patch.dict(os.environ, SH_QUALIFICATION_REPORT=str(report)), \
                    contextlib.redirect_stdout(io.StringIO()) as log:
                with self.assertRaises(CheckFailed):
                    qualification.record('bad', agent='sensitive')
                with self.assertRaises(ValueError):
                    qualification.record('bad', seconds=float('inf'))
                qualification.record('soak_sample', reads=12)
            self.assertEqual(report.read_text(), log.getvalue())
            self.assertEqual(json.loads(report.read_text())['reads'], 12)
            self.assertNotIn('sensitive', report.read_text())

    def test_repeat_record_names_are_bounded(self):
        with patch.dict(os.environ, SH_QUALIFICATION_REPORT=''), contextlib.redirect_stdout(io.StringIO()):
            for event in ['core_repeat_1_8_burst', 'fleet_repeat_3_32_paced']:
                qualification.record(event, reads=8)
            for event in ['core_repeat_1_1_burst', 'fleet_repeat_4_8_paced', 'foo_72']:
                with self.assertRaises(CheckFailed):
                    qualification.record(event, reads=8)

    def test_metrics_exclude_unrecognized_labels_and_require_live_agents(self):
        samples = ['beam_processes', 'beam_ports', 'beam_ets_tables', 'beam_memory_bytes{kind="ets"}',
                   'beam_memory_bytes{kind="total"}', 'agents_connected', 'agent_registry_available',
                   'database_size_bytes', 'readiness{service="management"}', 'readiness{service="secrets"}',
                   'unrecognized{agent="sensitive"}']
        body = ''.join(f'secrethub_{key} 1\n' for key in samples)
        for kind in ('runtime_server', 'agent'):
            body += f'secrethub_certificate_expiry_timestamp_seconds{{kind="{kind}"}} 4102444800\n'
        client = Mock()
        headers = {'content-type': 'text/plain; version=0.0.4'}
        client.request.return_value = 200, headers, body.encode()
        values = qualification.scrape(client)
        self.assertEqual(values['connected'], 1)
        self.assertNotIn('sensitive', repr(values))
        client.request.return_value = 200, headers, body.replace('agents_connected 1', 'agents_connected 0').encode()
        with self.assertRaises(CheckFailed):
            qualification.scrape(client)

    def test_dashboard_and_alerts_only_reference_implemented_series(self):
        monitoring = ROOT / 'infrastructure/monitoring'
        dashboard = json.loads((monitoring / 'grafana.json').read_text())
        source = (ROOT / 'apps/secrethub_web/lib/secret_hub/web/prometheus.ex').read_text()
        exporter = (ROOT / 'scripts/database-backup.py').read_text()
        expressions = [q['expr'] for panel in dashboard['panels'] for q in panel['targets']]
        self.assertGreaterEqual(len(expressions), 12)
        for expr in expressions + [(monitoring / 'alerts.yml').read_text()]:
            for metric in re.findall(r'\bsecrethub_([a-z_]+)', expr):
                if metric.startswith('backup_'):
                    self.assertIn(metric[7:], exporter)
                else:
                    self.assertIn(':' + metric, source)

    def test_profile_is_fixed_and_checks_each_signed_read(self):
        client = Mock()
        body = ''.join(f'secrethub_credential_{metric}_total{{stage="{stage}"}} 10\n'
                       for metric in qualification.TIMING_NAMES for stage in qualification.CORE_STAGES)
        client.request.return_value = 200, {}, (body + 'secrethub_credential_calls_total{stage="hidden"} 5\n').encode()
        with patch.dict(os.environ, SECRETHUB_COMPOSE_DIR='/tmp/disposable'), \
                patch.object(qualification, 'management', return_value=client):
            before = qualification.profile(Mock(return_value="100"))
        self.assertNotIn('hidden_count', before)
        after = {k: v + 1 for k, v in before.items()}
        after.update(observation_count=12, access_lock_count=11, namespace_lock_count=11,
                     chain_count=12, append_lock_count=12)
        with patch.object(qualification, 'record') as report, \
                patch.object(qualification, 'profile', return_value=after):
            qualification.finish_profile(None, before, 'burst')
            self.assertEqual(report.call_args.kwargs['append_lock_count'], 2)
            after['access_lock_count'] = 12
            with self.assertRaises(CheckFailed):
                qualification.finish_profile(None, before, 'burst')

    def test_unrelated_projects_cannot_trigger_a_binary_transition(self):
        with patch.dict(os.environ, SH_PHASE3_BASELINE='1', COMPOSE_PROJECT_NAME='existing'), \
                self.assertRaises(CheckFailed):
            qualification.transition(*([None] * 9))
