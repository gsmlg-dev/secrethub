"""Only aggregate observations from the disposable Compose qualification."""
import json
import os
from pathlib import Path
import re
import time

from acceptance import command, require
from issue_runtime import management


def record(event, **numbers):
    # Keep one bounded record per interval. Never serialize HTTP, SQL, client
    # responses, environment or exceptions into build logs or artifacts.
    require(re.fullmatch(r'[a-z_]+', event))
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
