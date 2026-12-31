"""Validate one bounded, uninterrupted sequence of numeric observations."""
import json
import math
import os
from pathlib import Path
import sys


def expect(valid):
    if not valid:
        raise ValueError('Incomplete or inconsistent soak evidence')


def _check_window(core, fleet, size):
    reads = fleet['reads']
    expect(fleet['agents'] == size and reads >= size)
    expect(core['read_count'] == reads + size)  # one connection warmup per participant
    expect(core['query_count'] > 0 and core['access_lock_count'] > 0)
    expect(fleet['seconds'] > 0 and fleet['reads_per_second'] > 0 and fleet['drain_seconds'] >= 0)
    expect(0 <= fleet['p50_ms'] <= fleet['p95_ms'] <= fleet['p99_ms'] <= fleet['p100_ms'])
    expect(0 <= fleet['stream_max_p95_ms'] <= fleet['p100_ms'])
    slow = fleet['slow_reads_100ms']
    streams = fleet['slow_streams_100ms']
    expect(0 <= fleet['slow_reads_1000ms'] <= slow <= reads)
    expect(0 <= streams <= min(slow, size) and slow <= streams * fleet['max_stream_reads'])
    expect(0 < size * fleet['min_stream_reads'] <= reads <= size * fleet['max_stream_reads'])


def _check_repeats(names, by_name, total):
    # The ordinary matrix is still independently verifiable. Reject partial,
    # duplicated or reordered experiments even when checked outside CI.
    events = [name for name in names if name.startswith(('fleet_repeat_', 'core_repeat_'))]
    requested = os.getenv('SH_FLEET_REPEATS')
    expect(requested in (None, '0', '3'))
    if not events:
        expect(requested != '3')
        return
    expect(requested != '0' and by_name['fleet_audit']['agents'] == 32)
    expect('fleet_repeat_audit' in by_name and 'fleet_sustained' in by_name)
    summary = by_name['fleet_repeat_audit']
    seconds, interval = summary['paced_seconds'], summary['interval_ms']
    expect(summary['agents'] == 32 and summary['rounds'] == 3)
    expect(1 <= seconds <= 1800 and 100 <= interval <= min(10000, seconds * 1000))
    expect(int(os.getenv('SH_FLEET_SECONDS', str(seconds))) == seconds)
    expect(int(os.getenv('SH_FLEET_INTERVAL_MS', str(interval))) == interval)
    expect(by_name['fleet_sustained']['interval_ms'] == interval)
    expected = []
    measured = warmups = scheduled = missed = 0
    for number, sizes in enumerate(((8, 16, 32), (16, 32, 8), (32, 8, 16)), 1):
        for size in sizes:
            for kind in ('burst', 'paced'):
                key = f'repeat_{number}_{size}_{kind}'
                core, fleet = 'core_' + key, 'fleet_' + key
                expected.extend([core, fleet])
                expect(core in by_name and fleet in by_name)
                row = by_name[fleet]
                _check_window(by_name[core], row, size)
                if kind == 'burst':
                    expect(row['reads'] == 512)
                    expect(row['min_stream_reads'] == row['max_stream_reads'] == 512 // size)
                else:
                    slots = math.ceil(seconds * 1000 * size / interval)
                    expect(row['seconds'] >= seconds and row['interval_ms'] == interval)
                    expect(row['scheduled_reads'] == slots and row['missed_reads'] >= 0)
                    expect(row['reads'] + row['missed_reads'] == slots)
                    expect(row['max_stream_reads'] <= math.ceil(slots / size))
                    scheduled += slots
                    missed += row['missed_reads']
                measured += row['reads']
                warmups += size
                expect(row['cumulative_confirmed_reads'] == total + measured + warmups)
    expect(events == expected + ['fleet_repeat_audit'])
    expect(names.index('fleet_audit') < names.index(events[0]))
    expect(names.index(events[-1]) < names.index('backup'))
    expect(summary['measured_reads'] == measured and summary['warmup_reads'] == warmups)
    expect(summary['scheduled_reads'] == scheduled and summary['missed_reads'] == missed)
    expect(summary['confirmed_reads'] == measured + warmups)
    expect(summary['cumulative_confirmed_reads'] == total + measured + warmups)


def check(path, seconds, rollback=False):
    expect(60 <= seconds <= 259200 and path.stat().st_size <= 4 * 1024 * 1024)
    rows = [json.loads(line) for line in path.read_text(encoding='ascii').splitlines()]
    expect(len(rows) > 0)
    for row in rows:
        expect(isinstance(row, dict) and isinstance(row.get('event'), str))
        expect(all(type(v) in (int, float) and math.isfinite(v)
                   for k, v in row.items() if k != 'event'))
    names = [r['event'] for r in rows]
    required = ['postgres_recovery', 'core_recovery', 'soak_start', 'soak_complete',
                'fleet_before_restart', 'fleet_reconnect', 'fleet_after_restart', 'fleet_audit',
                'backup', 'database_restored', 'restore_first_read', 'restore_verified',
                'deployment_complete']
    if os.getenv('SH_FLEET_SECONDS', '0') != '0' or 'fleet_sustained' in names:
        pos = required.index('fleet_reconnect')
        required.insert(pos, 'fleet_sustained')
    if rollback:
        required[2:2] = ['rollback', 'upgrade']
    expect([n for n in names if n in required] == required)
    expect(names[-1] == 'deployment_complete' and rows[-1]['passed'] == 1)
    by_name = {r['event']: r for r in rows}
    if rollback:
        expect(by_name['rollback']['seconds'] > 0 and by_name['upgrade']['seconds'] > 0)
    for event in ('postgres_recovery', 'core_recovery', 'fleet_reconnect', 'backup', 'database_restored'):
        expect(by_name[event]['seconds'] > 0)
    expect(by_name['restore_verified']['seconds'] >= by_name['restore_first_read']['seconds']
           >= by_name['database_restored']['seconds'])
    expect(by_name['database_restored']['checked_anchors'] >= 14)
    size = by_name['fleet_reconnect']['agents']
    expect(2 <= size <= 32 and by_name['restore_first_read']['identities'] == size + 1)
    measured = by_name['fleet_before_restart']['reads']
    expect(measured >= size and measured % size == 0)
    expect(by_name['fleet_after_restart']['reads'] == measured)
    for event in ('fleet_before_restart', 'fleet_after_restart', 'fleet_audit'):
        expect(by_name[event]['agents'] == size)
    total = 2 * (measured + 2 * size)
    if 'fleet_sustained' in by_name:
        paced = by_name['fleet_sustained']
        expect(paced['agents'] == size and paced['reads'] >= size and paced['missed_reads'] >= 0)
        expect(paced['reads'] + paced['missed_reads'] == paced['scheduled_reads'])
        expect(paced['seconds'] >= int(os.getenv('SH_FLEET_SECONDS', '0')))
        total += paced['reads'] + size
    expect(by_name['fleet_audit']['confirmed_reads'] == total)
    _check_repeats(names, by_name, total)
    restored = by_name['database_restored']
    # Historical non-repeat reports have no per-Agent restore evidence.
    if ('SH_FLEET_REPEATS' in os.environ or 'fleet_repeat_audit' in by_name
            or 'fleet_agents' in restored or 'fleet_confirmed_reads' in restored):
        cumulative = by_name.get('fleet_repeat_audit', {}).get('cumulative_confirmed_reads', total)
        expect(restored.get('fleet_agents') == size and restored.get('fleet_confirmed_reads') == cumulative)
    if 'SH_FLEET_AGENTS' in os.environ:
        expect(size == int(os.environ['SH_FLEET_AGENTS']))
        expect(measured == size * int(os.getenv('SH_FLEET_REQUESTS', str(measured // size))))
        for phase, kind in [('burst', 'before_restart'), ('restarted', 'after_restart'),
                            ('paced', 'sustained')]:
            if 'fleet_' + kind in by_name:
                expect(names.count('core_' + phase) == 1)
                profile = by_name['core_' + phase]
                expect(profile['read_count'] == by_name['fleet_' + kind]['reads'] + size)
                expect(profile['query_count'] > 0 and profile['access_lock_count'] > 0)
        for phase in ('initial', 'restarted'):
            expect(by_name['agent_' + phase]['upstream_count'] > 0)
    start, end = names.index('soak_start'), names.index('soak_complete')
    expect(rows[start]['requested_seconds'] == seconds and end > start + 1)
    expect(names.count('soak_sample') == end - start - 1)
    final = rows[end]
    expect(final['samples'] == end - start)
    expect(final['seconds'] >= seconds and final['restarts'] >= 1)
    expect(final['timestamp'] - rows[start]['timestamp'] >= seconds - 1)
    timestamp = rows[start]['timestamp']
    last = reads = restarts = 0
    for row in rows[start + 1:end + 1]:
        # The normal interval never exceeds five minutes. Allow one minute
        # for normal restart overhead, but fail idle or suspended intervals.
        expect(0 < row['seconds'] - last <= 360 and 0 <= row['timestamp'] - timestamp <= 361)
        timestamp = row['timestamp']
        expect(row['reads'] >= reads and row['restarts'] >= restarts)
        if row is not final:
            expect(row['event'] == 'soak_sample' and row['reads'] > reads)
            expect(row['connected'] == 1 and row['ready'] == row['registry'] == row['management'] == 1)
            for service in ('core', 'agent'):
                expect(min(row[service + '_' + field] for field in ('rss_kib', 'threads', 'fds')) > 0)
            expect(min(row[key] for key in ('processes', 'ports', 'tables',
                                            'memory_bytes', 'ets_bytes')) > 0)
        last, reads, restarts = row['seconds'], row['reads'], row['restarts']
    expect(reads >= 3)
    return reads


if __name__ == '__main__':
    try:
        expect(len(sys.argv) == 3 or (len(sys.argv) == 4 and sys.argv[3] in ('0', '1')))
        result = check(Path(sys.argv[1]), int(sys.argv[2]), rollback=sys.argv[3:] == ['1'])
    except (OSError, KeyError, IndexError, ValueError, OverflowError, TypeError):
        sys.exit('Invalid or incomplete qualification report')
    print(f'Soak evidence checked, {result} primary reads')
