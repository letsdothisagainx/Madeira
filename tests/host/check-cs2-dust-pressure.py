#!/usr/bin/env python3
"""Dust II pressure comparison. Uses each tree's Wine producer extraction,
real native receipts and owned mmap, with modeled identity, OS availability,
file offsets and Wine metadata. The foreground CPU counters exclude the worker.
Process counters include it. No attribution to a specific file or device.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import statistics
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
INSTALLED = 'a5b3466c449c454c157157d0df1fc13ecc3da922'
INFERNO = runpy.run_path(str(ROOT / 'tests/host/check-cs2-inferno-pager.py'))
LATE = INFERNO['LATE']
M = 1 << 20
SCENARIOS = ('bulk', 'fragments', 'isolated', 'low')


def prepare(code):
    code = INFERNO['prepare'](code)
    start = code.index('static void map_at(')
    end = code.index('extern uint64_t fixture_private_debt(')
    worker = code[start:end]
    # Only the worker's file offsets change. Its 4x4 MiB slots stay clear
    # of all foreground commits, including the earlier body at offset 0.
    assert worker.count('0*M+') == 3
    return code[:start] + worker.replace('0*M+', '704*M+') + code[end:]


def binaries(directory, sanitize, inputs):
    LATE['installed_tree'].__globals__['INSTALLED'] = INSTALLED
    LATE['installed_tree'](directory / 'source')
    fixture = ROOT / 'tests/host/fixtures/dust-pressure.c'
    LATE['program'].__globals__['WORKLOAD'] = '(void)scenario;\n}\n' + fixture.read_text()
    result = {}
    for variant, tree in [('installed', directory / 'source'), ('candidate', ROOT)]:
        work = directory / variant
        work.mkdir()
        result[variant] = LATE['program'](tree, work, variant, sanitize, prepare=prepare)
        inputs[variant] = {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in [work / 'late.c', tree / 'build/ntdll-unix/virtual_ios.c',
                         tree / 'build/ntdll-unix/cs2_churn_backing.h',
                         tree / 'build/dxmt-ios/private_commit_native.h',
                         tree / 'build/dxmt-ios/memory_pressure_native.h']
        }
    return result


def parse(text, variant, iteration, scenario):
    # Min/median/max over the retained remote activation–timeout interval.
    # Repeat the same inputs with the worker on another vnode, and also
    # include an intentionally constrained 300 MiB refusal control.
    raw = available(iteration, scenario)
    payload = {'variant': variant, 'iteration': iteration, 'scenario': scenario,
               'available': raw, 'rows': [], 'regions': []}
    assert text.rstrip().endswith('PASS contents-and-teardown')
    for line in text.splitlines():
        if not line.startswith(('PAGER ', 'REGION ', 'COVERAGE ')):
            continue
        fields = dict(field.split('=', 1) for field in line.split()[1:])
        row = {k: int(v) if v.isdigit() else v for k, v in fields.items()}
        if line.startswith('PAGER '):
            assert row['mode'] == variant
            payload['rows'].append(row)
        elif line.startswith('REGION '):
            payload['regions'].append(row)
        else:
            assert 'coverage' not in payload
            payload['coverage'] = row
    bulk, fragments = (16*M, 8*M) if variant == 'candidate' and scenario != 'low' else (0, 0)
    assert payload['coverage'] == {
        'available': raw, 'adjusted': raw - 16*M - bulk - fragments,
        'gpu': 16*M, 'floor': 192*M, 'legacy': 32*M, 'initial-ordinary': 22282240,
        'initial-growing': 80*M, 'bulk': bulk, 'fragments': fragments,
        'external': 64*M-bulk-fragments, 'graphics-admitted': 1, 'overcommit-admitted': 0,
    }, payload['coverage']
    rows = payload['rows']
    expected = {(1, stage) for stage in ('deep', 'deep-again')}
    expected |= {(kind, stage) for kind in (2, 3) for stage in ('sparse', 'scattered', 'hot', 'redirty')}
    expected |= {(kind, stage+'-drained') for kind, stage in expected}
    expected |= {(kind, stage) for kind in (2, 3) for stage in ('commit', 'sync-control')}
    assert len(rows) == len(expected) and {(r['workload'], r['stage']) for r in rows} == expected
    assert all(r['pressure-dirty-bytes'] == 28*M and r['punches'] == 8 and r['pressure-cycles'] == 7
               for r in rows if r['stage'].endswith('-drained'))
    assert all(r['bytes'] == (96 if r['workload'] == 1 else 32)*M for r in rows)
    if sys.platform == 'darwin':
        regions = payload['regions']
        assert len(regions) == 12
        assert all(0 <= r['resident'] <= r['pages'] and 0 <= r['dirty'] <= r['pages'] for r in regions)
    return payload


def available(iteration, scenario):
    return 300*M if scenario == 'low' else (540903536, 590981280, 610732168)[iteration]


def trial(binary, variant, iteration, scenario, output):
    result = subprocess.run([binary, scenario, str(available(iteration, scenario))],
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            timeout=180, env=dict(os.environ, TMPDIR=str(binary.parent)))
    if output:
        (output / f'{variant}-{iteration}-{scenario}.log').write_text(result.stdout)
    if result.returncode:
        print(result.stdout, flush=True)
        result.check_returncode()
    value = parse(result.stdout, variant, iteration, scenario)
    print(variant, iteration, scenario, value['coverage'], flush=True)
    return value


def summarize(trials):
    groups = {}
    keys = ('elapsed-ns', 'main-kernel-us', 'main-user-us', 'p50-ns', 'p95-ns', 'max-ns',
            'process-faults', 'process-pageins', 'process-write-bytes', 'process-read-bytes',
            'resident', 'footprint')
    for trial_data in trials:
        pages = {(r['workload'], r['stage']): r for r in trial_data['regions']}
        for row in trial_data['rows']:
            kind, stage = row['workload'], row['stage']
            key = (trial_data['variant'], trial_data['scenario'], kind, stage)
            values = {k: row[k] for k in keys}
            region = pages.get((kind, 'committed' if stage == 'commit' else stage))
            if region:
                values.update(resident_pages=region['resident'], dirty_pages=region['dirty'])
            groups.setdefault(key, []).append(values)
    summary = []
    for (variant, scenario, kind, stage), rows in sorted(groups.items()):
        values = {key: [row[key] for row in rows] for key in rows[0]}
        summary.append(dict(variant=variant, scenario=scenario, workload=kind, stage=stage,
                            median={k: statistics.median(v) for k, v in values.items()},
                            worst={k: max(v) for k, v in values.items()}))
    return summary


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--require-darwin', action='store_true')
    parser.add_argument('--sanitizers', action='store_true')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--repeats', type=int, choices=(1, 2, 3), default=1)
    args = parser.parse_args()
    if args.require_darwin and (sys.platform != 'darwin' or os.uname().machine != 'arm64'):
        parser.error('real arm64 Darwin required')
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
    data = dict(platform=sys.platform, arch=os.uname().machine, installed=INSTALLED,
                candidate=LATE['git']('rev-parse', 'HEAD').decode().strip(), trials=[], inputs={})
    with tempfile.TemporaryDirectory(prefix='madeira-dust-') as tmp:
        apps = binaries(Path(tmp), args.sanitizers, data['inputs'])
        for i in range(args.repeats):
            for j, scenario in enumerate(SCENARIOS):
                for variant in (reversed(apps) if (i+j) % 2 else apps):
                    data['trials'].append(trial(apps[variant], variant, i, scenario, args.output))
    data['summary'] = summarize(data['trials'])
    if args.output:
        (args.output / 'measurements.json').write_text(json.dumps(data, indent=2)+'\n')
    print('PASS paired production pressure checks, workload 1 retained 96MiB control, '
          '2 new 32MiB, 3 new 64x512KiB. OS availability modeled. '
          'Process I/O includes worker. Drained rows inclusive, never additive.')


if __name__ == '__main__':
    main()
