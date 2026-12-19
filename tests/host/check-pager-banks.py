#!/usr/bin/env python3
"""Paired sparse-vnode benchmark with the installed and candidate file producers.

Each sample gets its own process and fresh files. Collect counts, including
disk accounting, at task scope, CPU at thread scope on Darwin. Stores are
timed in batches of 32. Explicit sync is a separate control. No forced
memory pressure and no assumption that the same bottleneck occurs on iOS.
"""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import re
import statistics
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
INSTALLED = 'c03bd787e74879b88f682ae8b13cf638fe6a9a62'
VM = 'build/ntdll-unix/virtual_ios.c'
CHURN = 'build/ntdll-unix/cs2_churn_backing.h'
SCRIPT = 'tests/host/check-pager-banks.py'
FIXTURE = 'tests/host/fixtures/pager-vnode-control.c'
VARIANTS = ('installed', 'candidate')
PHASES = {
    'first': 128, 'middle': 122, 'cross': 16, 'late': 118, 'dense': 64,
    'again': 384, 'repeat': 384, 'dense-repeat': 64,
    'ordered': 120, 'ordered-repeat': 120, 'explicit-sync': 1,
    'redirty': 384, 'dense-redirty': 64,
}
METRICS = 'elapsed-us kernel-us user-us p50-ns p95-ns max-ns faults pageins read-bytes write-bytes footprint resident external'.split()


# Compiled separately like the application's weakly imported host callback.
BRIDGE = r'''
#define _GNU_SOURCE 1
#define _DARWIN_C_SOURCE 1
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <unistd.h>
int madeira_swap_open_bank(uint64_t bytes) {
    char path[1024];
    int len=snprintf(path,sizeof(path),"%s/madeira-swap-XXXXXX",getenv("TMPDIR")?getenv("TMPDIR"):"/tmp");
    assert(len>0 && (size_t)len<sizeof(path));
    int descriptor=mkstemp(path);
    assert(descriptor>=0 && !unlink(path));
    assert(!ftruncate(descriptor,(off_t)bytes));
    return descriptor;
}
'''


def sha(data):
    return hashlib.sha256(data).hexdigest()


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT)


def extract(source, candidate):
    vm, churn = source[VM].decode(), source[CHURN].decode()

    def section(begin, end):
        start = vm.index(begin)
        return vm[start:vm.index(end, start)]

    # No substitution of the decision, offset allocator, mmap or madvise.
    parts = [re.search(r'^#define ' + key + r' .*$', churn, re.M)[0]
             for key in ('MD_CHURN_LARGE_VIEW', 'MD_CHURN_LARGE_MIN', 'MD_CHURN_REQUEST_CAP')]
    parts += [section('static int      ios_swap_fd = -1;', '/* ml1297: ranges'),
              section('enum { IOS_SW_BACKED,', 'static const char * const ios_swap_reason_name'),
              '''static int ios_swap_v2,ios_swap_wide,ios_swap_broad;
static uint64_t ios_swap_logical;
static unsigned long long ios_swap_disk_refused,ios_swap_refused,ios_swap_map_failures;
static unsigned long long ios_swap_bytes,ios_swap_peak,ios_swap_backs;''']
    if candidate:
        parts.append(section('/* swap banks begin */', '/* swap banks end */'))
    parts += [section('static uint64_t ios_swap_take( size_t len )\n{', '\n}') + '\n}',
              section('static uint64_t ios_swap_random_attempts', 'static int ios_swap_punch_timed('),
              section('static const char *ios_swap_map_tag =', 'static void ios_swap_back(')]
    return '\n'.join(parts) + '\n'


def compile_variant(work, variant, source):
    d = work / variant
    d.mkdir()
    candidate = int(variant == 'candidate')
    header = d / 'banks.inc'
    header.write_text(extract(source, candidate))
    bridge = d / 'bridge.c'
    bridge.write_text(BRIDGE)
    binary = d / 'test'
    subprocess.run(['cc', '-pthread', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                    '-DMD_BANK_FIXTURE', f'-DMD_BANK_CANDIDATE={candidate}', '-I', d,
                    ROOT / FIXTURE, bridge, '-o', binary], check=True)
    return binary


def parse(text, variant, rep, darwin):
    spans = {}
    for line in text.splitlines():
        if not line.startswith(('ROUTE ', 'PAGES ', 'TRIAL ')):
            continue
        kind, *fields = line.split()
        d = {k: v if k == 'phase' else int(v)
             for k, v in (x.split('=', 1) for x in fields)}
        span = d.pop('spanMB')
        assert span in (64, 256) and d.pop('rep') == rep
        files = 1 if variant == 'installed' else 1 + 12 * span // 256
        assert d.pop('files') == files
        if kind == 'ROUTE':
            mapped = 16 if span == 64 else 28
            assert str(span) not in spans and d == dict(mapped=mapped, logical=(12*span+92)<<20,
                                                        normal=3, random=mapped-3)
            spans[str(span)] = {'files': files, 'mapping': d, 'phases': {}}
        elif kind == 'PAGES':
            assert darwin and 'pages' not in spans[str(span)]
            assert 0 <= d['dirty'] <= d['resident'] <= 12288
            spans[str(span)]['pages'] = d
        else:
            phases = spans[str(span)]['phases']
            name = d.pop('phase')
            assert name not in phases and d.pop('batches') == PHASES[name]
            assert set(d) == set(METRICS) and min(d.values()) >= 0
            assert d['p50-ns'] <= d['p95-ns'] <= d['max-ns']
            if darwin:
                assert d['footprint'] > 0 and d['resident'] > 0 and d['elapsed-us'] > 0
            phases[name] = d
    assert set(spans) == {'64', '256'}
    assert text.count('PASS matching sparse and sequential stores, forced sync control and teardown') == 2
    for value in spans.values():
        assert list(value['phases']) == list(PHASES)
        if darwin:
            assert 'pages' in value and value['phases']['first']['faults'] > 0
    return dict(variant=variant, repeat=rep, spans=spans, log_sha256=sha(text.encode()))


def inputs(root, frozen):
    return dict(installed={k: frozen[k] for k in (VM, CHURN)},
                candidate={k: sha((root/k).read_bytes()) for k in (VM, CHURN, SCRIPT, FIXTURE)})


def verify(directory, source_sha, root, frozen):
    """Reparse the exact six raw paired logs, checking provenance and coverage."""
    if not __debug__:
        raise RuntimeError('Assertions required for pressure controls')
    data = json.loads((directory / 'measurements.json').read_text())
    assert data['platform'] == 'darwin' and data['arch'] == 'arm64'
    assert data['installed'] == INSTALLED and data['candidate'] == source_sha
    assert data['inputs'] == inputs(root, frozen)
    expected = [parse((directory / f'{v}-{i}.log').read_text(), v, i, True)
                for i in range(3) for v in VARIANTS]
    assert data['trials'] == expected
    return data


def summarize(trials):
    for span in ('64', '256'):
        for variant in VARIANTS:
            rows = [t['spans'][span]['phases'] for t in trials if t['variant'] == variant]
            for label, group in [('foreground', list(PHASES)[:8]), ('ordered', list(PHASES)[8:10]),
                                 ('sync', ['explicit-sync']), ('redirty', list(PHASES)[11:])]:
                def totals(k, aggregate=sum):
                    return [aggregate(r[p][k] for p in group) for r in rows]
                print('MEDIAN', span, variant, label,
                      *(f'{k}={statistics.median(totals(k))}' for k in
                        ('elapsed-us', 'kernel-us', 'faults', 'pageins', 'write-bytes')),
                      'peak-footprint=' + str(max(totals('footprint', max))),
                      'worst-32-store-ns=' + str(max(totals('max-ns', max))) if label != 'sync' else '')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--require-darwin', action='store_true')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--repeats', type=int, choices=(1, 2, 3), default=1)
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError('Assertions required')
    arch = platform.machine()
    if args.require_darwin:
        assert sys.platform == 'darwin' and arch == 'arm64'
    src = {VM: (ROOT/VM).read_bytes(), CHURN: (ROOT/CHURN).read_bytes()}
    old = {key: git('show', f'{INSTALLED}:{key}') for key in src}
    frozen = {key: sha(value) for key, value in old.items()}
    data = dict(platform=sys.platform, arch=arch, installed=INSTALLED, inputs=inputs(ROOT, frozen),
                candidate=git('rev-parse', 'HEAD').decode().strip(), trials=[])
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        output = args.output or d / 'measurements'
        output.mkdir(parents=True, exist_ok=True)
        binaries = {v: compile_variant(d, v, old if v == 'installed' else src) for v in VARIANTS}
        for i in range(args.repeats):
            logs = {v: '' for v in VARIANTS}
            for span in ((64, 256) if i % 2 == 0 else (256, 64)):
                for v in (VARIANTS if i % 2 == 0 else VARIANTS[::-1]):
                    print('RUN', v, i, span, flush=True)
                    text = subprocess.check_output([binaries[v], str(i), str(span)], text=True, timeout=120)
                    logs[v] += text
                    print(text, end='', flush=True)
            for v in VARIANTS:
                (output / f'{v}-{i}.log').write_text(logs[v])
                data['trials'].append(parse(logs[v], v, i, sys.platform == 'darwin'))
        (output / 'measurements.json').write_text(json.dumps(data, indent=2) + '\n')
        if args.require_darwin and args.repeats == 3:
            verify(output, data['candidate'], ROOT, frozen)
    summarize(data['trials'])


if __name__ == '__main__':
    main()
