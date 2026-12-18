#!/usr/bin/env python3
"""Compare installed and working-tree growth producers on equivalent owned ranges.

The reservation harness supplies native mapping, Wine metadata adapters and
real private/graphics receipts. Headroom and commit order are modeled. The
separate Darwin pressure gate measures actual process costs.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HOST = Path(__file__).resolve().parent
INSTALLED = 'd84e9a7cd7f4faf8bfeb0ff570d7f42adafc1d0a'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path)
    parser.add_argument('--sanitizers', action='store_true')
    parser.add_argument('--require-darwin', action='store_true')
    args = parser.parse_args()
    if args.require_darwin and sys.platform != 'darwin':
        parser.error('Darwin runner required')
    spec = importlib.util.spec_from_file_location('late', HOST / 'check-cs2-late-reservation.py')
    late = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(late)
    late.INSTALLED = INSTALLED
    results = {}
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
    late.WORKLOAD = '\n    (void)scenario;\n}\n' + (HOST / 'fixtures/inferno-growth.c').read_text()
    with tempfile.TemporaryDirectory(prefix='madeira-inferno-growth-') as tmp:
        root = Path(tmp)
        late.installed_tree(root / 'frozen')
        for label, tree in [('installed', root / 'frozen'), ('candidate', late.ROOT)]:
            work = root / label
            work.mkdir()
            binary = late.program(tree, work, label, args.sanitizers)
            trial = subprocess.run([binary], env=dict(os.environ, TMPDIR=str(work)), timeout=120,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            print(trial.stdout, end='', flush=True)
            if args.output:
                (args.output / f'growth-{label}.log').write_text(trial.stdout)
            trial.check_returncode()
            rows = results[label] = {}
            for line in trial.stdout.splitlines():
                if f'variant={label} ' not in line:
                    continue
                key, _, *fields = line.split()
                values = dict(field.split('=', 1) for field in fields)
                rows.setdefault(key, []).append({k: int(v) for k, v in values.items()})
            assert len(rows['LOW']) == len(rows['GRAPHICS']) == 2 and len(rows['LATE']) == 4
    base, candidate = results['installed'], results['candidate']
    assert base['GRAPHICS'] == candidate['GRAPHICS']
    assert base['STARTUP'][0]['reservation'] > candidate['STARTUP'][0]['reservation']
    assert base['LATE'][0]['external'] > candidate['LATE'][0]['external']
    if args.output:
        (args.output / 'growth.json').write_text(json.dumps(results, indent=2) + '\n')


if __name__ == '__main__':
    main()
