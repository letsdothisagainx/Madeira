#!/usr/bin/env python3
"""Backfill lifetime and safety gates against the installed and proposed mappings."""
import argparse
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HOST = Path(__file__).resolve().parent
INSTALLED = 'a5b3466c449c454c157157d0df1fc13ecc3da922'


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
    # Reuse the pressure benchmark's startup verbatim for both trees.
    pressure = (HOST / 'fixtures/dust-pressure.c').read_text()
    end = pressure.index('\n}', pressure.index('static void startup(void) {')) + 2
    fixture = (HOST / 'fixtures/dust-backfill.c').read_text()
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='madeira-dust-backfill-') as tmp:
        root = Path(tmp)
        late.installed_tree(root / 'frozen')
        for label, tree in [('installed', root / 'frozen'), ('candidate', late.ROOT)]:
            work = root / label
            work.mkdir()
            late.WORKLOAD = ('\n    (void)scenario;\n}\n' + pressure[:end]
                             + f'\n#define DUST_CANDIDATE {int(label == "candidate")}\n' + fixture)
            binary = late.program(tree, work, label, args.sanitizers)
            trial = subprocess.run([binary], env=dict(os.environ, TMPDIR=str(work)), timeout=120,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            print(trial.stdout, end='', flush=True)
            if args.output:
                (args.output / f'backfill-{label}.log').write_text(trial.stdout)
            trial.check_returncode()
            assert f'TEARDOWN variant={label} remaining=0' in trial.stdout


if __name__ == '__main__':
    main()
