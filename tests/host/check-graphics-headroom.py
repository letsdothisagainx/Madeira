#!/usr/bin/env python3
"""Replay the Dust II pressure trace through production CPU and GPU admission.

An optional signed headroom delta (baseline minus candidate footprint) is a
sensitivity test only. A host difference is not a prediction of phone savings.
"""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

from private_debt_abi import write_debt_abi

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--headroom-bytes', type=int, help='Additional physical headroom to model in bytes')
args = parser.parse_args()
delta = [] if args.headroom_bytes is None else [str(args.headroom_bytes)]
if delta and abs(args.headroom_bytes) > 4096 << 20:
    parser.error('delta exceeds the modeled task limit')
root = Path(__file__).resolve().parents[2]
with tempfile.TemporaryDirectory(prefix='madeira-headroom-') as directory:
    work = Path(directory)
    write_debt_abi(work, root)
    test = work / 'replay'
    subprocess.run([
        os.getenv('CXX', 'c++'), '-std=c++17', '-O1', '-Wall', '-Wextra', '-Werror',
        '-pthread', '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
        '-fno-sanitize-recover=all', '-I', str(work), '-I', str(root / 'build/dxmt-ios'),
        str(root / 'tests/host/fixtures/graphics-headroom.cpp'), '-o', str(test),
    ], check=True)
    subprocess.run([str(test), *delta], check=True, cwd=work, timeout=25)
