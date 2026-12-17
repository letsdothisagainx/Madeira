#!/usr/bin/env python3
"""Replay the Dec 17 Dust II refusal sequence with production CPU/GPU receipts.

Only task measurements, owner identity and the sequence of eligible replacement
ranges are controlled inputs. The fixture performs real writable remaps. It
tests admission sensitivity, not the amount eligible on a particular phone.
"""
import os
from pathlib import Path
import subprocess
import tempfile

from private_debt_abi import write_debt_abi

root = Path(__file__).resolve().parents[2]
with tempfile.TemporaryDirectory(prefix='madeira-private-debt-') as directory:
    work = Path(directory)
    write_debt_abi(work, root)
    test = work / 'replay'
    subprocess.run([
        os.getenv('CXX', 'c++'), '-std=c++17', '-O1', '-Wall', '-Wextra', '-Werror',
        '-pthread', '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
        '-fno-sanitize-recover=all', '-I', str(work), '-I', str(root / 'build/dxmt-ios'),
        str(root / 'tests/host/fixtures/private-debt-replay.cpp'), '-o', str(test),
    ], check=True)
    subprocess.run([str(test)], check=True, cwd=work, timeout=25)
