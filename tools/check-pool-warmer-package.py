#!/usr/bin/env python3
"""Verify both warmer calls and bounded, guarded ARM64 reads in the shipped image."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import zipfile

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
POLICY = 'paired-batches-v1'
PAGES = 32


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inspect(image):
    _, body = runpy.run_path(str(TOOLS / 'check-private-commit-code.py'))['native_functions'](image)
    caller, target = '_ios_pool_warmer_thread', '_ios_pool_warm_span'
    warm, raw = body(caller)
    span, code = body(target)
    publish, _ = body('_ios_fex_code_guard_arm')
    sequence = publish['branches']
    assert sequence.count('_mach_vm_protect') >= 2
    assert (sequence.index('_pthread_mutex_lock') < sequence.index('_pthread_mutex_unlock')
            < sequence.index('_mach_vm_protect')), 'missing guard publication barrier'
    assert b'_ios_guard_publication_lock\0' in image, 'missing dedicated lock'
    calls = [warm['address'] + s['offset'] for s in warm['branchSites']
             if s['target'] == target and
             struct.unpack_from('<I', raw, s['offset'])[0] & 0xfc000000 == 0x94000000]
    assert len(calls) >= 2, 'missing head or tail call'
    assert '_pthread_mutex_lock' in span['branches'] and '_pthread_mutex_unlock' in span['branches']
    assert span['branches'].count('_ios_jit_code_guard_contains') >= 2, 'missing alias guard'
    loads, sizes = [], set()
    for off in range(0, len(code), 4):
        word, = struct.unpack_from('<I', code, off)
        # LDRB immediate or register offset. Restrict inspection to this
        # helper so unrelated byte reads elsewhere cannot satisfy the proof.
        if word & 0xfec00000 == 0x38400000:
            loads.append(span['address'] + off)
        # ADD/SUB immediate (including CMP) or MOVZ.
        if word & 0x1f800000 == 0x11000000:
            sizes.add(((word >> 10) & 4095) << (12 if word & 0x400000 else 0))
        elif word & 0x7f800000 == 0x52800000:
            sizes.add(((word >> 5) & 65535) << (16 * ((word >> 21) & 3)))
    stride = PAGES * 16384
    assert len(loads) >= 2 and stride in sizes, 'missing paired reads or batch bound'
    assert ('policy=' + POLICY).encode() in image
    return dict(caller=caller, target=target, callSites=calls, bodySHA256=sha(code),
                byteLoads=loads, batchStride=stride, guardPublisherSHA256=publish['codeSHA256'])


def check(ipa):
    if not __debug__:
        raise RuntimeError('verification requires enabled assertions')
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    native = runpy.run_path(str(TOOLS / 'build/native-provenance.py'))
    with zipfile.ZipFile(ipa) as archive:
        def read(name):
            path = 'Payload/Madeira.app/' + name
            assert archive.namelist().count(path) == 1, 'missing or ambiguous ' + path
            return archive.read(path)
        image = read('Madeira.debug.dylib')
        identity = native['check'](ROOT, revision, read('Info.plist'), image)
    return dict(schema='madeira-pool-warmer-v1', sourceRevision=revision, policy=POLICY,
                nativeUUID=identity['nativeImageUUID'], nativeSHA256=sha(image),
                virtualSHA256=sha((ROOT / 'build/ntdll-unix/virtual_ios.c').read_bytes()),
                guardSHA256=sha((ROOT / 'build/ntdll-unix/fex_code_guards.h').read_bytes()),
                batchPages=PAGES, compiled=inspect(image))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ipa', required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    report = (json.dumps(check(args.ipa), sort_keys=True, separators=(',', ':')) + '\n').encode()
    args.report.write_bytes(report)
    print('PASS compiled pool warmer ' + json.dumps({'proofSHA256':sha(report)}, separators=(',', ':')))
