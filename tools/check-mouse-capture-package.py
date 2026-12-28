#!/usr/bin/env python3
"""Verify the Swift iPhone capture path in the packaged ARM64 application."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import zipfile

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
SOURCE = 'app/Madeira/HardwareInput.swift'
POLICY = 'relative-hid-v1'
SCHEMA = 'madeira-mouse-capture-v1'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def route(image):
    """Follow actual BL instructions through the focus loop, excluding closure thunks."""
    functions = runpy.run_path(str(TOOLS / 'check-private-commit-code.py'))['native_functions']
    defined, body = functions(image)

    def method(name):
        prefix = f'_$s7Madeira13HardwareInputC{len(name)}{name}'
        # Ignore the compiler-specific private discriminator and match only
        # this method's signature, excluding nested defer and closure symbols.
        signature = re.compile(re.escape(prefix) + r'(?:33_[0-9A-Fa-f]{32}LL)?[^$F]*F')
        matches = [s for s in defined if signature.fullmatch(s)]
        if len(matches) != 1:
            raise ValueError(f'expected one compiled HardwareInput.{name}, found {len(matches)}')
        return matches[0]

    methods = {}
    for name in ('refreshFocus', 'evaluateFocus', 'computeBaseFocus', 'phoneMouseCapture', 'setPointerLocked', 'updateRoute'):
        symbol = method(name)
        meta, code = body(symbol)
        methods[name] = (symbol, meta, code)

    def call(caller, target):
        name, meta, code = methods[caller]
        destination, callee, _ = methods[target]
        for site in meta['branchSites']:
            if site['target'] != destination:
                continue
            offset = site['offset']
            if struct.unpack_from('<I', code, offset)[0] >> 26 == 0b100101:
                return dict(caller=name, callerSHA256=meta['codeSHA256'], offset=offset,
                            callee=destination, calleeSHA256=callee['codeSHA256'])
        raise ValueError(f'no ARM64 call from HardwareInput.{caller} to {target}')

    return [call('refreshFocus', 'evaluateFocus'),
            call('evaluateFocus', 'computeBaseFocus'),
            call('evaluateFocus', 'phoneMouseCapture'),
            call('evaluateFocus', 'setPointerLocked'),
            call('evaluateFocus', 'updateRoute')]


def check(ipa):
    if not __debug__:
        raise RuntimeError('verification requires enabled assertions')
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    source = (ROOT / SOURCE).read_bytes()
    assert source == subprocess.check_output(['git', 'show', f'{revision}:{SOURCE}'], cwd=ROOT)
    provenance = runpy.run_path(str(TOOLS / 'build/native-provenance.py'))
    with zipfile.ZipFile(ipa) as archive:
        def read(name):
            path = 'Payload/Madeira.app/' + name
            assert archive.namelist().count(path) == 1, 'missing or ambiguous ' + path
            return archive.read(path)

        image = read('Madeira.debug.dylib')
        identity = provenance['check'](ROOT, revision, read('Info.plist'), image)
        calls = route(image)
        marker = ('phone capture=' + POLICY).encode()
        assert marker in source and marker in image, 'missing iPhone capture policy'
    with ipa.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(schema=SCHEMA, policy=POLICY, source=revision, swiftSourceSHA256=sha(source),
                nativeUUID=identity['nativeImageUUID'], nativeSHA256=sha(image), ipaSHA256=digest, calls=calls)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ipa', required=True, type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    result = check(args.ipa)
    report = (json.dumps(result, sort_keys=True, separators=(',', ':')) + '\n').encode()
    if args.report:
        args.report.write_bytes(report)
    summary = {key: value for key, value in result.items() if key != 'calls'}
    print('PASS compiled mouse capture ' + json.dumps(dict(summary, proofSHA256=sha(report)), sort_keys=True))
