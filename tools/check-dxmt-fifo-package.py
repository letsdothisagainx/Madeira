#!/usr/bin/env python3
"""Verify the actual DXMT rename producers in a packaged IPA at its source revision."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import zipfile

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
STAGE = 'tools/build/stage-dxmt-dynamic-memory.py'
DYNAMIC = ('src/dxmt/dxmt_dynamic.hpp', 'src/dxmt/dxmt_dynamic.cpp')
POLICY = 'inline-rename-v1'
MARKER = ('metadata=' + POLICY).encode()
# Itanium ABI components common to all three farms, independent of ABI prefixes.
PUSH = '13DynamicBuffer11RenameQueue9push_backE'
CALLERS = ('13DynamicBuffer19updateImmediateNameE', '13DynamicBuffer7recycleE')


def inspect_producer(data):
    inspect = runpy.run_path(str(TOOLS / 'check-dxmt-incomplete-code.py'))['inspect']
    proof = inspect(data, names=[PUSH], caller_tags=CALLERS, policy=POLICY)
    for tag in CALLERS:
        assert any(tag in f['symbol'] and '$' not in f['symbol'] and f['calls'][PUSH]
                   for f in proof['callers']), 'missing compiled rename producer call in ' + tag
    return proof


def verify(ipa):
    if not __debug__:
        raise RuntimeError('package verification requires enabled Python assertions')
    dxmt = runpy.run_path(str(TOOLS / 'check-dxmt-memory-package.py'))
    pe = runpy.run_path(str(TOOLS / 'check-system-programs.py'))
    provenance = runpy.run_path(str(TOOLS / 'build/native-provenance.py'))
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    modules = {}
    with zipfile.ZipFile(ipa) as archive:
        names = archive.namelist()

        def read(name):
            path = 'Payload/Madeira.app/' + name
            assert names.count(path) == 1, 'missing or duplicate IPA member ' + path
            return archive.read(path)

        manifest = json.loads(read(dxmt['MANIFEST']), object_pairs_hook=pe['unique_object'])
        for farm in dxmt['FARMS']:
            path = farm + '/d3d11.dll'
            data = read(path)
            assert MARKER in data, 'missing new rename policy in ' + path
            image = pe['inspect'](data, farm, required_export='D3D11CreateDevice')
            assert image == manifest['binaries'][path], 'different compiled module in ' + path
            modules[path] = inspect_producer(data)

        native = read('Madeira.debug.dylib')
        assert MARKER in native, 'missing new rename policy in linked native image'
        identity = provenance['check'](ROOT, revision, read('Info.plist'), native)

    # Re-stage the pinned sources without modifying the checkout. Identical code
    # and input digests must be reproducible by the independent publication job.
    for name in ('wine', 'dxmt'):
        pin = subprocess.check_output(['git', 'rev-parse', 'HEAD:' + name], cwd=ROOT, text=True).strip()
        assert manifest['pins'][name] == pin, 'unexpected DXMT dependency pin for ' + name
    assert manifest['inputs'] == dxmt['recipe_inputs'](ROOT), 'stale DXMT build inputs'
    sources = dxmt['sources'](ROOT)
    assert manifest['sources'] == sources, 'stale staged DXMT sources'
    return dict(schema='madeira-dxmt-inline-rename-v1', policy=POLICY, sourceRevision=revision,
                nativeUUID=identity['nativeImageUUID'], nativeSHA256=hashlib.sha256(native).hexdigest(),
                stageRecipeSHA256=manifest['inputs'][STAGE], sources={k: sources[k] for k in DYNAMIC},
                modules=modules)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ipa', type=Path, required=True)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    report = (json.dumps(verify(args.ipa), sort_keys=True, separators=(',', ':')) + '\n').encode()
    if args.report:
        args.report.write_bytes(report)
    print('PASS compiled DXMT FIFO ' + json.dumps({'proofSHA256': hashlib.sha256(report).hexdigest()},
                                                  separators=(',', ':')))


if __name__ == '__main__':
    main()
