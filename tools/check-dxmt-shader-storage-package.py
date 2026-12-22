#!/usr/bin/env python3
"""Verify the packaged DXMT shader cache's compiled write and read paths."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import zipfile

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
STAGE = 'tools/build/stage-dxmt-shader-singleflight.py'
HEADER = 'build/dxmt-ios/shader_bytecode.hpp'
STAGED_HEADER = 'src/d3d11/madeira_shader_bytecode.hpp'
PIPELINE = 'src/d3d11/d3d11_pipeline_cache.cpp'
POLICY = 'lossless-lz-v1'
DISTANCE = 'compact-v1'
TOKENS = 'words-v1'

# Itanium ABI names tolerate the x86 underscore and ARM64EC native alias.
# Match the declared functions, excluding any nested lambda or local object.
PACK = '_ZN4dxmt14ShaderBytecode9packWordsE'
UNPACK = '_ZN4dxmt14ShaderBytecode11unpackWordsE'
ASSIGN = '_ZN4dxmt14ShaderBytecode6assignE'
VIEW = '_ZNK4dxmt14ShaderBytecode4viewE'
CACHE = '13PipelineCache16CachedSM50Shader'


def inspect_producer(data):
    inspect = runpy.run_path(str(TOOLS / 'check-dxmt-incomplete-code.py'))['inspect']
    # Require actual calls into both codec functions, plus the paths from the
    # shader cache itself. Never accept the policy text as proof of a call.
    edges = ((CACHE + 'C', ASSIGN), (ASSIGN, PACK),
             (CACHE + '6handleE', VIEW), (VIEW, UNPACK))
    proof = inspect(data, names=[PACK, UNPACK, ASSIGN, VIEW],
                    caller_tags=[caller for caller, _ in edges], policy=TOKENS)
    for caller, target in edges:
        assert any(caller in f['symbol'] and '$' not in f['symbol'] and f['calls'][target]
                   for f in proof['callers']), 'missing compiled shader path %s -> %s' % (caller, target)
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
            for marker in (b'[shader-bytecode-v1]', ('policy=' + POLICY).encode(),
                           ('distance=' + DISTANCE).encode(), ('tokens=' + TOKENS).encode()):
                assert marker in data, 'missing %s in %s' % (marker.decode(), path)
            image = pe['inspect'](data, farm, required_export='D3D11CreateDevice')
            assert image == manifest['binaries'][path], 'different compiled module in ' + path
            modules[path] = inspect_producer(data)

        # The D3D11 shader cache is PE-only. Check the matching app's linked
        # revision and UUID independently without requiring a native D3D9 tag.
        native = read('Madeira.debug.dylib')
        identity = provenance['check'](ROOT, revision, read('Info.plist'), native)

    for name in ('wine', 'dxmt'):
        pin = subprocess.check_output(['git', 'rev-parse', 'HEAD:' + name], cwd=ROOT, text=True).strip()
        assert manifest['pins'][name] == pin, 'unexpected DXMT dependency pin for ' + name
    assert manifest['inputs'] == dxmt['recipe_inputs'](ROOT), 'stale DXMT build inputs'
    sources = dxmt['sources'](ROOT)
    assert manifest['sources'] == sources, 'stale staged DXMT sources'
    assert sources[STAGED_HEADER] == {'original': None, 'staged': manifest['inputs'][HEADER]}, \
        'staged shader cache header differs from the implementation'
    return dict(schema='madeira-dxmt-shader-storage-v1', policy=POLICY, distance=DISTANCE, tokens=TOKENS,
                sourceRevision=revision, nativeUUID=identity['nativeImageUUID'],
                nativeSHA256=hashlib.sha256(native).hexdigest(), stageRecipeSHA256=manifest['inputs'][STAGE],
                shaderBytecodeSHA256=manifest['inputs'][HEADER],
                sources={k: sources[k] for k in (STAGED_HEADER, PIPELINE)}, modules=modules)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ipa', type=Path, required=True)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    report = (json.dumps(verify(args.ipa), sort_keys=True, separators=(',', ':')) + '\n').encode()
    if args.report:
        args.report.write_bytes(report)
    print('PASS compiled DXMT shader storage ' + json.dumps(
        {'proofSHA256': hashlib.sha256(report).hexdigest()}, separators=(',', ':')))


if __name__ == '__main__':
    main()
