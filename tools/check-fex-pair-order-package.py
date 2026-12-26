#!/usr/bin/env python3
"""Check the linked ARM64EC calls for locked-pair ordering and the staged recipe.

Reads the IPA as data. The vector emitter fixture separately checks generated
instructions. This gate binds those producers to their actual shipped callers.
"""
import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import runpy
import struct
import zipfile

ROOT = Path(__file__).resolve().parents[1]
LOOKUP = runpy.run_path(str(ROOT / 'tools/check-fex-lookup-package.py'))
POLICY = 'locked-pair-tso-v1'
PATCH = 'build/fex-compat/cs2-pair-order.patch'
CHECKER = 'tools/check-fex-pair-order-package.py'
CORE = 'FEXCore/Source/Interface/Core/Core.cpp'
MEMORY = 'FEXCore/Source/Interface/Core/JIT/MemoryOps.cpp'
MODULE = 'Source/Windows/ARM64EC/Module.cpp'
STAGED = (CORE, MEMORY, MODULE, 'FEXCore/Source/Interface/Context/Context.h')
# Full C++ function names exclude EC exit thunks and unrelated overloads.
CONTEXT = b'_ZN7FEXCore7Context11ContextImpl'
JIT = b'_ZN7FEXCore3CPU12Arm64JITCore'
IR_ARGS = b'EPKNS_2IR11IROp_HeaderEPNS2_11OrderedNodeE'
SYMBOLS = {
    'CompileCode': CONTEXT + b'11CompileCodeEPNS_4Core19InternalThreadStateEyy',
    'GenerateIR': CONTEXT + b'10GenerateIREPNS_4Core19InternalThreadStateEyby',
    'ProcessInit': b'ProcessInit',
    'LoadMemTSO': JIT + b'13Op_LoadMemTSO' + IR_ARGS,
    'StoreMemTSO': JIT + b'14Op_StoreMemTSO' + IR_ARGS,
}
HELPERS = ('MadeiraEnablePairOrdering', 'MadeiraHasLockedPair',
           'MadeiraPairForceTSO', 'MadeiraPairOrderingEnabled')
EDGES = (
    ('ProcessInit', 'MadeiraEnablePairOrdering'),
    ('CompileCode', 'GenerateIR'),
    ('GenerateIR', 'MadeiraPairOrderingEnabled'),
    ('GenerateIR', 'MadeiraHasLockedPair'),
    ('GenerateIR', 'MadeiraPairForceTSO'),
    ('LoadMemTSO', 'MadeiraPairOrderingEnabled'),
    ('StoreMemTSO', 'MadeiraPairOrderingEnabled'),
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def helper(name):
    # Internal-linkage names may contain a local scope. Match the length-coded
    # C++ identifier or the exact C name, excluding the loader's exit thunks.
    if b'$' not in name:
        for ident in HELPERS:
            if name == ident.encode() or (name.startswith(b'_ZN') and
                                         f'{len(ident)}{ident}E'.encode() in name):
                return ident
    return None


def call_sites(rva, code, target):
    sites = []
    for offset in range(0, len(code), 4):
        word = struct.unpack_from('<I', code, offset)[0]
        if word & 0xfc000000 != 0x94000000:  # AArch64 BL signed imm26
            continue
        delta = ((word & 0x03ffffff) ^ 0x02000000) - 0x02000000
        if rva + offset + 4 * delta == target:
            sites.append(rva + offset)
    return sites


def inspect(image):
    by_symbol = {symbol: label for label, symbol in SYMBOLS.items()}
    functions = LOOKUP['pe_functions'](image, lambda name: name in by_symbol or helper(name))
    code, proof = {}, {}
    for symbol, (rva, body) in functions.items():
        label = by_symbol.get(symbol) or helper(symbol)
        assert label not in proof, f'ambiguous compiled implementation of {label}'
        proof[label] = dict(symbol=symbol.decode(), rva=rva, bytes=len(body), codeSHA256=sha(body))
        code[label] = body
    required = set(SYMBOLS) | set(HELPERS)
    assert required == set(code), f'missing ARM64EC definitions: {required - set(code)}'
    assert len({entry['rva'] for entry in proof.values()}) == len(required)
    for caller, callee in EDGES:
        calls = call_sites(proof[caller]['rva'], code[caller], proof[callee]['rva'])
        assert calls, f'no linked ARM64EC call from {caller} to {callee}'
        proof[caller].setdefault('calls', {})[callee] = calls
    assert POLICY.encode() in image, 'missing CS2 ordering policy'
    return dict(imageSHA256=sha(image), bytes=len(image), functions=proof)


def check(ipa):
    if not __debug__:
        raise RuntimeError('package verification requires assertions')
    with zipfile.ZipFile(ipa) as archive:
        def read(name):
            path = 'Payload/Madeira.app/' + name
            assert archive.namelist().count(path) == 1, 'missing or ambiguous ' + path
            return archive.read(path)

        manifest = json.loads(read(LOOKUP['MANIFEST']))
        ec, wow = (read(LOOKUP['PATHS'][kind]) for kind in ('arm64ec', 'wow64'))
        identity = plistlib.loads(read('Info.plist'))['MadeiraNativeBuildProvenance']

    abi = runpy.run_path(str(ROOT / 'tools/check-io-abi-package.py'))
    abi['fex_cpu'](ec, 'arm64ec')
    abi['fex_cpu'](wow, 'wow64')
    compiled = inspect(ec)
    assert POLICY.encode() not in wow and not LOOKUP['pe_functions'](wow, helper), 'WOW64 scope changed'
    for kind, data in (('arm64ec', ec), ('wow64', wow)):
        assert manifest['modules'][kind] == LOOKUP['inspect'](data), f'stale {kind} CPU'
    # Restage from the actual FEX checkout. Compare with the manifest captured
    # while both CPUs were built, including the overlay and compiler sources.
    sources = LOOKUP['source_inputs']()
    assert sources == manifest['sources'], 'stale FEX recipe or staged content'
    assert identity['virtualBuildRevision'] == sources['sourceRevision']
    for path in (PATCH, CHECKER):
        assert sources['inputs'][path] == sha((ROOT / path).read_bytes())
    for path in STAGED:
        assert sources['original'][path] != sources['staged'][path], path
    return dict(policy=POLICY, sourceRevision=sources['sourceRevision'], FEX=sources['FEX'],
                nativeUUID=identity['nativeImageUUID'], patchSHA256=sources['inputs'][PATCH],
                staged={p: sources['staged'][p] for p in STAGED},
                wow64SHA256=sha(wow), arm64ec=compiled)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ipa', required=True, type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    result = check(args.ipa)
    payload = (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()
    if args.report:
        args.report.write_bytes(payload)
    print('PASS compiled FEX pair ordering', json.dumps(dict(
        policy=POLICY, source=result['sourceRevision'], nativeUUID=result['nativeUUID'],
        imageSHA256=result['arm64ec']['imageSHA256'], proofSHA256=sha(payload)), sort_keys=True))
