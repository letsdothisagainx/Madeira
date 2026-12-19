#!/usr/bin/env python3
"""Read-only ARM64 evidence for file selection, mapping and offset retirement."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import zipfile

native_functions = runpy.run_path(str(Path(__file__).with_name('check-private-commit-code.py')))['native_functions']
POLICY = 'cs2-vnode-stripes-v1'


def inspect(data):
    assert POLICY.encode() in data, 'missing private backing policy'
    defined, body = native_functions(data)
    symbols, calls = {}, {}

    def ordered(caller, *targets):
        # Require actual linked branches in each producer. Choices feeding
        # later operations must be returning calls, not detached tail jumps.
        proof, raw = body(caller)
        symbols[caller] = proof
        previous = -1
        sites = calls.setdefault(caller, {})
        for index, target in enumerate(targets):
            offsets = [s['offset'] for s in proof['branchSites']
                       if s['offset'] > previous and s['target'] == target]
            if index + 1 < len(targets):
                offsets = [at for at in offsets
                           if struct.unpack_from('<I', raw, at)[0] & 0xfc000000 == 0x94000000]
            assert offsets, f'missing or out-of-order bank operation {caller} -> {target}'
            sites[target] = offsets
            previous = offsets[0]

    ordered('_ios_swap_init', '_ios_swap_banks_init')
    ordered('_ios_swap_banks_init', '_madeira_swap_open_bank')
    # Check the live file provider itself. An exported name cannot prove
    # the private temporary file is actually created, unlinked and sized.
    for operation in ('_mkstemp', '_unlink', '_fcntl', '_ftruncate'):
        ordered('_madeira_swap_open_bank', operation)
    ordered('_ios_swap_commit', '_ios_swap_map')
    ordered('_ios_swap_route', '_ios_cs2_current_private_owner')
    ordered('_ios_swap_map', '_ios_swap_route', '_ios_ev_swap_map')
    ordered('_ios_swap_punch_resv', '_ios_swap_route', '_ios_ev_swap_map')
    ordered('_ios_ev_swap_map', '_ios_swap_bank_location', '_mmap')
    ordered('_ios_swap_punch_timed', '_ios_swap_bank_location', '_fcntl')
    ordered('_ios_swap_punch_thread', '_ios_swap_punch_timed')
    # The compiler may inline the evidence implementation into decommit_pages.
    caller = next((name for name in ('_decommit_pages', '_decommit_pages_evidence_impl')
                   if name in defined and '_ios_swap_punch_resv' in body(name)[0]['branches']), None)
    assert caller, 'no linked reservation decommit producer'
    ordered(caller, '_ios_swap_punch_resv')

    for name in ('_ios_swap_route', '_ios_swap_bank_location', '_madeira_swap_open_bank'):
        proof, raw = body(name)
        # The route, offset decoder and private file provider must be real
        # definitions, not weak unresolved imports or constant-return stubs.
        # Test conditional branches, compare/test branches and CSEL variants.
        assert any(word & 0xff000010 == 0x54000000 or
                   word & 0x7e000000 in (0x34000000, 0x36000000) or
                   word & 0x1fe00000 == 0x1a800000
                   for word, in struct.iter_unpack('<I', raw)), 'missing bank decisions in ' + name
        symbols[name] = proof

    return dict(policy=POLICY, imageSHA256=hashlib.sha256(data).hexdigest(),
                symbols=symbols, callSites=calls)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ipa', required=True, type=Path)
    args = parser.parse_args()
    with zipfile.ZipFile(args.ipa) as archive:
        path = 'Payload/Madeira.app/Madeira.debug.dylib'
        assert archive.namelist().count(path) == 1
        native = archive.read(path)
    print(json.dumps(inspect(native), sort_keys=True))
