#!/usr/bin/env python3
"""Verify both linked ARM64 callers of the mixed-reservation selector."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import zipfile

native_functions = runpy.run_path(str(Path(__file__).with_name('check-private-commit-code.py')))['native_functions']


def inspect(data):
    assert b'cs2-mixed-backfill-v1' in data, 'missing mixed backfill receipt'
    _, body = native_functions(data)
    selector = '_md_churn_backfill_room'
    adaptive = '_ios_churn_adaptive_commit'
    reservation = '_ios_churn_reservation_commit'
    policy, raw = body(selector)
    # Reject a marker plus a stub that just returns a constant. A conditional
    # branch is required in the selector itself (B.cond, CBZ/NZ or TBZ/NZ).
    assert any(word & 0xff000010 == 0x54000000 or word & 0x7e000000 in (0x34000000, 0x36000000)
               for word, in struct.iter_unpack('<I', raw)), 'missing mixed backfill decisions'
    assert '_md_churn_growth_ready' in policy['branches'], 'backfill lacks the live peer check'
    assert adaptive in body('_ios_swap_commit')[0]['branches'], 'disconnected adaptive producer'
    producers, calls = {}, {}
    for name in (adaptive, reservation):
        producer, raw = body(name)
        # A nearby string, an unrelated caller or a tail jump to the selector
        # cannot establish that both fresh producers consume its decision.
        sites = [site['offset'] for site in producer['branchSites']
                 if site['target'] == selector and
                 struct.unpack_from('<I', raw, site['offset'])[0] & 0xfc000000 == 0x94000000]
        assert sites, 'missing ARM64 backfill call from ' + name
        for target in ('_md_churn_growth_hint', '_madeira_private_commit_acquire',
                       '_anon_mmap_fixed', '_madeira_private_commit_finish', '_md_churn_materialize_fresh'):
            assert target in producer['branches'], 'missing backfill producer dependency ' + name + ' -> ' + target
        producers[name], calls[name] = producer, sites
    assert reservation in producers[adaptive]['branches'], 'disconnected reservation producer'
    return dict(imageSHA256=hashlib.sha256(data).hexdigest(), selector=policy, producers=producers, callSites=calls)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ipa', required=True, type=Path)
    args = parser.parse_args()
    with zipfile.ZipFile(args.ipa) as archive:
        native = archive.read('Payload/Madeira.app/Madeira.debug.dylib')
    print(json.dumps(inspect(native), sort_keys=True))
