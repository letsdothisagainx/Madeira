#!/usr/bin/env python3
"""Read the real private initialized loader-cleanup DATA export; execute nothing."""
import argparse,runpy,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def check(data):
    gate=runpy.run_path(str(ROOT/'tools/check-io-abi-package.py'))
    gate['fex_arena_exports'](data,data_exports={b'MadeiraLoaderCleanupABIV1':0x4d4c430100000001},require_arena=False)
if __name__=='__main__':
    p=argparse.ArgumentParser();g=p.add_mutually_exclusive_group(required=True);g.add_argument('--ipa',type=Path);g.add_argument('--image',type=Path);a=p.parse_args()
    if a.ipa:
        with zipfile.ZipFile(a.ipa) as z:
            for arch in ['aarch64','arm64ec']:check(z.read('Payload/Madeira.app/'+arch+'-windows/ntdll.dll'))
    else:check(a.image.read_bytes())
    print('PASS packaged initialized loader cleanup ABI v1, non-executable DATA')
