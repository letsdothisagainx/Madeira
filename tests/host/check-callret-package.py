#!/usr/bin/env python3
"""Read-only PE fixtures; never execute instruction bytes."""
from pathlib import Path
import runpy,struct
R=Path(__file__).resolve().parents[2];g=runpy.run_path(str(R/'tools/check-fex-callret-package.py'))
for path in g['PATHS'].values():
 data=(R/'app/Madeira'/path).read_bytes()
 # The original checked-in modules really contain the old full scan. Even
 # supplying a new string cannot satisfy inspection of their compiled body.
 marked=data+g['POLICY']+b' initializer-payload-read=0'
 try:g['inspect'](marked)
 except AssertionError as e:assert 'backwards non-atomic' in str(e),(path,str(e))
 else:raise AssertionError('accepted original compiled payload scan with a new marker')
 pe=struct.unpack_from('<I',data,0x3c)[0];bad=bytearray(marked);struct.pack_into('<I',bad,pe+16,0xffffffff)
 try:g['inspect'](bad)
 except AssertionError as e:assert 'symbols unavailable' in str(e)
 else:raise AssertionError('unbounded COFF symbol scan')
 print('PASS actual old '+path+': compiled full scan rejected independently of policy text; corrupt symbol bounds rejected')
