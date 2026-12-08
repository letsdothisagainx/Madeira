#!/usr/bin/env python3
"""Frozen shipping PE metadata proves a policy marker cannot conceal the scan."""
from pathlib import Path
import runpy,struct
R=Path(__file__).resolve().parents[2];g=runpy.run_path(str(R/'tools/check-fex-lookup-package.py'))
for p in g['PATHS'].values():
    data=(R/'app/Madeira'/p).read_bytes()
    try:g['inspect'](data+g['POLICY'])
    except AssertionError as e:assert 'old scan' in str(e),str(e)
    else:raise AssertionError('accepted old initializer with new marker')
    ctor=g['pe_functions'](data)['constructor']
    try:g['edges'](ctor[1])
    except AssertionError as e:assert 'payload scan cycle' in str(e),str(e)
    else:raise AssertionError('accepted old constructor payload loop')
    print('PASS old compiled '+p+' rejected even with policy text; actual constructor scan detected')
# A branch on HasL2 skips the ordinary scan cycle only for false. Metadata only.
code=struct.pack('<IIII',0x34000064,0x91000400,0x17ffffff,0xd65f03c0)
assert g['edges'](code,False)['reachableInstructions']==2
try:g['edges'](code,True)
except AssertionError:pass
else:raise AssertionError('accepted a reachable non-atomic payload loop')
print('PASS branch-scoped code gate distinguishes the L1-only route; no PE instructions executed')
