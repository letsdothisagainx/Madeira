#!/usr/bin/env python3
"""Owned non-executable Mach-O metadata fixtures; no target code execution."""
from pathlib import Path
import runpy,struct
r=Path(__file__).resolve().parents[2];inspect=runpy.run_path(str(r/'tools/check-private-commit-code.py'))['inspect']
def image(mode='valid'):
 names=['_madeira_private_commit_acquire','_madeira_private_commit_finish','_madeira_private_commit_retire','_madeira_private_commit_native_removed','_madeira_private_commit_reserved','_md_private_commit_debt','_ios_churn_medium_commit','_md_churn_medium_ready_plan','_ios_churn_adaptive_commit','_ios_churn_reservation_commit','_ios_churn_interior_commit','_ios_swap_commit','_ios_churn_recommit_zero','_md_churn_removed','_md_resource_growth_acquire','__madeira_ctl','_anon_mmap_fixed','_pthread_mutex_trylock','_pthread_mutex_lock']
 calls={n:[] for n in names}
 for n in ('_ios_churn_medium_commit','_ios_churn_adaptive_commit','_ios_churn_reservation_commit','_ios_churn_interior_commit','_ios_swap_commit'):calls[n]=['_madeira_private_commit_acquire','_anon_mmap_fixed','_madeira_private_commit_finish']
 calls['_madeira_private_commit_acquire']=['_pthread_mutex_trylock','_md_private_commit_debt']
 calls['_madeira_private_commit_finish']=['_madeira_private_commit_retire']
 calls['_madeira_private_commit_native_removed']=['_madeira_private_commit_retire']
 calls['_madeira_private_commit_reserved']=['_md_private_commit_debt']
 calls['_md_churn_removed']=['_madeira_private_commit_native_removed']
 calls['_md_resource_growth_acquire']=['_md_private_commit_debt']
 calls['__madeira_ctl']=['_md_resource_growth_acquire']
 calls['_ios_churn_recommit_zero']=['_anon_mmap_fixed']
 if mode=='no-GPU-debt':calls['_md_resource_growth_acquire']=[]
 if mode=='extra-reuse-charge':calls['_ios_churn_recommit_zero']+=['_madeira_private_commit_acquire']
 if mode=='blocking':calls['_madeira_private_commit_acquire']+=['_pthread_mutex_lock']
 if mode=='marker-only':names=names[6:]
 vm=0x100000000;raw=0x400;length=len(names)*64;symoff=raw+length;stroff=symoff+16*len(names);strings=bytearray(b'\0');indices=[]
 for name in names:indices.append(len(strings));strings+=name.encode()+b'\0'
 policy=b'private-lifetime-receipts-v1';total=stroff+len(strings)+len(policy)
 section=struct.pack('<16s16sQQIIIIIIII',b'__text',b'__TEXT',vm+raw,length,raw,2,0,0,0x80000400,0,0,0)
 segment=struct.pack('<II16sQQQQIIII',0x19,152,b'__TEXT',vm,total,0,total,5,5,1,0)+section
 commands=segment+struct.pack('<6I',2,24,symoff,len(names),stroff,len(strings));data=bytearray(total)
 data[:32]=struct.pack('<8I',0xfeedfacf,0x100000c,0,6,2,len(commands),0,0);data[32:32+len(commands)]=commands
 for index,name in enumerate(names):
  for i in range(0,64,4):struct.pack_into('<I',data,raw+index*64+i,0xd503201f)
  for i,target in enumerate(calls[name]):
   if target not in names:continue
   at=index*64+i*4;destination=names.index(target)*64;struct.pack_into('<I',data,raw+at,0x94000000|(((destination-at)//4)&0x3ffffff))
  struct.pack_into('<IBBHQ',data,symoff+16*index,indices[index],0xf,1,0,vm+raw+index*64)
 data[stroff:stroff+len(strings)]=strings;data[stroff+len(strings):]=policy;return bytes(data)
assert inspect(image())['graphicsDebt'][-1]=='_md_private_commit_debt'
for mode in ('no-GPU-debt','extra-reuse-charge','blocking','marker-only'):
 try:inspect(image(mode))
 except AssertionError:pass
 else:raise AssertionError('accepted invalid compiled contract '+mode)
print('PASS actual ARM64 Mach-O decoder: private CPU/GPU/retirement paths; rejects missing graphics debt, extra paid-reuse charge, blocking admission and marker-only image; metadata-only fixtures')
