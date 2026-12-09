#!/usr/bin/env python3
"""Non-executable PE/Mach-O metadata fixtures; no target code is loaded/run."""
from pathlib import Path
import runpy,struct
R=Path(__file__).resolve().parents[2];gate=runpy.run_path(str(R/'tools/check-dxmt-upload-code.py'));POLICY=gate['POLICY']
def pe(machine,called=True,defined=True):
 data=bytearray(0xa00);data[:2]=b'MZ';struct.pack_into('<I',data,0x3c,0x80);data[0x80:0x84]=b'PE\0\0'
 struct.pack_into('<HHIIIHH',data,0x84,machine,1,0,0x400,2,0,0)
 struct.pack_into('<8sIIIIIIHHI',data,0x98,b'.text',128,0x1000,128,0x200,0,0,0,0,0x60000020)
 names=[b'ResourceInitializer_prepareUploadLocked',b'Ring_rewind_completed_tail'];strings=bytearray(b'\0\0\0\0')
 for i,name in enumerate(names):
  offset=len(strings);strings+=name+b'\0';data[0x400+18*i:0x408+18*i]=struct.pack('<II',0,offset)
  struct.pack_into('<IhHBB',data,0x408+18*i,64*i,1 if defined or i==0 else 0,32,2,0)
 struct.pack_into('<I',strings,0,len(strings));data[0x424:0x424+len(strings)]=strings
 if called:
  if machine==0x14c:data[0x200:0x205]=b'\xe8'+struct.pack('<i',59)
  else:struct.pack_into('<I',data,0x200,0x94000010)
 struct.pack_into('<I',data,0x240,0xd65f03c0)
 data.extend(POLICY);return bytes(data)
def macho(called=True,defined=True,helper=True,caller_constant=False,caller_data_only=False):
 data=bytearray(0xa00);vm=0x100000000
 section=lambda name,addr,size,off,flags:struct.pack('<16s16sQQIIIIIIII',name,b'__TEXT',addr,size,off,2,0,0,flags,0,0,0)
 segment=struct.pack('<II16sQQQQIIII',0x19,232,b'__TEXT',vm-0x200,0x1000,0,len(data),5,5,2,0)
 segment+=section(b'__text',vm,128,0x200,0x80000400)+section(b'__const',vm+0x400,len(POLICY),0x600,0)
 names=[b'_ResourceInitializer_prepareUploadLocked',b'_Ring_rewind_completed_tail' if helper else b'_old_helper',b'_contract_ResourceInitializer_initWithData' if caller_constant else b'_contract_rewind_completed_tail'];strings=bytearray(b'\0');offsets=[]
 for name in names:offsets.append(len(strings));strings+=name+b'\0'
 commands=segment+struct.pack('<6I',2,24,0x700,3,0x780,len(strings))
 data[:32]=struct.pack('<8I',0xfeedfacf,0x100000c,0,6,2,len(commands),0,0);data[32:32+len(commands)]=commands
 for i in range(3):
  is_data=i==2 or (i==0 and caller_data_only)
  struct.pack_into('<IBBHQ',data,0x700+16*i,offsets[i],0xe if defined or i!=1 else 1,2 if is_data else 1,0,vm+(0x400 if is_data else i*64))
 data[0x780:0x780+len(strings)]=strings;data[0x600:0x600+len(POLICY)]=POLICY
 if called:struct.pack_into('<I',data,0x200,0x94000010)
 struct.pack_into('<I',data,0x240,0xd65f03c0);return bytes(data)
for machine in (0xaa64,0x8664,0x14c):
 assert gate['inspect'](pe(machine))['policy']=='completed-tail-v1'
 for data in (pe(machine,called=False),pe(machine,defined=False),pe(machine).replace(POLICY,b'old-policy')):
  try:gate['inspect'](data)
  except (AssertionError,ValueError):pass
  else:raise AssertionError('stale PE producer accepted')
assert gate['inspect'](macho())['policy']=='completed-tail-v1'
# Real native images also contain method-local data with initWithData in its
# symbol name. It must neither hide a real caller nor serve as caller proof.
assert gate['inspect'](macho(caller_constant=True))['policy']=='completed-tail-v1'
for data in (macho(called=False),macho(defined=False),macho(helper=False),macho().replace(POLICY,b'old-policy'),macho(called=False,caller_constant=True),macho(caller_data_only=True)):
 try:gate['inspect'](data)
 except (AssertionError,ValueError):pass
 else:raise AssertionError('stale native producer accepted')
print('PASS compiled upload contract: A64/ARM64EC/i386 and native direct callers, actual text implementation; marker-only, data-symbol, undefined and uncalled producers rejected; no fixture code executed')
