#!/usr/bin/env python3
"""Verify actual COFF initializer code, source recipe, and both shipping CPUs.
This is metadata inspection, never execution of PE/captured instructions.
"""
from pathlib import Path
import argparse,hashlib,importlib.util,json,struct,subprocess,tempfile,zipfile
R=Path(__file__).resolve().parents[1]
NAME=b'_ZN3FEX7Windows12CallRetStack16InitializeThreadEPN7FEXCore4Core19InternalThreadStateE'
POLICY=b'policy=fresh-anon-no-scan-v1'
PATHS={'wow64':'aarch64-windows/xtajit.dll','arm64ec':'arm64ec-windows/xtajit64.dll'}
MANIFEST='arm64ec-windows/madeira-callret-init.json'
INPUTS=('build/fex-compat/callret-demand-zero.patch','tools/build/stage-fex-compat.py','tools/build/build-fex-pe-compat.sh','tools/check-fex-callret-package.py')
def digest(b):return hashlib.sha256(b).hexdigest()
def inspect(data, require_policy=True):
 if require_policy: assert POLICY in data and b'initializer-payload-read=0' in data,'missing compiled callret demand-zero producer'
 pe=struct.unpack_from('<I',data,0x3c)[0];assert data[pe:pe+4]==b'PE\0\0'
 sections=struct.unpack_from('<H',data,pe+6)[0];sym,n=struct.unpack_from('<II',data,pe+12);opt=struct.unpack_from('<H',data,pe+20)[0]
 assert 0<n<1000000 and sym+18*n+4<=len(data),'initializer COFF symbols unavailable'
 table=pe+24+opt;sec=[]
 for i in range(sections):
  s=table+40*i;vsize,rva,rawsize,raw=struct.unpack_from('<IIII',data,s+8);flags=struct.unpack_from('<I',data,s+36)[0]
  sec.append((rva,raw,rawsize,flags))
 strings=sym+18*n;string_size=struct.unpack_from('<I',data,strings)[0];assert strings+string_size<=len(data)
 entries=[];i=0
 while i<n:
  pos=sym+18*i;name=data[pos:pos+8]
  if name[:4]==bytes(4):
   off=strings+struct.unpack_from('<I',name,4)[0];assert strings<=off<strings+string_size;name=data[off:data.index(0,off,strings+string_size)]
  else:name=name.rstrip(b'\0')
  value,section,typ,storage,aux=struct.unpack_from('<IhHBB',data,pos+8)
  if typ==32 and 0<section<=len(sec):entries.append((name,value,section))
  i+=1+aux
 target={(v,s) for name,v,s in entries if name.lstrip(b'#')==NAME};assert len(target)==1,'actual initializer not uniquely defined'
 value,section=target.pop();rva,raw,rawsize,flags=sec[section-1];assert flags&0x60000000==0x60000000 and not flags&0x80000000
 end=min(v for _,v,s in entries if s==section and v>value);assert 32<=end-value<=16384 and end<=rawsize
 code=data[raw+value:raw+end];assert len(code)%4==0
 analysis=validate_code(code)
 return {'imageSHA256':digest(data),'bytes':len(data),'initializerRVA':rva+value,'initializerBytes':len(code),'initializerSHA256':digest(code),**analysis}
def validate_code(code):
 words=[struct.unpack_from('<I',code,p)[0] for p in range(0,len(code),4)]
 edges={};back=[]
 for off,w in enumerate(words):
  bits=None;unconditional=False
  if w&0xff000010==0x54000000:bits=(w>>5)&0x7ffff;shift=19
  elif w&0x7e000000==0x34000000:bits=(w>>5)&0x7ffff;shift=19
  elif w&0x7e000000==0x36000000:bits=(w>>5)&0x3fff;shift=14
  elif w&0xfc000000==0x14000000:bits=w&0x3ffffff;shift=26;unconditional=True
  terminal=(w&0xfffffc1f in (0xd65f0000,0xd61f0000)) # RET/BR, not a call
  targets=[] if terminal or unconditional else [off+1]
  if bits is not None:
   delta=(bits^(1<<(shift-1)))-(1<<(shift-1));dest=off+delta
   targets.append(dest)
   if delta<0 and 0<=dest<off:back.append((off,dest))
  edges[off]=[p for p in targets if 0<=p<len(words)]
 def reaches(start,target):
  pending=[start];seen=set()
  while pending:
   at=pending.pop()
   if at==target:return True
   if at in seen:continue
   seen.add(at);pending.extend(edges[at])
  return False
 # A backward edge is not necessarily a loop: the compiler can place a cold
 # block after its continuation. Reject actual reachable cycles, not layout.
 atomic_edges=0;acyclic=0
 for off,dest in back:
  if not reaches(0,off) or not reaches(dest,off):acyclic+=1;continue
  window=words[dest:off]
  exclusive=[w for w in window if w&0x3f000000==0x08000000]
  assert len(window)<=8 and len(exclusive)>=2 and words[off]&0x7e000000 in (0x34000000,0x36000000), 'payload scan/backwards non-atomic control-flow cycle in compiled initializer'
  atomic_edges+=1
 return {'backwardsEdges':'acyclic-or-exclusive-atomic-only','atomicRetryEdges':atomic_edges,'acyclicBackwardEdges':acyclic}

def source_inputs(root):
 spec=importlib.util.spec_from_file_location('callret_stage',root/'tools/build/stage-fex-compat.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);m.stage(d,root/'FEX','both');p='Source/Windows/Common/CallRetStack.h'
  assert p in m.files_for('wow64') and p in m.files_for('arm64ec')
  sources={'original':digest((root/'FEX'/p).read_bytes()),'staged':digest((d/p).read_bytes())}
 return {'sourceRevision':subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD'],text=True).strip(),'FEX':subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD:FEX'],text=True).strip(),'inputs':{p:digest((root/p).read_bytes()) for p in INPUTS},'callretHeader':sources}
def check(root,ipa=None,write=False,transaction=None):
 if write:
  assert transaction is not None
  state=json.loads((transaction/'manifest.json').read_text());h='Source/Windows/Common/CallRetStack.h'
  assert h in state['after'];sources={'sourceRevision':subprocess.check_output(['git','rev-parse','HEAD'],cwd=R,text=True).strip(),'FEX':subprocess.check_output(['git','rev-parse','HEAD:FEX'],cwd=R,text=True).strip(),'inputs':{p:digest((R/p).read_bytes()) for p in INPUTS},'callretHeader':{'original':digest((transaction/'originals'/h).read_bytes()),'staged':state['after'][h]}}
 else:sources=source_inputs(R)
 expected=dict(schema='madeira-callret-demand-zero-v1',policy=POLICY.decode().split('=')[1],sources=sources,modules={k:inspect((root/v).read_bytes()) for k,v in PATHS.items()})
 manifest=root/MANIFEST
 if write:manifest.write_text(json.dumps(expected,sort_keys=True,indent=2)+'\n')
 else:
  actual=json.loads(manifest.read_text());assert actual==expected,'stale callret initializer source/compiled receipt'
 if ipa:
  with zipfile.ZipFile(ipa) as z:
   for name in (*PATHS.values(),MANIFEST):assert z.read('Payload/Madeira.app/'+name)==(root/name).read_bytes(),'stale IPA callret implementation'
 print('PASS actual WOW64/ARM64EC noinline initializer code has no payload-scan loop; exact staged source, binary/code hashes and package copies',json.dumps(expected['modules'],sort_keys=True))
 return expected
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--root',type=Path,required=True);p.add_argument('--ipa',type=Path);p.add_argument('--write',action='store_true');p.add_argument('--transaction',type=Path);a=p.parse_args();check(a.root,a.ipa,a.write,a.transaction)
