#!/usr/bin/env python3
"""Prove loader cleanup and the WOW64 bridge in actual packaged machine code."""
import argparse,hashlib,importlib.util,json,re,runpy,subprocess,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def module(name,path):
 s=importlib.util.spec_from_file_location(name,path);v=importlib.util.module_from_spec(s);s.loader.exec_module(v);return v
native=module('loader_code',ROOT/'tools/check-native-srw-code.py');code=native.code
MANIFEST='arm64ec-windows/madeira-loader-cleanup.json'
FARMS={'aarch64-windows':'aarch64','arm64ec-windows':'arm64ec','i386-windows':'i386'}
FUNCTIONS={'LdrShutdownThread':'loader.o','RtlWaitOnAddress':'sync.o','RtlWakeAddressSingle':'sync.o','RtlWakeAddressAll':'sync.o'}
OWNED=('tools/build/stage-loader-thread-cleanup.py','tools/build/stage-loader-wow64.py',
 'tools/build/stage-address-wait-bridge.py','build/ntdll-unix/address_wait_abi.h',
 'tools/build/stage-native-counter-writes.py','tools/build/stage-wait-address-lifetime.py',
 'build/ntdll-unix/loader_progress_abi.h','build/ntdll-unix/registration_observation.h','tools/build/build-wow64-io.sh','build/wine-pe/build-ntdll.sh',
 'tools/build/stage-io-status-abi.py','build/ntdll-unix/io-status-abi.patch',
 'tools/check-loader-cleanup-package.py','tools/check-io-abi-package.py','tools/check-native-srw-code.py',
 'tools/check-security-compat-package.py','tools/check-system-programs.py')
STOCK=('dlls/ntdll/loader.c','dlls/ntdll/sync.c','dlls/ntdll/ntdll.spec','dlls/wow64/process.c','dlls/wow64/system.c',
 'dlls/wow64/wow64.spec','dlls/wow64/wow64_private.h','include/winternl.h')

def check(data,bridge=False,require_address=True):
 gate=runpy.run_path(str(ROOT/'tools/check-io-abi-package.py'))
 name=b'MadeiraLoaderBridgeABIV1' if bridge else b'MadeiraLoaderCleanupABIV1'
 magic=0x4d4c420100280060 if bridge else 0x4d4c430100000001
 gate['fex_arena_exports'](data,data_exports={name:magic},require_arena=False,allow_pe32=not bridge)
 if require_address:gate['fex_arena_exports'](data,data_exports={b'MadeiraAddressWaitBridgeABIV1' if bridge else b'MadeiraAddressWaitABIV1':0x4d57410100400001},require_arena=False,allow_pe32=not bridge)
 if bridge:
  native.Image(data,'aarch64-windows',required_export='MadeiraLoaderObservationForwardV1')
  gate['fex_arena_exports'](data,data_exports={b'MadeiraRegistrationBridgeABIV1':0x4d52420100400001},require_arena=False)

def inputs(repo):
 repo=Path(repo);result={p:code.digest(code.read(repo/p,2<<20)) for p in OWNED}
 # The IOSB owner temporarily edits WOW64 process.c during the build. Hash the
 # pinned stock input plus the owned overlay recipe, not an accidental live edit.
 for p in STOCK:
  stock=subprocess.check_output(['git','-C',str(repo/'wine'),'show','HEAD:'+p])
  result['wine/'+p]=code.digest(stock)
 return result

def proof(image,obj_path,farm,function):
 raw=code.read(obj_path,32<<20);obj=code.Code(raw)
 assert not obj.pe and obj.machine in ({0xaa64,0xa641} if farm=='arm64ec-windows' else {code.FARMS[farm]}),'wrong loader object ABI'
 p={'objectSHA256':code.digest(raw),'nativeRVA':image.native_target(FARMS[farm]),'function':obj.proof(obj.function(function))}
 verify_function(image,p,farm,function);return p

def verify_function(image,p,farm,function):
 assert set(p)=={'objectSHA256','nativeRVA','function'} and re.fullmatch('[0-9a-f]{64}',p['objectSHA256']),'invalid loader code receipt'
 f=p['function'];assert set(f)=={'symbol','code','mask'} and code.canonical(f['symbol'])==function,'wrong loader function'
 wanted,mask=bytes.fromhex(f['code']),bytes.fromhex(f['mask'])
 assert 8<=len(wanted)<=65536 and len(mask)==len(wanted) and set(mask)<={0,255},'invalid loader code extent'
 assert sum(bool(x) for x in mask)>=max(8,len(mask)//4),'insufficient relocation-free loader code'
 target=image.native_target(FARMS[farm]);assert p['nativeRVA']==target,'wrong loader export/native entry'
 actual=image.read(target,len(wanted),executable=True)
 assert bytes(a&b for a,b in zip(actual,mask))==wanted,'packaged loader function differs from rebuilt object'

def verify_payload(payload,repo=None):
 raw=payload[MANIFEST];m=json.loads(raw,object_pairs_hook=code.unique_object)
 assert set(m)=={'recipe','sources','images','compiled'} and m['recipe']==1,'invalid loader manifest'
 assert set(m['sources'])==set(OWNED)|{'wine/'+p for p in STOCK},'wrong loader source inventory'
 assert all(re.fullmatch('[0-9a-f]{64}',v) for v in m['sources'].values()),'invalid loader source hashes'
 if repo:assert m['sources']==inputs(repo),'loader recipe/source changed'
 expected={f+'/ntdll.dll' for f in FARMS}|{'aarch64-windows/wow64.dll'}
 assert set(m['images'])==expected and set(m['compiled'])==set(FARMS)|{'wow64-bridge','address-bridge'},'incomplete loader architecture coverage'
 for path in expected:
  data=payload[path];assert m['images'][path]=={'sha256':code.digest(data),'bytes':len(data)},'substituted loader/bridge image'
  check(data,bridge=path.endswith('wow64.dll'))
 for farm in FARMS:
  assert set(m['compiled'][farm])==set(FUNCTIONS),'missing cleanup/wait compiler proof'
  for function,p in m['compiled'][farm].items():verify_function(native.Image(payload[farm+'/ntdll.dll'],farm,required_export=function),p,farm,function)
 function='MadeiraLoaderObservationForwardV1'
 verify_function(native.Image(payload['aarch64-windows/wow64.dll'],'aarch64-windows',required_export=function),m['compiled']['wow64-bridge'],'aarch64-windows',function)
 function='MadeiraAddressWaitForwardV1'
 verify_function(native.Image(payload['aarch64-windows/wow64.dll'],'aarch64-windows',required_export=function),m['compiled']['address-bridge'],'aarch64-windows',function)
 return m

def verify_ipa(path,repo=None):
 with zipfile.ZipFile(path) as z:
  paths=[MANIFEST,*[f+'/ntdll.dll' for f in FARMS],'aarch64-windows/wow64.dll']
  payload={}
  for p in paths:
   entries=[i for i in z.infolist() if i.filename=='Payload/Madeira.app/'+p]
   assert len(entries)==1 and entries[0].file_size<=64<<20,'missing/duplicate/oversized packaged loader component'
   payload[p]=z.read(entries[0])
 return verify_payload(payload,repo)

def check_root(root,repo,build_root=None,write=False,ipa=None):
 root,repo=Path(root),Path(repo)
 paths=[*[f+'/ntdll.dll' for f in FARMS],'aarch64-windows/wow64.dll']
 payload={p:code.read(root/p) for p in paths}
 if write:
  assert build_root is not None,'real compiler object tree required'
  build_root=Path(build_root);compiled={}
  for farm in FARMS:
   compiled[farm]={}
   for fn,obj in FUNCTIONS.items():
    compiled[farm][fn]=proof(native.Image(payload[farm+'/ntdll.dll'],farm,required_export=fn),build_root/code.TREES[farm]/'dlls/ntdll'/farm/obj,farm,fn)
  fn='MadeiraLoaderObservationForwardV1'
  compiled['wow64-bridge']=proof(native.Image(payload['aarch64-windows/wow64.dll'],'aarch64-windows',required_export=fn),build_root/'build-macos/dlls/wow64/aarch64-windows/process.o','aarch64-windows',fn)
  fn='MadeiraAddressWaitForwardV1'
  compiled['address-bridge']=proof(native.Image(payload['aarch64-windows/wow64.dll'],'aarch64-windows',required_export=fn),build_root/'build-macos/dlls/wow64/aarch64-windows/system.o','aarch64-windows',fn)
  m={'recipe':1,'sources':inputs(repo),'images':{p:{'sha256':code.digest(b),'bytes':len(b)} for p,b in payload.items()},'compiled':compiled}
  dest=root/MANIFEST;pending=dest.with_suffix('.json.pending')
  assert not dest.is_symlink() and not pending.exists(),'unowned loader receipt output'
  with pending.open('x') as f:json.dump(m,f,sort_keys=True,indent=2);f.write('\n')
  pending.replace(dest)
 payload[MANIFEST]=code.read(root/MANIFEST,2<<20)
 m=verify_payload(payload,repo)
 if ipa:
  with zipfile.ZipFile(ipa) as z:
   for p,b in payload.items():assert z.read('Payload/Madeira.app/'+p)==b,'app/IPA loader mismatch'
 print('PASS A64/ARM64EC/I386 cleanup + real ARM64 WOW64 bridge: initialized ABI DATA, object-to-linked RX code and source/package receipts')
 return m

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--image',type=Path);p.add_argument('--bridge-image',type=Path);p.add_argument('--ipa',type=Path);p.add_argument('--root',type=Path);p.add_argument('--repo-root',type=Path);p.add_argument('--build-root',type=Path);p.add_argument('--write',action='store_true');a=p.parse_args()
 if a.image:check(a.image.read_bytes())
 elif a.bridge_image:check(a.bridge_image.read_bytes(),True)
 elif a.root:check_root(a.root,a.repo_root or ROOT,a.build_root,a.write,a.ipa)
 elif a.ipa:verify_ipa(a.ipa,a.repo_root);print('PASS packaged cleanup in all 3 ABIs and actual WOW64 forwarding code')
 else:p.error('provide image, bridge-image, root or IPA')
