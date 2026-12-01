#!/usr/bin/env python3
"""Normal metadata/producer fixtures; no faults, protected pages or guest execution."""
from pathlib import Path
import importlib.util,os,re,runpy,subprocess,tempfile,zipfile
ROOT=Path(__file__).resolve().parents[2]
CC=os.environ.get('CC','cc')
def function(text,signature):
 a=text.index(signature);b=text.index('{',a);depth=0
 for token in re.finditer(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[{}]',text[b:],re.S):
  if token[0]=='{':depth+=1
  elif token[0]=='}':
   depth-=1
   if not depth:return text[a:b+token.end()]
 raise ValueError('function boundary')
bridge=runpy.run_path(str(ROOT/'tools/build/stage-loader-wow64.py'))
stock={p:(ROOT/'wine'/p).read_text() for p in bridge['FILES']}
staged=bridge['stage'](stock)
assert 'case (PROCESSINFOCLASS)MADEIRA_LOADER_PROGRESS_CLASS:' in staged['dlls/wow64/process.c']
assert 'case (PROCESSINFOCLASS)MADEIRA_LOADER_WAIT_CLASS:' in staged['dlls/wow64/process.c']
assert 'MADEIRA_LOADER_PROGRESS_CLASS' not in stock['dlls/wow64/process.c']
PRE=r'''
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define WINAPI
#define C_ASSERT(x) _Static_assert(x,"wire contract")
#define CHECK(x) do{if(!(x)){fprintf(stderr,"metadata contract line %d: %s\n",__LINE__,#x);exit(2);}}while(0)
typedef uint32_t ULONG,UINT,NTSTATUS,PROCESSINFOCLASS;typedef uintptr_t ULONG_PTR;typedef void*HANDLE;
#define STATUS_INFO_LENGTH_MISMATCH 0xc0000004u
#define STATUS_INVALID_PARAMETER 0xc000000du
#define STATUS_INVALID_HANDLE 0xc0000008u
#define STATUS_INVALID_INFO_CLASS 0xc0000003u
#define NtCurrentProcess() ((HANDLE)(intptr_t)-1)
static struct{struct{HANDLE UniqueThread;}ClientId;}teb={{(HANDLE)0x214}};
#define NtCurrentTeb() (&teb)
static uintptr_t wow_guest_base=0x7200000000ull;
static void*guest_ptr32(ULONG p){return p?(void*)(wow_guest_base+p):NULL;}
#include "loader_progress_abi.h"
#include "registration_observation.h"
static unsigned calls;static struct madeira_loader_observation received;
static struct madeira_loader_wait_observation detail;
static struct madeira_registration_observation registration;
static NTSTATUS NtSetInformationProcess(HANDLE h,PROCESSINFOCLASS c,void*p,unsigned n){CHECK(h==NtCurrentProcess());calls++;
 if(c==MADEIRA_LOADER_PROGRESS_CLASS){CHECK(n==40);memcpy(&received,p,n);}else if(c==MADEIRA_REGISTRATION_CLASS){CHECK(n==64);memcpy(&registration,p,n);}else{CHECK(c==MADEIRA_LOADER_WAIT_CLASS&&n==96);memcpy(&detail,p,n);}return 0x102u;}
'''
POST=r'''
int main(void){
 struct madeira_loader_observation r={40,1,2,0,0x214,0x220,0x214,1,0xfffc91d8},before=r;
 CHECK(MadeiraLoaderObservationForwardV1(NtCurrentProcess(),MADEIRA_LOADER_PROGRESS_CLASS,&r,40)==0x102u);
 CHECK(calls==1&&received.lock==0x72fffc91d8ull&&received.classification==0x10001&&memcmp(&r,&before,40)==0);
 r.version=2;CHECK(MadeiraLoaderObservationForwardV1(NtCurrentProcess(),MADEIRA_LOADER_PROGRESS_CLASS,&r,40)==STATUS_INVALID_PARAMETER);r=before;
 r.size=39;CHECK(MadeiraLoaderObservationForwardV1(NtCurrentProcess(),MADEIRA_LOADER_PROGRESS_CLASS,&r,40)==STATUS_INVALID_PARAMETER);r=before;
 r.tid=0x220;CHECK(MadeiraLoaderObservationForwardV1(NtCurrentProcess(),MADEIRA_LOADER_PROGRESS_CLASS,&r,40)==STATUS_INVALID_PARAMETER);r=before;
 r.lock=0x100000000ull;CHECK(MadeiraLoaderObservationForwardV1(NtCurrentProcess(),MADEIRA_LOADER_PROGRESS_CLASS,&r,40)==STATUS_INVALID_PARAMETER);r=before;
 CHECK(MadeiraLoaderObservationForwardV1(NtCurrentProcess(),MADEIRA_LOADER_PROGRESS_CLASS,&r,39)==STATUS_INFO_LENGTH_MISMATCH);
 CHECK(calls==1);
 struct madeira_loader_wait_observation q={.size=96,.version=1,.event=2,.tid=0x214,.width=2,.abi=32,.flags=1,
 .address=0x79924102,.queue=0xfffa0000,.copy=0xfff90000,.caller=0xfff41234,.entry=0x13340000,.compare_value=2,.observed_value=2};
 CHECK(MadeiraLoaderObservationForwardV1(NtCurrentProcess(),MADEIRA_LOADER_WAIT_CLASS,&q,96)==0x102u);
 CHECK(detail.address==0x7279924102ull&&detail.queue==0x72fffa0000ull&&detail.copy==0x72fff90000ull&&detail.caller==0x72fff41234ull&&detail.entry==0x7213340000ull);
 CHECK(detail.compare_value==2&&detail.observed_value==2&&q.address==0x79924102&&calls==2);
 q.caller=0x100000000ull;CHECK(MadeiraLoaderObservationForwardV1(NtCurrentProcess(),MADEIRA_LOADER_WAIT_CLASS,&q,96)==STATUS_INVALID_PARAMETER);
 CHECK(calls==2);
 struct madeira_registration_observation rr={.size=64,.version=1,.event=1,.tid=0x214,.build_machine=0x14c,.status=0xc000007b,.error=193};
 CHECK(MadeiraLoaderObservationForwardV1(NtCurrentProcess(),MADEIRA_REGISTRATION_CLASS,&rr,64)==0x102u && registration.status==0xc000007b && registration.build_machine==0x14c && registration.error==193 && calls==3);
 rr.tid=0x220;CHECK(MadeiraLoaderObservationForwardV1(NtCurrentProcess(),MADEIRA_REGISTRATION_CLASS,&rr,64)==STATUS_INVALID_PARAMETER&&calls==3);
 puts("PASS actual WOW64 forwarding: 40/96-byte records, live-window pointer conversion, numeric payload unchanged, identity/version/length rejection and actual native status");return 0;}
'''
with tempfile.TemporaryDirectory(prefix='loader-wow64-metadata-') as temp:
 d=Path(temp)
 def compile_run(text,name='case'):
  p=d/(name+'.c');p.write_text(text)
  subprocess.run([CC,'-std=gnu11','-I'+str(ROOT/'build/ntdll-unix'),str(p),'-o',str(d/name)],check=True)
  subprocess.run([str(d/name)],check=True)
 compile_run(PRE+function(staged['dlls/wow64/process.c'],'NTSTATUS WINAPI MadeiraLoaderObservationForwardV1(')+POST)
 # Exercise the actual syscall's argument decoder and inserted cases, not an
 # invented wrapper whose conditions might be absent from the real caller.
 signature='NTSTATUS WINAPI wow64_NtSetInformationProcess( UINT *args )'
 actual=function(staged['dlls/wow64/process.c'],signature)
 original=function(stock['dlls/wow64/process.c'],signature)
 start=actual.index('    case (PROCESSINFOCLASS)MADEIRA_LOADER_PROGRESS_CLASS:')
 end=actual.index('    case ProcessDefaultHardErrorMode:',start)
 prolog=actual[:actual.index('    switch (class)')]
 assert prolog==original[:original.index('    switch (class)')]
 decoder=r'''
typedef unsigned UINT;
static void *fixture_ptr;
static HANDLE get_handle(UINT **a){return (HANDLE)(intptr_t)(int)*(*a)++;}
static ULONG get_ulong(UINT **a){return *(*a)++;}
static void *get_ptr(UINT **a){assert(*(*a)++==0x1234);return fixture_ptr;}
'''.replace('assert(', 'CHECK(')
 cases=actual[start:end]
 main=r'''
int main(void){struct madeira_loader_observation r={40,1,2,0,0x214,0x220,0x214,1,0xfffc91d8};fixture_ptr=&r;
 UINT args[]={0xffffffffu,MADEIRA_LOADER_PROGRESS_CLASS,0x1234,40};
 CHECK(wow64_NtSetInformationProcess(args)==0x102 && calls==1 && received.lock==0x72fffc91d8ull);
 args[3]=39;CHECK(wow64_NtSetInformationProcess(args)==STATUS_INFO_LENGTH_MISMATCH && calls==1);
 args[1]=0x4d4c47ff;CHECK(wow64_NtSetInformationProcess(args)==STATUS_INVALID_INFO_CLASS && calls==1);
 puts("PASS real WOW64 dispatcher prolog/cases: current handle, translated buffer, exact byte length; unrelated private classes stay unsupported");}
'''
 compile_run(PRE+decoder+function(staged['dlls/wow64/process.c'],'NTSTATUS WINAPI MadeiraLoaderObservationForwardV1(')+prolog+'    switch(class){\n'+cases+'    default:return STATUS_INVALID_INFO_CLASS;\n    }\n}\n'+main,'dispatcher')
 p=d/'layout.c';p.write_text('#include "loader_progress_abi.h"\n_Static_assert(sizeof(struct madeira_loader_observation)==40,"v1");\n_Static_assert(sizeof(struct madeira_loader_wait_observation)==96,"wait");\n')
 for arch in ['-m32','-m64']:subprocess.run([CC,arch,'-std=gnu11','-fsyntax-only','-I'+str(ROOT/'build/ntdll-unix'),str(p)],check=True)
 print('PASS exact wire sizes under 32/64-bit compilation (no captured instructions executed)')
 # Owned nested source transaction retains unrelated parent/IOSB edits.
 wine=d/'wine';backup=d/'backup'
 for path,text in stock.items():
  p=wine/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text+'\n/* parent overlay retained */\n')
 before={path:(wine/path).read_bytes() for path in stock}
 bridge['apply'](wine,backup);bridge['restore'](wine,backup)
 assert all((wine/p).read_bytes()==b for p,b in before.items())
 print('PASS WOW64 source transaction restores the exact parent overlay')

# Real shipped baseline proves this was an architecture omission, not an old IPA.
old=ROOT.parent/'madeira-run29-delivery/public-Madeira.ipa'
gate=runpy.run_path(str(ROOT/'tools/check-loader-cleanup-package.py'))
if old.exists():
 with zipfile.ZipFile(old) as z:
  for arch in ['aarch64','arm64ec']:gate['check'](z.read('Payload/Madeira.app/'+arch+'-windows/ntdll.dll'),require_address=False)
  try:gate['check'](z.read('Payload/Madeira.app/i386-windows/ntdll.dll'))
  except AssertionError:pass
  else:raise AssertionError('old i386 cleanup unexpectedly present')
  try:gate['check'](z.read('Payload/Madeira.app/aarch64-windows/wow64.dll'),True)
  except AssertionError:pass
  else:raise AssertionError('old private bridge unexpectedly present')
 print('BASELINE actual Run29 IPA: A64/EC cleanup present, i386 cleanup and WOW64 forwarding capability absent')
build=(ROOT/'tools/build/build-wow64-io.sh').read_text()
for token in ['--bridge-image','i386-windows/loader.o','i386-windows/sync.o','aarch64-windows/process.o','stage-loader-thread-cleanup.py']:assert token in build,token
assert build.index('stage-loader-thread-cleanup.py" restore')<build.index('"$WAIT_STAGE" restore')
print('PASS actual build path forces all affected objects and restores nested overlays in reverse')
