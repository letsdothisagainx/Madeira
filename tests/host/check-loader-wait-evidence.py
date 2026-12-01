#!/usr/bin/env python3
"""Normal-input source fixtures: no faults, protected pages or target suspension."""
from pathlib import Path
import ast,os,re,runpy,subprocess,tempfile
ROOT=Path(__file__).resolve().parents[2];CC=os.environ.get('CC','cc')
def function(text,signature):
 a=text.index(signature);b=text.index('{',a);depth=0
 for t in re.finditer(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[{}]',text[b:],re.S):
  if t[0]=='{':depth+=1
  elif t[0]=='}':
   depth-=1
   if not depth:return text[a:b+t.end()]
 raise ValueError('function boundary')
loader=runpy.run_path(str(ROOT/'tools/build/stage-loader-thread-cleanup.py'))
wait=runpy.run_path(str(ROOT/'tools/build/stage-wait-address-lifetime.py'))
stock={p:(ROOT/'wine'/p).read_text() for p in loader['FILES']}
inputs=dict(stock);inputs['dlls/ntdll/sync.c']=wait['stage'](inputs['dlls/ntdll/sync.c'])
staged=loader['stage'](inputs);sync=staged['dlls/ntdll/sync.c']
assert wait['NEW'] in sync and wait['OLD'] not in sync
init=function(staged['dlls/ntdll/loader.c'],'void loader_init(')
assert init.index('madeira_loader_phase(7)')<init.index('RtlEnterCriticalSection')<init.index('madeira_loader_phase(8)')
assert init.index('madeira_loader_phase(9)')<init.index('thread_attach();')
assert init.index('madeira_loader_phase(10)')<init.rindex('RtlLeaveCriticalSection')<init.index('madeira_loader_phase(11)')
# Read only a literal prelude from the historical fixture. Its paused-waker,
# timeout matrix, sanitizers, threads and executables are never invoked here.
tree=ast.parse((ROOT/'tests/host/check-wait-address-lifetime.py').read_text())
pre=ast.literal_eval(next(n.value for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='PRELUDE' for t in n.targets)))
a='static struct{void*Instrumentation[12];struct{void*UniqueThread;}ClientId;}teb;'
b='''typedef unsigned long long ULONGLONG;typedef unsigned PROCESSINFOCLASS;
typedef struct{HANDLE OwningThread;}RTL_CRITICAL_SECTION;
static RTL_CRITICAL_SECTION loader_lock={(HANDLE)4};
typedef unsigned short WCHAR;typedef struct{unsigned short Length;WCHAR*Buffer;}UNICODE_STRING;
static struct{UNICODE_STRING ImagePathName;}params;
ULONG MadeiraUIWaitThreadV1;
static struct{RTL_CRITICAL_SECTION*LoaderLock;typeof(params)*ProcessParameters;}peb={&loader_lock,&params};
static struct{void*Instrumentation[12];struct{void*UniqueThread;}ClientId;typeof(peb)*Peb;ULONG LastErrorValue,LastStatusValue;}teb={.ClientId={(HANDLE)4},.Peb=&peb,.LastErrorValue=123,.LastStatusValue=456};'''
assert a in pre;pre=pre.replace(a,b)
a=function(pre,'static NTSTATUS NtWaitForAlertByThreadId(')
pre=pre.replace(a,'''void WINAPI RtlWakeAddressSingle(const void*);
static NTSTATUS NtWaitForAlertByThreadId(const void*a,const LARGE_INTEGER*t){(void)t;RtlWakeAddressSingle(a);return STATUS_ALERTED;}''')
# Atomic operations remain the production queue primitives; these are ordinary
# metadata variables, not guest mappings or captured instruction bytes.
pre+='''
#define NtCurrentProcess() ((HANDLE)(intptr_t)-1)
#define InterlockedExchangePointer(p,v) __atomic_exchange_n(p,v,__ATOMIC_SEQ_CST)
#define ReadPointerAcquire(p) __atomic_load_n(p,__ATOMIC_ACQUIRE)
static NTSTATUS NtSetInformationProcess(HANDLE,PROCESSINFOCLASS,void*,ULONG);
#define MADEIRA_LOADER_PE 1
#include "fixture_loader_progress.h"
static struct madeira_loader_wait_observation rows[64];static unsigned row_n;
'''
helpers=sync[sync.index('struct futex_entry\n'):sync.index('/***********************************************************************\n *           RtlWaitOnAddress',sync.index('struct futex_entry\n'))]
pre+=helpers+'''
static NTSTATUS NtQuerySystemInformation(SYSTEM_INFORMATION_CLASS c,void*p,ULONG n,ULONG*l){(void)c;(void)p;(void)n;(void)l;return 0xc0000003;}
static NTSTATUS NtSetInformationProcess(HANDLE h,PROCESSINFOCLASS c,void*p,ULONG n){assert(h==NtCurrentProcess()&&c==MADEIRA_LOADER_WAIT_CLASS&&n==96);assert(!get_futex_queue((const void*)(uintptr_t)((struct madeira_loader_wait_observation*)p)->address)->lock);assert(row_n<64);rows[row_n++]=*(struct madeira_loader_wait_observation*)p;teb.LastErrorValue=999;teb.LastStatusValue=888;return 3;}
'''
body='\n'.join(function(sync,s) for s in ['NTSTATUS WINAPI RtlWaitOnAddress(','void WINAPI RtlWakeAddressSingle(','void WINAPI RtlWakeAddressAll('])
post=r'''
int main(void){
 for(unsigned width=1;width<=8;width*=2){
  uint64_t value=2,comparison=2;row_n=0;atomic_store(&alerts,0);
  NTSTATUS result=RtlWaitOnAddress(&value,&comparison,width,NULL);
  assert(result==STATUS_SUCCESS&&list_empty(&get_futex_queue(&value)->queue));
  assert(row_n==4&&rows[0].event==1&&rows[1].event==2&&rows[2].event==5&&rows[3].event==3);
  assert(rows[1].compare_value==2&&rows[1].observed_value==2&&rows[1].flags==1&&rows[1].width==width);
  assert(rows[1].queue==(uintptr_t)get_futex_queue(&value)&&rows[1].copy==(uintptr_t)futex_queues&&rows[1].entry&&rows[1].caller);
  assert(atomic_load(&alerts)==1&&teb.LastErrorValue==123&&teb.LastStatusValue==456&&value==2);
 }
 uint64_t value=3,comparison=2;row_n=0;
 assert(RtlWaitOnAddress(&value,&comparison,4,NULL)==STATUS_SUCCESS);
 assert(row_n==2&&rows[1].event==3&&rows[1].observed_value==3&&rows[1].compare_value==2);
 assert(RtlWaitOnAddress(&value,&comparison,3,NULL)==STATUS_INVALID_PARAMETER);
 loader_lock.OwningThread=(HANDLE)8;row_n=0;memset((void*)madeira_wait_addresses,0,sizeof(madeira_wait_addresses));
 assert(RtlWaitOnAddress(&value,&comparison,4,NULL)==STATUS_SUCCESS&&row_n==0);
 loader_lock.OwningThread=(HANDLE)8;MadeiraUIWaitThreadV1=4;row_n=0;value=2;comparison=2;
 assert(RtlWaitOnAddress(&value,&comparison,2,NULL)==STATUS_SUCCESS);
 assert(row_n==4&&rows[0].event==8&&rows[1].event==2&&rows[1].flags==3&&rows[2].event==5&&rows[3].event==3);
 row_n=0;value=3;assert(RtlWaitOnAddress(&value,&comparison,2,NULL)==STATUS_SUCCESS&&row_n==0);
 puts("PASS targeted UI main wait records without loader ownership; mismatch has no observer calls; real wait/wake result and stack join unchanged");
 puts("PASS actual staged wait/wake: original status/bytes and lifetime join, sizes 1/2/4/8, mismatch/invalid size, existing comparison values only, fixed metadata outside queue lock, caller status restored, foreign-loader-owner not observed");return 0;
}
'''
server=(ROOT/'build/ntdll-unix/server_ios.c').read_text()
native_pre=r'''
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#define STATUS_SUCCESS 0
#define STATUS_RETRY 3
#define STATUS_INVALID_PARAMETER 2
typedef unsigned NTSTATUS;
typedef struct{void*Peb;struct{void*UniqueProcess,*UniqueThread;}ClientId;}TEB;
static TEB t={(void*)0x7200310000,{(void*)0x98,(void*)0x214}};
#define NtCurrentTeb() (&t)
#include "loader_watch.h"
static unsigned md_ui_armed;
static uint64_t ios_evidence_now(void){return 123456;}
static uint64_t ios_wow_base_for_peb(void*p){return p==t.Peb?0x7200000000ull:0;}
int ios_address_queue_valid(uintptr_t p){return p==0x12340000;}
static uint64_t ios_thread_process_try_observation_lease(void*p,unsigned pid){return p==t.Peb&&pid==0x98?7:0;}
static void pthread_threadid_np(void*p,uint64_t*out){(void)p;*out=6789;errno=EINVAL;}
static int md_loader_host_pointer(uint64_t base,uint64_t p){return !p||(p>=base&&p-base<0x100000000ull);}
'''
native_body='\n'.join(function(server,s) for s in ['NTSTATUS ios_loader_wait_observe(','void ios_loader_alert_observe(','void ios_loader_alert_kernel(','void ios_loader_alert_park('])
native_post=r'''
int main(void){struct madeira_loader_wait_observation r={.size=96,.version=1,.event=1,.tid=0x214,.width=2,.abi=32,.address=0x7279924102ull};struct md_wait_state out;
 if(ios_loader_wait_observe(&r,96)!=0||md_wait_snapshot((uintptr_t)t.Peb,7,0x214,&out)!=1)return 2;
 if(out.native!=6789||out.window!=0x7200000000ull||out.ns!=123456||out.tid!=0x214)return 3;
 errno=EBADF;ios_loader_alert_park((void*)r.address,(void*)0x1234);if(errno!=EBADF)return 4;
 t.ClientId.UniqueThread=(void*)0x220;errno=EBADF;ios_loader_alert_observe(0x214,0,1);if(errno!=EBADF)return 5;
 if(md_wait_snapshot((uintptr_t)t.Peb,7,0x214,&out)!=1||out.alerts!=1||out.issued!=1||out.waker_tid!=0x220||out.kernel_entry!=0x1234)return 6;
 errno=EBADF;ios_loader_alert_kernel(0x214,-1,EINVAL,1);if(errno!=EBADF)return 10;
 if(md_wait_snapshot((uintptr_t)t.Peb,7,0x214,&out)!=1||!out.kernel_known||out.kernel_result!=-1||out.kernel_errno!=EINVAL)return 11;
 t.ClientId.UniqueThread=(void*)0x214;r.address=0x7379924102ull;if(ios_loader_wait_observe(&r,96)!=STATUS_INVALID_PARAMETER)return 7;
 r.address=0x7279924102ull;r.tid=0x220;if(ios_loader_wait_observe(&r,96)!=STATUS_INVALID_PARAMETER)return 8;
 r.tid=0x214;r.flags=7;r.queue=0x12340000;r.entry=0x55550000;
 if(ios_loader_wait_observe(&r,96)!=0)return 12;
 r.queue++;if(ios_loader_wait_observe(&r,96)!=STATUS_INVALID_PARAMETER)return 13;
 if(sizeof(md_wait_states)+sizeof(md_loader_states)+sizeof(md_loader_waits)>16384)return 9;
 puts("PASS actual native receiver: ABI/window/identity checks, caller-to-store argument positions, alert entry and actual alert result, errno preservation; fixed combined observer storage <16KiB");return 0;}
'''
with tempfile.TemporaryDirectory(prefix='loader-wait-normal-') as temp:
 d=Path(temp)
 # Compile the exact guest32 observation branch on the host's ordinary stack;
 # do not execute guest code or alter the real vendor headers.
 (d/'fixture_loader_progress.h').write_text((ROOT/'build/ntdll-unix/loader_progress_abi.h').read_text().replace('#ifdef __i386__','#if 1 /* guest32 metadata fixture */'))
 for name,text in [('pe',pre+body+post),('native',native_pre+native_body+native_post)]:
  p=d/(name+'.c');p.write_text(text)
  subprocess.run([CC,'-std=gnu11','-I'+str(d),'-I'+str(ROOT/'wine/include'),'-I'+str(ROOT/'build/ntdll-unix'),str(p),'-pthread','-o',str(d/name)],check=True)
  subprocess.run([str(d/name)],check=True)
print('PASS source layering and distinct attach phases; no threads suspended, waits forced, payload probes or captured instructions executed')
