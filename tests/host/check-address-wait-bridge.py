#!/usr/bin/env python3
"""Owned queues and real OS alerts; no guest instructions or fault experiments."""
from pathlib import Path
import os,runpy,subprocess,tempfile,sys
R=Path(__file__).resolve().parents[2]
def function(s,mark):
 a=s.index(mark);b=s.index('\n}',a)+2
 return s[a:b]
b=runpy.run_path(str(R/'tools/build/stage-address-wait-bridge.py'))
pe=(R/'wine/dlls/ntdll/sync.c').read_text()
loader=runpy.run_path(str(R/'tools/build/stage-loader-thread-cleanup.py'))
life=runpy.run_path(str(R/'tools/build/stage-wait-address-lifetime.py'))
sources={p:(R/'wine'/p).read_text() for p in loader['FILES']}
sources['dlls/ntdll/sync.c']=life['stage'](sources['dlls/ntdll/sync.c'])
staged=loader['stage'](sources)['dlls/ntdll/sync.c']
wow=b['wow']((R/'wine/dlls/wow64/system.c').read_text())
unix=runpy.run_path(str(R/'tools/build/stage-native-thread-exit.py'))['stage']((R/'wine/dlls/ntdll/unix/sync.c').read_text())
unix=runpy.run_path(str(R/'tools/build/stage-loader-wait-native.py'))['stage'](unix)
assert 'case (SYSTEM_INFORMATION_CLASS)MADEIRA_ADDRESS_WAIT_CLASS:' in wow
# The old rejected query and incompatible layouts are frozen source evidence.
assert '0xf00d' not in (R/'wine/dlls/wow64/system.c').read_text()
assert 'ios_shared_queues = futex_queues;' in pe
guest=r'''
#include <stdint.h>
#include <stddef.h>
typedef uint32_t ULONG,ULONG_PTR,SIZE_T,SYSTEM_INFORMATION_CLASS,NTSTATUS;
typedef uint64_t ULONGLONG;
typedef union {int64_t QuadPart;}LARGE_INTEGER;
#define WINAPI
#define DECLSPEC_ALIGN(n) __attribute__((aligned(n)))
static char futex_queues[256];
struct T{ULONG LastErrorValue,LastStatusValue;};static _Thread_local struct T t={123,456};
#define NtCurrentTeb() (&t)
static int madeira_loader_owned(void){return 0;}
static int madeira_wait_ui_thread(void){return 1;}
extern NTSTATUS fixture_query(SYSTEM_INFORMATION_CLASS,void*,ULONG,ULONG*);
#define NtQuerySystemInformation fixture_query
'''+(R/'build/ntdll-unix/address_wait_abi.h').read_text()+function(staged,'static NTSTATUS madeira_address_call(')+r'''
#define __i386__ 1
'''+ '\n'.join(function(staged,s) for s in ['NTSTATUS WINAPI RtlWaitOnAddress(','void WINAPI RtlWakeAddressSingle(','void WINAPI RtlWakeAddressAll('])+r'''
NTSTATUS guest_wait(uint32_t a,uint32_t c,unsigned width,const LARGE_INTEGER *timeout){
 NTSTATUS s=RtlWaitOnAddress((void*)(uintptr_t)a,(void*)(uintptr_t)c,width,timeout);
 if(t.LastErrorValue!=123 || t.LastStatusValue!=456)return 0xdead;
 return s;
}
void guest_wake(uint32_t a,int all){if(all)RtlWakeAddressAll((void*)(uintptr_t)a);else RtlWakeAddressSingle((void*)(uintptr_t)a);}
'''
# Compile the full production native alert/wait, not a pthread replacement.
# Diagnostics get bounded owned adapters; the pending word and OS primitives
# and cancellation queue join are the actual production functions.
native=r'''
#define _GNU_SOURCE
#include <assert.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include "wine/list.h"
#undef assert
#define assert(x) do{if(!(x)){fprintf(stderr,"CHECK failed: %s at %d\n",#x,__LINE__);exit(1);}}while(0)
typedef int32_t LONG,NTSTATUS;typedef uint32_t ULONG,DWORD;typedef uint64_t ULONG64,ULONGLONG;typedef int64_t LONG64,LONGLONG;
typedef uintptr_t ULONG_PTR,DWORD_PTR;typedef unsigned char UCHAR,BOOLEAN;typedef unsigned short USHORT;typedef size_t SIZE_T;
typedef int BOOL,SYSTEM_INFORMATION_CLASS;typedef void* HANDLE;typedef union {int64_t QuadPart;}LARGE_INTEGER;typedef struct{void *Ptr;}RTL_SRWLOCK;
#define WINAPI
#define TRUE 1
#define FALSE 0
#define C_ASSERT(x) _Static_assert(x,#x)
#define STATUS_SUCCESS 0
#define STATUS_ALERTED 0x101
#define STATUS_TIMEOUT 0x102
#define STATUS_INVALID_CID ((NTSTATUS)0xc000000b)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xc000000d)
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xc0000004)
#define ARRAY_SIZE(a) (sizeof(a)/sizeof(a[0]))
#define TRACE(...) ((void)0)
#define ERR(...) ((void)0)
#define IOS_ECO_POLL() ((void)0)
#define InterlockedExchange(p,v) __atomic_exchange_n(p,v,__ATOMIC_SEQ_CST)
#define InterlockedIncrement(p) __atomic_add_fetch(p,1,__ATOMIC_SEQ_CST)
#define InterlockedIncrement64 InterlockedIncrement
#define InterlockedExchangeAdd16(p,v) __atomic_fetch_add(p,v,__ATOMIC_SEQ_CST)
static LONG InterlockedCompareExchange(LONG*p,LONG v,LONG e){__atomic_compare_exchange_n(p,&e,v,0,__ATOMIC_SEQ_CST,__ATOMIC_SEQ_CST);return e;}
static void YieldProcessor(void){sched_yield();}
typedef struct {void*Instrumentation[16];struct{HANDLE UniqueThread;}ClientId;void *Peb;ULONG LastErrorValue,LastStatusValue;} TEB;
static _Thread_local TEB t;
static _Thread_local unsigned no_teb;
#define NtCurrentTeb() (no_teb?NULL:&t)
static uint64_t now_ns(void){struct timespec ts;clock_gettime(CLOCK_MONOTONIC,&ts);return (uint64_t)ts.tv_sec*1000000000+ts.tv_nsec;}
#ifndef __APPLE__
static uint64_t mach_absolute_time(void){return now_ns();}
#else
#include <mach/mach_time.h>
#include <AvailabilityMacros.h>
#include <os/os_sync_wait_on_address.h>
#endif
static void await(unsigned*p){uint64_t end=now_ns()+5000000000ull;while(!__atomic_load_n(p,__ATOMIC_ACQUIRE)){assert(now_ns()<end);sched_yield();}}
static void NtQuerySystemTime(LARGE_INTEGER*p){p->QuadPart=now_ns()/100;}
#define TICKSPERSEC 10000000
#define TIMEOUT_INFINITE INT64_MAX
static long long madeira_cfg_int(const char*k,int d){(void)k;return d;}
struct ios_shared_futex_queue {void*next,*prev;LONG lock;};
static struct ios_shared_futex_queue ios_shared_futex_queues[256];
static ULONG_PTR window;
static _Thread_local unsigned retired_window;
ULONG_PTR ios_wow_base_for_peb(void*p){return !retired_window && p==(void*)0x1234?window:0;}
static unsigned cancel_tid,exited,park_gate,park_ready,park_open,wait_entered;
static int ios_native_thread_cancelled(void){return cancel_tid==(unsigned)(uintptr_t)t.ClientId.UniqueThread;}
static unsigned ios_native_thread_exit_status(void){return 7;}
static void abort_thread(unsigned s){assert(s==7);__atomic_add_fetch(&exited,1,__ATOMIC_SEQ_CST);pthread_exit(NULL);}
#define IOS_ALERT_WAITER_MAX 64
static struct {HANDLE tid;ULONGLONG since;int inf;const void*addr;}ios_alert_waiters[64];
static int ios_alert_waiter_slot(HANDLE id){(void)id;return -1;}
static long long ios_alert_wakes,ios_alert_waits,ios_alert_spin_tries,ios_alert_spin_hits,ios_alert_lat_n,ios_alert_lat_ticks,ios_alert_lat_hist[6];
static unsigned long long ios_alert_stamp[4096],ios_alert_spin_ticks;static int ios_alert_spin_loaded=1;
static unsigned ios_alert_slot(const void*p){return ((uintptr_t)p>>2)&4095;}
static double ios_ticks_per_us(void){return 1000;}
#define IOS_ALERT_RING 64
static LONG ios_alert_ring_pos;static unsigned ios_alert_ring[64];static HANDLE ios_pump_alert_tid;
union tid_alert_entry {LONG futex;};static union tid_alert_entry alerts[64];
static union tid_alert_entry *get_tid_alert_entry(HANDLE id){
 unsigned n=(unsigned)(uintptr_t)id;if(!n || n>=64)return NULL;
 if(n==(unsigned)(uintptr_t)t.ClientId.UniqueThread && __atomic_exchange_n(&park_gate,0,__ATOMIC_SEQ_CST)){
  __atomic_store_n(&park_ready,1,__ATOMIC_RELEASE);await(&park_open);
 }
 return &alerts[n];
}
static unsigned observer_rows;static NTSTATUS ios_loader_wait_observe(const void*,unsigned);
static void ios_loader_alert_observe(unsigned t,unsigned s,unsigned n){(void)t;(void)s;(void)n;}
static void ios_loader_alert_kernel(unsigned t,int r,int e,unsigned issued){(void)t;(void)r;(void)e;(void)issued;}
static void ios_loader_alert_park(const void*a,const void*e){(void)a;(void)e;}
static unsigned old_query;
static void ios_loader_wait_selection_observe(const void*p,unsigned n){ios_loader_wait_observe(p,n);}
static DWORD GetCurrentThreadId(void){return (DWORD)(uintptr_t)t.ClientId.UniqueThread;}
static void ios_srw_note(const void*p,unsigned m){(void)p;(void)m;}
static void ios_srw_dump_park(const void*p){(void)p;}
static BOOL ios_sync_lean=1;static struct{LONG64 woa_waits,woa_wake_all,woa_wake_single;}diag;
#define ios_xp_nt_writer() (&diag)
static NTSTATUS NtQuerySystemInformation(SYSTEM_INFORMATION_CLASS,void*,ULONG,ULONG*);
'''
if sys.platform=='darwin':
 a=unix.index('#define UL_COMPARE_AND_WAIT 1');z=unix.index('\n#endif /* __APPLE__ */',a)
 primitive=unix[a:z]
else:
 a=unix.index('static inline int futex_wait(');z=unix.index('\n#elif defined(__APPLE__)',a)
 primitive='#include <sys/syscall.h>\n#include <unistd.h>\n#include <linux/futex.h>\n'+unix[a:z]
# Counter is outside the real syscall wrapper and only in this test binary.
primitive=primitive.replace('int futex_wait(','int production_futex_wait(')
native+=primitive+'''
static int futex_wait(const LONG*p,int v,struct timespec*ts){__atomic_add_fetch(&wait_entered,1,__ATOMIC_RELEASE);return production_futex_wait(p,v,ts);}
#define USE_FUTEX 1
'''
native+=function(unix,'static void ios_native_cancel_checkpoint(void)\n{')+'\n'
native+=function(unix,'static LONGLONG get_absolute_timeout(')+'\n'+function(unix,'static LONGLONG update_timeout(')+'\n'
native+=function(unix,'NTSTATUS WINAPI NtAlertThreadByThreadId(')+'\n'
native+='''static NTSTATUS NtAlertMultipleThreadByThreadId(HANDLE*p,ULONG n,void*a,void*b){assert(!a&&!b);for(unsigned i=0;i<n;i++)NtAlertThreadByThreadId(p[i]);return 0;}\n'''
waitfun=function(unix,'NTSTATUS WINAPI NtWaitForAlertByThreadId(')
if sys.platform!='darwin':waitfun=waitfun.replace('__asm__ __volatile__( "yield" )','YieldProcessor()')
native+=waitfun+'\n'
srw=runpy.run_path(str(R/'tests/host/check-native-srw-wake.py'))['production_header']()
# Exact staged native wake consumers, including the owned-node watch tag.
srw=srw.replace('    DWORD tid;\n};','    DWORD tid;\n    DWORD md_watch;\n};',1)
srw=srw.replace('    entry.tid = GetCurrentThreadId();','    entry.tid = GetCurrentThreadId();\n    entry.md_watch=0;',1)
for signature in ['void WINAPI RtlWakeAddressSingle(','void WINAPI RtlWakeAddressAll(']:
 srw=srw.replace(function(srw,signature),function(staged,signature),1)
srw=srw.replace('Rtl','PeRtl')
native+='''
#include "loader_progress_abi.h"
#define ios_xp_nt diag
static int madeira_wait_known(const void*p){(void)p;return 0;}
typedef unsigned PROCESSINFOCLASS;
#define NtCurrentProcess() ((HANDLE)(intptr_t)-1)
static NTSTATUS NtSetInformationProcess(HANDLE h,PROCESSINFOCLASS c,void*p,ULONG n){(void)h;assert(c==MADEIRA_LOADER_WAIT_CLASS);ios_loader_wait_selection_observe(p,n);return 0;}
'''
native+=function((R/'build/ntdll-unix/loader_progress_abi.h').read_text(),'static void madeira_wait_send(')+'\n'
native+='void WINAPI PeRtlWakeAddressSingle(const void*);\nvoid WINAPI PeRtlWakeAddressAll(const void*);\nNTSTATUS WINAPI PeRtlWaitOnAddress(const void*,const void*,SIZE_T,const LARGE_INTEGER*);\n'+srw
native+='\n#include "address_wait_native.h"\n'
native+=function(wow,'NTSTATUS WINAPI MadeiraAddressWaitForwardV1(').replace('guest_ptr32(','fixture_guest_ptr(')+'\n'
native=native.replace('NTSTATUS WINAPI MadeiraAddressWaitForwardV1(', 'static void*fixture_guest_ptr(ULONG n){return n?(void*)(window+n):NULL;}\nNTSTATUS WINAPI MadeiraAddressWaitForwardV1(',1)
native+=r'''
static NTSTATUS NtQuerySystemInformation(SYSTEM_INFORMATION_CLASS c,void*p,ULONG n,ULONG*l){
 if((unsigned)c==0xf00d){if(old_query)return STATUS_INVALID_PARAMETER;assert(n==sizeof(void*));*(void**)p=ios_shared_futex_queues;if(l)*l=n;return 0;}
 if((unsigned)c==MADEIRA_ADDRESS_WAIT_CLASS)return ios_address_wait_dispatch(p,n);
 return STATUS_INVALID_PARAMETER;
}
NTSTATUS fixture_query(SYSTEM_INFORMATION_CLASS c,void*p,ULONG n,ULONG*l){assert((unsigned)c==MADEIRA_ADDRESS_WAIT_CLASS);if(l)*l=0;return MadeiraAddressWaitForwardV1(p,n);}
static NTSTATUS ios_loader_wait_observe(const void*p,unsigned n){
 const struct madeira_loader_wait_observation*r=p;assert(n==96 && (r->abi==64 || (r->abi==32 && (r->flags&4))));
 assert(ios_address_queue_valid(r->queue));
 __atomic_add_fetch(&observer_rows,1,__ATOMIC_RELAXED);return 0;
}
extern NTSTATUS guest_wait(uint32_t,uint32_t,unsigned,const LARGE_INTEGER*);
extern void guest_wake(uint32_t,int);
static uint64_t *data;static unsigned finished,route;static NTSTATUS result[64];
static void identity(unsigned id){memset(&t,0,sizeof(t));t.Peb=(void*)0x1234;t.ClientId.UniqueThread=(void*)(uintptr_t)id;}
static void* retired_wait(void*p){(void)p;identity(3);retired_window=1;struct madeira_address_wait r={64,1,1,4,(uintptr_t)data,(uintptr_t)(data+1)};ios_address_wait_dispatch(&r,64);return (void*)1;}
static unsigned qentries(const void*a){struct ios_shared_futex_queue*q=&ios_shared_futex_queues[((uintptr_t)a>>4)%256];unsigned count=0;md_address_lock(&q->lock);struct md_address_entry*e;if(q->next)LIST_FOR_EACH_ENTRY(e,(struct list*)q,struct md_address_entry,entry){if(e->addr==a)count++;}md_address_unlock(&q->lock);return count;}
static void queued(const void*a,unsigned n){uint64_t end=now_ns()+5000000000ull;while(qentries(a)!=n){assert(now_ns()<end);sched_yield();}}
static void *worker(void*p){unsigned id=(uintptr_t)p;identity(id);LARGE_INTEGER timeout={-20000000};
 result[id]=route?PeRtlWaitOnAddress(data,data+1,8,&timeout):guest_wait((uintptr_t)data-window,(uintptr_t)(data+1)-window,8,&timeout);
 __atomic_add_fetch(&finished,1,__ATOMIC_RELEASE);return NULL;
}
static void reset(void){assert(!qentries(data));finished=0;park_ready=park_open=park_gate=wait_entered=0;data[0]=data[1]=7;memset(alerts,0,sizeof(alerts));}
static void run_case(int guest,int before){reset();route=!guest;pthread_t th;park_gate=before;assert(!pthread_create(&th,NULL,worker,(void*)2));
 if(before)await(&park_ready);else{await(&wait_entered);struct timespec ts={0,10000000};nanosleep(&ts,NULL);}
 queued(data,1);if(guest)PeRtlWakeAddressSingle(data);else guest_wake((uintptr_t)data-window,0);
 park_open=1;assert(!pthread_join(th,NULL));assert(finished==1 && result[2]==0);queued(data,0);
}
static void *srw_writer(void*p){unsigned guest=(uintptr_t)p;identity(3);RTL_SRWLOCK *lock=(void*)(data+8);
 if(!guest){PeRtlAcquireSRWLockExclusive(lock);PeRtlReleaseSRWLockExclusive(lock);}
 else {__atomic_fetch_add((short*)lock,2,__ATOMIC_SEQ_CST);uint16_t cmp=1;memcpy(data+10,&cmp,2);LARGE_INTEGER timeout={-20000000};assert(guest_wait((uintptr_t)lock+2-window,(uintptr_t)(data+10)-window,2,&timeout)==0);
  assert((*(uint32_t*)lock>>16)==0);__atomic_fetch_sub((short*)lock,2,__ATOMIC_SEQ_CST);}
 finished=1;return NULL;
}
int main(void){
 identity(1);data=calloc(1,65536);assert(data);window=(uintptr_t)data&~0xffffffffull;assert(window && ((uintptr_t)data-window)<0xffff0000);
 /* Actual old API rejects query; a private-table waiter cannot be selected
  * from the native table. Inspect only owned metadata, never stale pointers. */
 struct {uint32_t next,prev,lock;} old32[256]={{0}};assert(sizeof(old32[0])==12 && sizeof(ios_shared_futex_queues[0])==24);
 assert((void*)old32!=(void*)ios_shared_futex_queues);printf("BASELINE unsupported32 query selects private12-byte queues; native queues are24-byte; no ABI pointer forwarding\n");
 reset();old_query=1;ios_shared_queues=NULL;route=1;pthread_t baseline;
 assert(!pthread_create(&baseline,NULL,worker,(void*)2));await(&wait_entered);
 assert(ios_shared_queues==futex_queues && !qentries(data));guest_wake((uintptr_t)data-window,0);
 assert(!pthread_join(baseline,NULL));assert(result[2]==STATUS_TIMEOUT);
 old_query=0;ios_shared_queues=NULL;printf("BASELINE rejected-query fallback misses native wake and returns its real finite timeout\n");
 for(int g=0;g<2;g++)for(int before=0;before<2;before++)run_case(g,before);
 reset();route=0;pthread_t native_sender;assert(!pthread_create(&native_sender,NULL,worker,(void*)2));queued(data,1);
 no_teb=1;PeRtlWakeAddressSingle(data);no_teb=0;
 assert(!pthread_join(native_sender,NULL));assert(finished==1 && result[2]==0);queued(data,0);
 reset();route=0;pthread_t threads[3];for(unsigned i=0;i<3;i++){assert(!pthread_create(&threads[i],NULL,worker,(void*)(uintptr_t)(i+2)));queued(data,i+1);}
 guest_wake((uintptr_t)data-window,0);await(&finished);assert(finished==1);queued(data,2);PeRtlWakeAddressAll(data);for(unsigned i=0;i<3;i++)assert(!pthread_join(threads[i],NULL));assert(finished==3);queued(data,0);
 for(unsigned n=1;n<=8;n*=2){data[0]=data[1]=9;LARGE_INTEGER zero={0};assert(guest_wait((uintptr_t)data-window,(uintptr_t)(data+1)-window,n,&zero)==STATUS_TIMEOUT);data[1]=8;assert(guest_wait((uintptr_t)data-window,(uintptr_t)(data+1)-window,n,&zero)==0);}
 assert(guest_wait((uintptr_t)data-window,(uintptr_t)(data+1)-window,3,NULL)==STATUS_INVALID_PARAMETER);
 struct madeira_address_wait bad={64,1,1,4,window+0x100000000ull};assert(ios_address_wait_dispatch(&bad,64)==STATUS_INVALID_PARAMETER);bad.address=(uintptr_t)data;bad.compare=(uintptr_t)(data+1);bad.version=2;assert(ios_address_wait_dispatch(&bad,64)==STATUS_INVALID_PARAMETER);bad.version=1;bad.address=0x100000000ull;assert(MadeiraAddressWaitForwardV1(&bad,64)==STATUS_INVALID_PARAMETER);assert(MadeiraAddressWaitForwardV1(&bad,63)==STATUS_INFO_LENGTH_MISMATCH);
 for(unsigned shared=0;shared<2;shared++) {reset();RTL_SRWLOCK*lock=(void*)(data+8);PeRtlInitializeSRWLock(lock);if(shared)PeRtlAcquireSRWLockShared(lock);else PeRtlAcquireSRWLockExclusive(lock);
  pthread_t th;assert(!pthread_create(&th,NULL,srw_writer,(void*)1));queued((char*)lock+2,1);assert((*(uint32_t*)lock&0xfffe)==2);if(shared)PeRtlReleaseSRWLockShared(lock);else PeRtlReleaseSRWLockExclusive(lock);assert(!pthread_join(th,NULL));assert(finished==1 && *(uint32_t*)lock==0);}
 reset();route=0;pthread_t th;assert(!pthread_create(&th,NULL,worker,(void*)2));queued(data,1);cancel_tid=2;NtAlertThreadByThreadId((void*)2);assert(!pthread_join(th,NULL));assert(exited==1);queued(data,0);cancel_tid=0;
 cancel_tid=3;void*ret=(void*)1;assert(!pthread_create(&th,NULL,retired_wait,NULL));assert(!pthread_join(th,&ret));assert(ret==NULL && exited==2);cancel_tid=0;
 free(data);printf("PASS actual guest32 producer -> fixed64 WoW64 receiver -> shared native queue, mixed A64/EC-body waits/wakes, before/after park, single/all FIFO, widths/status, SRW reader/writer release, native cancellation unlink including retired-window entry; %u bounded observer rows\n",observer_rows);
#ifdef __APPLE__
 printf("PASS actual Darwin os_sync/ulock primitives and full production NtAlert/NtWait pending-word paths; no pthread wait replacement\n");
#else
 printf("PASS actual Linux futex primitives and full production NtAlert/NtWait; Darwin boundary requires macOS gate\n");
#endif
}
'''
with tempfile.TemporaryDirectory(prefix='madeira-address-bridge-') as temp:
 d=Path(temp);(d/'native.c').write_text(native);(d/'guest.c').write_text(guest)
 cmd=[os.environ.get('CC','cc'),'-std=gnu11','-O2','-Wno-pointer-to-int-cast','-I'+str(R/'wine/include'),'-I'+str(R/'build/ntdll-unix'),str(d/'native.c'),str(d/'guest.c'),'-pthread','-o',str(d/'check')]
 subprocess.run(cmd,check=True);subprocess.run([str(d/'check')],check=True,timeout=45)
