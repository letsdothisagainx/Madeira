#!/usr/bin/env python3
"""Run production ordinary-fault retry and POSIX repair blocks with owned metadata.
No instructions, faults, protected pages, guest payloads or exception injection.
The kernel adapters return explicit metadata/results; Darwin SDK compilation is CI.
"""
from pathlib import Path
import os, subprocess, tempfile
root=Path(__file__).resolve().parents[2]
s=(root/'build/ntdll-unix/signal_arm64_ios.c').read_text()
def function(signature):
    a=s.index(signature); return s[a:s.index('\n}',a)+2]
def block(marker):
    a=s.index('{',s.index(marker)); i=a; depth=0
    # These extracted blocks contain no braces in strings/comments.
    while i<len(s):
        depth+=(s[i]=='{')-(s[i]=='}')
        if depth==0:return s[a:i+1]
        i+=1
key=function('static struct ios_retry_episode *ios_fault_retry_key(')
query=function('static int ios_fault_native_access(')
logger='\n'.join(function(n) for n in ('static char *ios_retry_text(', 'static char *ios_retry_number(', 'static void __attribute__((noinline)) ios_fault_retry_note('))
assert all(word not in logger for word in ('dprintf(', 'snprintf(', 'malloc(', 'pthread_mutex'))
start=s.index('    /* Two unresolved declines')
retry=s[start:s.index('\ndispatch:',start)]
repair=block('                    if (stripped)')
bus=function('static void bus_handler(')
assert bus.index('if (ios_deliver_code_guard_signal(')<bus.index('if (stripped)')
assert bus.index('int aliased = ios_write_alias(')<bus.index('if (stripped)')
assert '&& !aliased' in bus and 'rehealed < 8' in bus
assert retry.index('!is_align && !is_code_guard')<retry.index('ios_retry_observe(')
assert repair.index('ios_retry_capture(')<repair.index('mprotect(')<repair.index('ios_fault_native_access(')<repair.index('ios_retry_resolve(')<repair.index('if (verified)')
assert 'native_verified && same' in repair
assert s.index('ios_retry_identity_publish(&ios_retry_identities[idx],&id)')<s.index('ios_thread_registry[idx].mach_thread = pe_thread;')
assert 'native.thread_id' in s and 'previous.native_id==native.thread_id' in s
# Actual normal callers establish owned process TLS before native registration.
t=(root/'build/ntdll-unix/thread_ios.c').read_text()
assert t.index('ios_thread_process_lease(teb->Peb,0)',t.index('static void start_thread('))<t.index('signal_start_thread(',t.index('static void start_thread('))
server=(root/'build/ntdll-unix/server_ios.c').read_text()
assert 'ios_thread_process_lease(NtCurrentTeb()->Peb,1)' in server
# Scheduling seam in the real helper: resolve exactly after its token snapshot.
header=(root/'build/ntdll-unix/fault_retry_episode.h').read_text()
a=header.index('static enum ios_retry_result ios_retry_observe(')
b=header.index('static struct ios_retry_ticket ios_retry_capture(',a)
racing_observe=header[a:b].replace('ios_retry_observe(', 'raced_observe(',1).replace(
    'old=__atomic_load_n(&episode->token,__ATOMIC_ACQUIRE);',
    'old=__atomic_load_n(&episode->token,__ATOMIC_ACQUIRE); assert(ios_retry_resolve(scheduled_ticket,1,1));')
log_storage='\n'.join(line for line in s.splitlines() if line.startswith('static const char ios_retry_'))
h=r''' 
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <pthread.h>
#include <unistd.h>
#include "fault_retry_episode.h"
#define IOS_MAX_WINE_THREADS 512
#define KERN_SUCCESS 0
#define MACH_PORT_NULL 0
#define VM_REGION_BASIC_INFO_COUNT_64 2
#define VM_REGION_BASIC_INFO_64 1
#define VM_PROT_WRITE 2
#define EXC_BAD_ACCESS 1
#define EXCEPTION_WRITE_FAULT 1
#define PROT_READ 1
#define PROT_WRITE 2
#define ERR(...) ((void)0)
typedef uint64_t mach_vm_address_t,mach_vm_size_t;
typedef unsigned mach_msg_type_number_t,mach_port_t,thread_t;
typedef int kern_return_t;
typedef void *vm_region_info_t;
typedef struct {int protection;} vm_region_basic_info_data_64_t;
static struct ios_retry_identity_slot ios_retry_identities[IOS_MAX_WINE_THREADS];
static struct ios_retry_episode ios_retry_episodes[IOS_MAX_WINE_THREADS];
static unsigned query_count,deallocations,fixups,repairs,notes;
static int repair_ok=1,query_ok=1,region_prot=3,query_covers=1,query_short;
static unsigned current_port=7;
static uintptr_t ios_teb_for_signals=0x7000;
static struct {void *si_addr;} signal_data,*siginfo=&signal_data;
static void *pc=(void*)0x7c31330dbcULL,*bus_ctx;
static int want=3;
static uintptr_t target=0x786b4ed020ULL;
static unsigned mach_task_self(void){return 1;}
static unsigned fixture_thread_port(pthread_t p){(void)p;return current_port;}
#define pthread_mach_thread_np fixture_thread_port
static int mach_vm_region(unsigned task,uint64_t *base,uint64_t *size,int flavor,void *info,unsigned *count,unsigned *object){
 (void)task;(void)flavor;query_count++;*base=query_covers ? (*base&~0x3fffULL) : *base+0x4000;
 *size=0x4000;((vm_region_basic_info_data_64_t*)info)->protection=region_prot;*object=42;if(query_short)*count=0;return query_ok?0:1;
}
static void mach_port_deallocate(unsigned t,unsigned o){assert(t==1&&o==42);deallocations++;}
static int fake_mprotect(void *p,size_t size,int prot){assert((uintptr_t)p==(target&~0x3fffULL));assert(size==0x4000&&prot==want);repairs++;return repair_ok?0:-1;}
#define mprotect fake_mprotect
static void ios_fixup_x18_for_return(void *p){(void)p;fixups++;}
static ssize_t capture_retry_write(int fd,const void *data,size_t size){assert(fd==STDERR_FILENO&&size<768&&((const char*)data)[size-1]=='\n');notes++;return (ssize_t)size;}
#define write capture_retry_write
'''+log_storage+'\n'+logger+'\n'+key+'\n'+query+'\nstatic struct ios_retry_ticket scheduled_ticket;\n'+racing_observe+r'''
static unsigned observed_count;
static int observe(unsigned thread,uintptr_t thread_teb,uintptr_t pc,uintptr_t fault_addr,int is_align,int is_code_guard){
 struct {uintptr_t ExceptionInformation[2];}rec={{1,0}};unsigned exception=EXC_BAD_ACCESS;
'''+retry.replace('unsigned count=0;','unsigned count=0;').replace('        ios_fault_retry_note','observed_count=count;\n        ios_fault_retry_note')+r'''
 return 1; /* existing normal guest dispatch, NOT an apparent successful write */
}
static unsigned long wr_healed;
static void repair_once(void){
 signal_data.si_addr=(void*)target;
'''+repair+r'''
}
/* Frozen exact tested block: successful repair has no operation on rep[]. */
static int baseline(uint64_t thread,uint64_t pc,uint64_t fault_addr){
 static struct {uint64_t key;uint32_t n;}rep[16];
 uint64_t key=((uint64_t)thread<<48)^pc^((uint64_t)fault_addr<<1);
 int slot=(int)((key>>4)&15);
 if(rep[slot].key!=key){rep[slot].key=key;rep[slot].n=1;return 0;}
 if(++rep[slot].n<3)return 0;
 return 1;
}
static struct ios_retry_identity identity={1,1007,7,0x7000,0x7800310000ULL,24};
static void publish(void){ios_retry_identity_publish(&ios_retry_identities[0],&identity);}
static int hit(void){return observe(current_port,ios_teb_for_signals,(uintptr_t)pc,target,0,0);}
static void clear(void){memset(ios_retry_episodes,0,sizeof(ios_retry_episodes));repair_ok=query_ok=query_covers=1;region_prot=3;query_short=0;fixups=0;publish();}
static struct ios_retry_key current_key(void){struct ios_retry_key k;assert(ios_fault_retry_key(current_port,ios_teb_for_signals,(uintptr_t)pc,target,1,1,&k));return k;}
static struct ios_retry_identity_slot racing;
static void *publisher(void *unused){(void)unused;for(unsigned i=1;i<=100000;i++){struct ios_retry_identity a={i,i,i,i,i,i};ios_retry_identity_publish(&racing,&a);}return NULL;}
int main(void){
 assert(baseline(7,(uintptr_t)pc,target)==0&&baseline(7,(uintptr_t)pc,target)==0);
 /* Baseline cannot reset on successful repair, so reused image escalates. */
 assert(baseline(7,(uintptr_t)pc,target)==1);
 clear();assert(!hit()&&!hit()&&observed_count==2);repair_once();assert(fixups==1&&wr_healed==1);
 assert(!hit()&&observed_count==1); /* identical XAudio image tuple gets a fresh episode */
 assert(!hit()&&hit()&&observed_count==3);
 for(unsigned failure=0;failure<5;failure++){
  clear();assert(!hit()&&!hit());
  if(failure==0)repair_ok=0; if(failure==1)region_prot=1;
  if(failure==2)query_ok=0; if(failure==3)query_covers=0; if(failure==4)query_short=1;
  repair_once();assert(!fixups);assert(hit()&&observed_count==3);
 }
 clear();assert(!hit()&&!hit());struct ios_retry_key k=current_key();
 struct ios_retry_ticket ticket=ios_retry_capture(&ios_retry_episodes[0],&k);
 struct ios_retry_key other=k;other.identity.owner++;assert(!ios_retry_capture(&ios_retry_episodes[0],&other).episode);
 other=k;other.identity.native_id++;assert(!ios_retry_capture(&ios_retry_episodes[0],&other).episode);
 other=k;other.access=0;assert(!ios_retry_capture(&ios_retry_episodes[0],&other).episode);
 /* Unrelated VM activity has no API that resolves a ticket. */
 query_count++;assert(hit());assert(!ios_retry_resolve(ticket,1,1)); /* observation won reset race */
 clear();assert(!hit()&&!hit());identity.generation++;identity.native_id++;publish();assert(!hit()&&observed_count==1);
 assert(!hit());identity.owner++;identity.lease++;publish();assert(!hit()&&observed_count==1);
 /* Old XOR collision, same storage: full keys remain independent. */
 other=current_key();other.pc^=0x20;other.address^=0x10;
 assert((((uint64_t)k.identity.port<<48)^k.pc^(k.address<<1))==(((uint64_t)other.identity.port<<48)^other.pc^(other.address<<1)));
 unsigned n;assert(ios_retry_observe(&ios_retry_episodes[0],&other,&n)==IOS_RETRY_NEW&&n==1);
 clear();assert(!hit()&&!hit());k=current_key();scheduled_ticket=ios_retry_capture(&ios_retry_episodes[0],&k);
 assert(raced_observe(&ios_retry_episodes[0],&k,&n)==IOS_RETRY_NEW&&n==1); /* verified reset wins during observe */
 /* Every supported registry slot has its own bounded storage; unknown never evicts. */
 for(unsigned i=1;i<512;i++){struct ios_retry_identity id={i+1,i+1007,i+7,0x7000+i,1,1};ios_retry_identity_publish(&ios_retry_identities[i],&id);}
 struct ios_retry_key missing;assert(!ios_fault_retry_key(9999,9999,1,1,1,1,&missing));
 ios_retry_episodes[0].busy=1;assert(ios_retry_observe(&ios_retry_episodes[0],&other,&n)==IOS_RETRY_UNAVAILABLE&&n==0);ios_retry_episodes[0].busy=0;
 /* Alignment/guards bypass transient state entirely. Near-null ordinary AV still dispatches. */
 assert(observe(current_port,ios_teb_for_signals,(uintptr_t)pc,target,1,0)==1);
 assert(observe(current_port,ios_teb_for_signals,(uintptr_t)pc,target,0,1)==1);
 assert(!observe(current_port,ios_teb_for_signals,(uintptr_t)pc,8,0,0));
 assert(!observe(current_port,ios_teb_for_signals,(uintptr_t)pc,8,0,0));
 assert(observe(current_port,ios_teb_for_signals,(uintptr_t)pc,8,0,0));
 assert(!ios_retry_region_allows(1,UINT64_MAX-3,4,1,3,2));
 assert(!ios_retry_region_allows(1,100,5,105,3,2));
 pthread_t writer;assert(!pthread_create(&writer,NULL,publisher,NULL));
 for(unsigned i=0;i<100000;i++){struct ios_retry_identity a;if(ios_retry_identity_read(&racing,&a))assert(a.generation==a.native_id&&a.port==a.native_id&&a.teb==a.port&&a.owner==a.teb&&a.lease==a.owner);}
 assert(!pthread_join(writer,NULL));assert(query_count&&deallocations);
 struct ios_retry_identity unavailable;
 racing.sequence|=1;assert(!ios_retry_identity_read(&racing,&unavailable));
 ios_retry_episodes[0].serial=UINT64_MAX>>2;
 assert(ios_retry_observe(&ios_retry_episodes[0],&k,&n)==IOS_RETRY_UNAVAILABLE);
 printf("PASS production retry + repair integration; frozen baseline stale escalation; lifetime/collision/capacity/race; failed verification; genuine AV preservation\n");
}
'''
with tempfile.TemporaryDirectory() as d:
    p=Path(d);(p/'test.c').write_text(h)
    cc=os.environ.get('CC','cc')
    subprocess.run([cc,'-std=c11','-Wall','-Wextra','-Werror','-Wno-unused-parameter','-Wno-misleading-indentation','-g','-fsanitize=address,undefined','-pthread','-I'+str(root/'build/ntdll-unix'),str(p/'test.c'),'-o',str(p/'test')],check=True)
    subprocess.run([str(p/'test')],check=True,timeout=20)
