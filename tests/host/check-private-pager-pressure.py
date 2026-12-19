#!/usr/bin/env python3
"""Production native map/zero/advice producers, ordinary owned RW workloads.
Adapters: VM metadata/identity/observation hooks and serialized map setup. No
page revocation, discard, protected accesses, forced faults, or guest execution.
"""
from private_receipt_link import optional_private_link
from pathlib import Path
import argparse,os,subprocess,tempfile,json
root=Path(__file__).resolve().parents[2]
p=argparse.ArgumentParser();p.add_argument('--require-darwin',action='store_true');p.add_argument('--output',type=Path);p.add_argument('--writeback-control',action='store_true');a=p.parse_args()
harness=root/'tests/host/check-cs2-retained-recommit.py';n={'__file__':str(harness)}
exec(compile(harness.read_text().split('with tempfile.TemporaryDirectory')[0],str(harness),'exec'),n)
vm=(root/'build/ntdll-unix/virtual_ios.c').read_text()
pre=n['pre']
# The candidate runs the actual reserve+commit backing decision. This adapter
# supplies the owned view/ledger and delegates file installation to the exact
# native producer below; no second anonymous-selection algorithm is used.
pre=pre.replace('static int ios_swap_map(', 'static void *ios_ev_swap_map(void*,size_t,int,uint64_t);\nstatic void ios_swap_private_pager_advice(void*,size_t);\nstatic int ios_swap_map(',1)
pre=n['replace_function'](pre,'static int ios_swap_map(',r'''static int ios_swap_map(void*b,size_t bytes,int prot){
 size_t off=(uintptr_t)b-reservation;
 if(ios_ev_swap_map(b,bytes,prot,off)!=b)return IOS_SW_MAPFAIL;
 md_churn_replaced((uintptr_t)b,bytes,now);ios_swap_private_pager_advice(b,bytes);
 ios_swap_ext[ios_swap_n]=(struct ios_swap_extent){b,bytes,off,ios_swap_n+1};++ios_swap_n;
 return IOS_SW_BACKED;
}''')
pre+=n['producer']
# The benchmark directly invokes the real mmap producer rather than the fixture
# bookkeeping map used by the separate full guest-commit regression harness.
pre+=r'''
#include <stdatomic.h>
#include <time.h>
#include <sys/resource.h>
#include <pthread.h>
#ifdef __APPLE__
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <libproc.h>
#include <sys/resource.h>
#else
#include <linux/falloc.h>
#endif
static uint64_t ios_swap_random_attempts,ios_swap_random_success,ios_swap_random_failures,ios_swap_random_bytes,ios_ev_vm_generation;
static int ios_swap_random_last_error;
static struct file_view view;
static struct file_view *find_view(void*b,size_t n){return(uintptr_t)b>=reservation && n<=view.size && (uintptr_t)b-reservation<=view.size-n?&view:NULL;}
static uint64_t ios_runtime_begin(unsigned k,uint64_t op){(void)k;(void)op;return 0;}
static void ios_runtime_end(unsigned k,uint64_t start){(void)k;(void)start;}
static uint64_t ios_evidence_begin(unsigned o,uintptr_t b,uint64_t n,uint64_t off,unsigned f){(void)o;(void)b;(void)n;(void)off;(void)f;return 0;}
static void ios_evidence_end(uint64_t t,int status,int e){(void)t;(void)status;(void)e;}
'''
# Older frozen headers predate the reservation geometry. Those controls
# used RANDOM on every eligible span, including the large reservation paths.
selector='static int __attribute__((noinline)) md_churn_pager_mode('
pre+=vm[vm.index('static uint64_t ios_swap_normal_attempts'):vm.index(selector)]
pre+='''
#ifndef MD_CHURN_GROWING_LIMIT
static int md_churn_pager_mode(uint64_t view_bytes,uint64_t bytes)
{ (void)view_bytes; (void)bytes; return MADV_RANDOM; }
#else
'''+n['function'](selector)+'\n#endif\n'
# This control owns its file descriptors and passes raw logical offsets.
# Keep the production decoder and untagged fallback rather than substituting
# a bare mmap. The separate bank benchmark exercises tagged routing.
banks=vm.split('/* swap banks begin */',1)[1].split('/* swap banks end */',1)[0]
pre+='static uint64_t ios_swap_cap;\n'+banks[:banks.index('#ifdef __APPLE__')]
pre+=n['function']('static uint64_t ios_swap_raw(')
pre+=n['function']('static int __attribute__((noinline)) ios_swap_bank_location(')
pre+=n['function']('static void ios_swap_private_pager_advice(')+n['function']('static void *ios_ev_swap_map(')
pre+=n['ns']['decoder']+n['ns']['enum']+n['function']('static int ios_swap_why(')
pre+=n['function']('static int __attribute__((noinline)) ios_churn_recommit_zero(')
pre+=n['function']('static inline __attribute__((always_inline)) int ios_churn_private_map(')
pre+=n['ns']['adaptive']+n['function']('static int __attribute__((noinline)) ios_churn_interior_commit(')+n['function']('static void ios_swap_commit(')
pre+='\nint madeira_private_commit_budget(uint64_t*a,uint64_t*f){*a=UINT64_C(875)<<20;*f=UINT64_C(192)<<20;return 1;}\n'
code=pre+r'''
#define M ((size_t)1<<20)
#define P MD_CHURN_PAGE
static pthread_mutex_t vm_lock=PTHREAD_MUTEX_INITIALIZER;
static int fds[2],mode;static char names[2][1024];static atomic_int go,stop;
static atomic_uint_fast64_t pressure_cycles,pressure_bytes,punches;
static unsigned workload;static size_t working_bytes,working_anonymous;static atomic_uint_fast64_t flushes;
static uint64_t ns(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return(uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
struct counters{uint64_t user,kernel,faults,pageins,reads,writes,footprint,resident,compressed,internal,external,pc,pbytes,punched,flushed,wall;};
static struct counters counters(void){struct counters c={0};struct rusage r;assert(!getrusage(RUSAGE_SELF,&r));c.faults=r.ru_minflt+r.ru_majflt;c.pageins=r.ru_majflt;
#ifdef __APPLE__
 thread_basic_info_data_t t;mach_msg_type_number_t tc=THREAD_BASIC_INFO_COUNT;assert(thread_info(pthread_mach_thread_np(pthread_self()),THREAD_BASIC_INFO,(thread_info_t)&t,&tc)==KERN_SUCCESS);c.user=(uint64_t)t.user_time.seconds*1000000+t.user_time.microseconds;c.kernel=(uint64_t)t.system_time.seconds*1000000+t.system_time.microseconds;
 struct rusage_info_v4 ri;assert(!proc_pid_rusage(getpid(),RUSAGE_INFO_V4,(rusage_info_t*)&ri));c.reads=ri.ri_diskio_bytesread;c.writes=ri.ri_diskio_byteswritten;
 task_vm_info_data_t v;mach_msg_type_number_t count=TASK_VM_INFO_COUNT;assert(task_info(mach_task_self(),TASK_VM_INFO,(task_info_t)&v,&count)==KERN_SUCCESS);c.footprint=v.phys_footprint;c.resident=v.resident_size;c.compressed=v.compressed;c.internal=v.internal;c.external=v.external;
#else
 c.user=(uint64_t)r.ru_utime.tv_sec*1000000+r.ru_utime.tv_usec;c.kernel=(uint64_t)r.ru_stime.tv_sec*1000000+r.ru_stime.tv_usec;c.reads=r.ru_inblock*512;c.writes=r.ru_oublock*512;c.resident=r.ru_maxrss*1024;
#endif
 c.pc=atomic_load(&pressure_cycles);c.pbytes=atomic_load(&pressure_bytes);c.punched=atomic_load(&punches);c.flushed=atomic_load(&flushes);c.wall=ns();return c;}
static int cmp(const void*a,const void*b){uint64_t x=*(const uint64_t*)a,y=*(const uint64_t*)b;return(x>y)-(x<y);}
static void result(const char*stage,size_t bytes,struct counters b,struct counters e,uint64_t*lat,unsigned count,uint64_t logical){qsort(lat,count,sizeof(*lat),cmp);printf("PAGER mode=%s stage=%s workload=%u bytes=%zu samples=%u elapsed-ns=%llu p50-ns=%llu p95-ns=%llu max-ns=%llu main-user-us=%llu main-kernel-us=%llu process-faults=%llu process-pageins=%llu process-read-bytes=%llu process-write-bytes=%llu logical-store-bytes=%llu footprint=%llu resident=%llu compressed=%llu internal=%llu external=%llu pressure-cycles=%llu pressure-dirty-bytes=%llu punches=%llu explicit-flushes=%llu\n",mode==0?"shared-one":mode==1?"shared-isolated":mode==2?"anonymous":"adaptive-production",stage,workload,bytes,count,(unsigned long long)(e.wall-b.wall),(unsigned long long)lat[count/2],(unsigned long long)lat[count*95/100],(unsigned long long)lat[count-1],(unsigned long long)(e.user-b.user),(unsigned long long)(e.kernel-b.kernel),(unsigned long long)(e.faults-b.faults),(unsigned long long)(e.pageins-b.pageins),(unsigned long long)(e.reads-b.reads),(unsigned long long)(e.writes-b.writes),(unsigned long long)logical,(unsigned long long)e.footprint,(unsigned long long)e.resident,(unsigned long long)e.compressed,(unsigned long long)e.internal,(unsigned long long)e.external,(unsigned long long)(e.pc-b.pc),(unsigned long long)(e.pbytes-b.pbytes),(unsigned long long)(e.punched-b.punched),(unsigned long long)(e.flushed-b.flushed));fflush(stdout);}
static void map_at(unsigned char*b,size_t bytes,int pressure){assert(!pthread_mutex_lock(&vm_lock));
if(mode==3&&!pressure){
 ios_swap_fd=fds[0];ios_swap_n=0;
 struct file_view owned={b,bytes,VPROT_READ|VPROT_WRITE,0,owner,++now,NULL,NULL};
 ios_swap_commit(b,bytes,VPROT_READ|VPROT_WRITE|VPROT_COMMITTED,&owned,IOS_SWAP_FRESH_VIEW);
 working_anonymous=MD_CHURN_GET(adaptive_held);
}else if(mode==2&&!pressure)assert(anon_mmap_fixed(b,bytes,PROT_READ|PROT_WRITE,0)==b);else{unsigned file_index=pressure&&mode==1?1:0;size_t off=pressure?256*M+((uintptr_t)b-reservation-512*M):0;ios_swap_fd=fds[file_index];assert(ios_ev_swap_map(b,bytes,PROT_READ|PROT_WRITE,off)==b);ios_swap_private_pager_advice(b,bytes);}assert(!pthread_mutex_unlock(&vm_lock));}
static void punch(int fd,size_t off,size_t bytes){
#ifdef __APPLE__
 struct fpunchhole p={0};p.fp_offset=off;p.fp_length=bytes;assert(!fcntl(fd,F_PUNCHHOLE,&p));atomic_fetch_add(&punches,1);
#else
 assert(!fallocate(fd,FALLOC_FL_KEEP_SIZE|FALLOC_FL_PUNCH_HOLE,off,bytes));atomic_fetch_add(&punches,1);
#endif
}
static void *pressure(void*arg){(void)arg;unsigned char*base=(void*)(reservation+512*M);unsigned live[4]={0},cycle=0;
 while(!atomic_load(&go))sched_yield();
 while(!atomic_load(&stop)&&cycle<64){unsigned slot=cycle%4;unsigned char*b=base+slot*32*M;
 if(live[slot]){assert(anon_mmap_fixed(b,32*M,PROT_READ|PROT_WRITE,0)==b);punch(fds[mode==1?1:0],256*M+slot*32*M,32*M);}
 map_at(b,32*M,1);live[slot]=1;
 for(size_t i=0;i<32*M;i+=P)atomic_store_explicit((_Atomic uint64_t*)(b+i),UINT64_C(0xc18e5),memory_order_release);
 for(size_t i=0;i<32*M;i+=P){assert(atomic_load_explicit((_Atomic uint64_t*)(b+i),memory_order_relaxed)==UINT64_C(0xc18e5));}
#ifdef BENCH_WRITEBACK
 /* Explicit normal writeback control, never attributed to the real app:
  * isolate cleaning/re-dirtying of a live MAP_SHARED object. Anonymous pages
  * have no file writeback. Background file traffic runs in every variant. */
 if(working_anonymous<working_bytes)assert(!msync((void*)(reservation+working_anonymous),working_bytes-working_anonymous,MS_SYNC));
 assert(!msync(b,32*M,MS_SYNC));atomic_fetch_add(&flushes,working_anonymous<working_bytes?2:1);
#endif
 atomic_fetch_add(&pressure_cycles,1);atomic_fetch_add(&pressure_bytes,32*M);cycle++;
 }
 for(unsigned slot=0;slot<4;slot++)if(live[slot]){unsigned char*b=base+slot*32*M;assert(anon_mmap_fixed(b,32*M,PROT_READ|PROT_WRITE,0)==b);punch(fds[mode==1?1:0],256*M+slot*32*M,32*M);}
 return NULL;}
static void run(size_t bytes,unsigned pattern){workload=pattern;working_bytes=bytes;working_anonymous=mode==2?bytes:0;unsigned char*b=(void*)reservation;map_at(b,bytes,0);uint64_t lat[512],populated_stores=0;struct counters begin=counters();
 /* Initial population is separate. No full zero verification prefaults it. */
 for(unsigned r=0;r<32;r++){uint64_t t=ns();size_t populated=pattern==1?((11*M)/10):bytes;populated&=~(P-1);size_t lo=(populated/32)*r,hi=(populated/32)*(r+1);for(size_t i=lo;i<hi;i+=P){atomic_store_explicit((_Atomic uint64_t*)(b+i),1,memory_order_release);populated_stores+=8;}lat[r]=ns()-t;}
 struct counters end=counters();result("populate",bytes,begin,end,lat,32,populated_stores);
 for(unsigned phase=0;phase<2;phase++){
  pthread_t worker;if(phase){atomic_store(&stop,0);atomic_store(&go,0);assert(!pthread_create(&worker,NULL,pressure,NULL));atomic_store(&go,1);}
  begin=counters();uint64_t logical=0;
  for(unsigned r=0;r<512;r++){
   uint64_t t=ns();size_t span=(pattern==1||pattern==4)?((11*M)/10):bytes;if(span>bytes)span=bytes;
   for(unsigned i=0;i<32768;i++){
    size_t at=((uint64_t)i*7919*P+(r%7)*P)%span;at&=~(size_t)15;if(at+16>bytes)at=bytes-16;
    if(pattern==2){at=((i%6==0?5808136:i%6==1?8804368:i%6==2?7524360:i%6==3?9975816:i%6==4?8117848:16515080)+r*P)%bytes;at&=~(size_t)15;}
    if(pattern==3){at=((at/P)*P)+P-8;if(at+16>bytes)at=bytes-P-8;uint64_t words[2]={UINT64_C(0x3141592653589793),UINT64_C(0x2718281828459045)};memcpy(b+at,words,16);uint64_t verify[2];memcpy(verify,b+at,16);assert(verify[0]==words[0]&&verify[1]==words[1]);logical+=16;}
    else if(i&1){atomic_store_explicit((_Atomic uint32_t*)(b+at),UINT32_C(0x12345678),memory_order_release);assert(atomic_load_explicit((_Atomic uint32_t*)(b+at),memory_order_relaxed)==UINT32_C(0x12345678));logical+=4;}
    else{atomic_store_explicit((_Atomic uint64_t*)(b+at),UINT64_C(0x1234567812345678),memory_order_release);assert(atomic_load_explicit((_Atomic uint64_t*)(b+at),memory_order_relaxed)==UINT64_C(0x1234567812345678));logical+=8;}
   }lat[r]=ns()-t;
  }
  end=counters();if(phase){atomic_store(&stop,1);assert(!pthread_join(worker,NULL));}
  result(phase?"dirty-turnover-pressure":"resident",bytes,begin,end,lat,512,logical);
 }
 /* Full verification is outside the measured intervals. Every word must
  * match an allowed initialized value; pressure-thread payload is forbidden. */
 for(size_t i=0;i<bytes;i+=8){uint64_t v=atomic_load_explicit((_Atomic uint64_t*)(b+i),memory_order_relaxed);assert(v==0||v==1||v==UINT64_C(0x12345678)||v==UINT64_C(0x1234567812345678)||v==UINT64_C(0x3141592653589793)||v==UINT64_C(0x2718281828459045));}
 assert(anon_mmap_fixed(b,bytes,PROT_READ|PROT_WRITE,0)==b);md_churn_unmapped((uintptr_t)b,bytes,++now);assert(!MD_CHURN_GET(adaptive_held));if(mode!=2)punch(fds[0],0,bytes);
}
int main(int argc,char**argv){assert(argc==2);mode=atoi(argv[1]);assert(mode>=0&&mode<=3);
#ifdef REQUIRE_DARWIN
#ifndef __APPLE__
#error Actual Darwin benchmark required
#endif
#endif
 printf("PAGER_IDENTITY platform=%s pointer-bits=%zu workset-limit=128MiB pressure-live=128MiB pressure-dirty-span-limit=2GiB-per-phase file-cap=512MiB mapping-producers=production zero-producer=production candidate=actual-fresh-commit-caller budget-adapter=875MiB-minus-graphics-model explicit-writeback=%u file-lifetime=named-until-retired IO-scope=process-not-thread-or-physical-device\n",
#ifdef __APPLE__
 "Darwin",
#else
 "Linux-no-Darwin-performance-claim",
#endif
 sizeof(void*)*8,
#ifdef BENCH_WRITEBACK
 1u
#else
 0u
#endif
 );
 void*area=mmap(NULL,(UINT64_C(1)<<30)+P,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);assert(area!=MAP_FAILED);reservation=((uintptr_t)area+P-1)&~(uintptr_t)(P-1);size_t lead=reservation-(uintptr_t)area;if(lead)assert(!munmap(area,lead));if(P>lead)assert(!munmap((void*)(reservation+(UINT64_C(1)<<30)),P-lead));view=(struct file_view){(void*)reservation,UINT64_C(1)<<30,3,0,owner,1,NULL,NULL};
 for(unsigned i=0;i<2;i++){assert(snprintf(names[i],sizeof(names[i]),"%s/madeira-pager-pressure-XXXXXX",getenv("TMPDIR")?getenv("TMPDIR"):"/tmp")<(int)sizeof(names[i]));fds[i]=mkstemp(names[i]);assert(fds[i]>=0);assert(!ftruncate(fds[i],512*M));}
 /* Warm clock/counter imports outside every measured interval. */
 for(unsigned i=0;i<32;i++){(void)ns();(void)counters();}
 run(M,0);run(128*M,1);run(128*M,4);run(32*M,2);run(M,3);
 assert(!munmap((void*)reservation,UINT64_C(1)<<30));for(unsigned i=0;i<2;i++){assert(!close(fds[i]));assert(!unlink(names[i]));}puts("PASS normal owned RW release/crossing stores, separate initial/resident/pressure intervals, retired-only punching and complete teardown");return 0;
}
'''
with tempfile.TemporaryDirectory(prefix='madeira-pager-pressure-') as tmp:
 code=code.replace('host_page_size','fixture_host_page_size')
 p=Path(tmp);src=p/'bench.c';src.write_text(code);binary=p/'bench';cmd=[os.getenv('CC','cc'),*optional_private_link(),'-std=c11','-O2','-g','-pthread','-Wall','-Wextra','-Werror','-Wno-unused-function','-Wno-unused-variable','-I'+str(root/'build/ntdll-unix')]
 if a.require_darwin:cmd+=['-DREQUIRE_DARWIN=1']
 if a.writeback_control:cmd+=['-DBENCH_WRITEBACK=1']
 subprocess.run(cmd+[str(src),'-o',str(binary)],check=True)
 if a.output:a.output.mkdir(parents=True,exist_ok=True)
 for trial,mode in enumerate((0,3,2,2,3,0) if a.writeback_control else (0,1,3,2,2,3,1,0)):
  r=subprocess.run([str(binary),str(mode)],check=True,timeout=180,text=True,stdout=subprocess.PIPE,env=dict(os.environ,TMPDIR=str(p)));print(r.stdout,end='')
  if a.output:(a.output/f'trial-{trial}-mode-{mode}.log').write_text(r.stdout)
