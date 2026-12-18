#!/usr/bin/env python3
"""Frozen installed fa0 versus actual native receipt/mapping producer on owned
memory. Only owner/VM metadata and task-budget inputs use explicit adapters;
Darwin performance counters use REAL Mach/libproc in a separate native TU.
"""
from pathlib import Path
import argparse,hashlib,json,os,subprocess,sys,tempfile
root=Path(__file__).resolve().parents[2]
p=argparse.ArgumentParser();p.add_argument('--require-darwin',action='store_true');p.add_argument('--hold-seconds',type=int,default=0);p.add_argument('--output',type=Path);p.add_argument('--sanitizers',action='store_true');p.add_argument('--variants',default='installed,candidate');a=p.parse_args();assert 0<=a.hold_seconds<=120
script=root/'tests/host/check-cs2-large-coverage.py';n={'__file__':str(script)};old=sys.argv;sys.argv=[str(script)]
try:exec(compile(script.read_text().split("extra=r'''")[0],str(script),'exec'),n)
finally:sys.argv=old
frozen=json.loads((root/'tests/fixtures/cs2-private-fa0e5181.json').read_text())
for name,sha in frozen['sha256'].items():assert hashlib.sha256((root/'tests/fixtures'/name).read_bytes()).hexdigest()==sha
code=n['code'].replace('installed-01d9d636','installed-fa0e5181')
query='int madeira_private_commit_budget(uint64_t*a,uint64_t*f){++query_calls;*a=native_available;*f=native_floor;return budget_valid;}'
assert query in code;code=code.replace(query,'')
# Fixed ordinary pressure: identical8 cycles/256MiB per phase. First cycle
# populates outside timing; the worker then waits for the measured interval.
# Complete/clean all remaining work in both variants, regardless of main speed.
assert 'static atomic_int go,stop;' in code
code=code.replace('static atomic_int go,stop;','static atomic_int go,stop,fixture_pressure_start;')
code=code.replace('cycle<64','cycle<8')
needle='atomic_fetch_add(&pressure_cycles,1);atomic_fetch_add(&pressure_bytes,32*M);cycle++;'
assert needle in code
code=code.replace(needle,needle+'if(cycle==1)while(!atomic_load(&fixture_pressure_start))sched_yield();')

code+=r'''
extern uint64_t fixture_private_debt(void),fixture_future_debt(void),fixture_modeled_available(void),fixture_graphics_acquire(uint64_t);
extern void fixture_set_available(uint64_t);
extern int madeira_private_commit_budget(uint64_t *,uint64_t *);
extern void fixture_graphics_release(uint64_t);
uintptr_t fixture_owner(void){return owner;}uint64_t fixture_lease(void){return lease;}
static const size_t medium=16580608;static const uint64_t offsets[]={OFFSETS},prior_inferno[]={INFERNO},prior_dust[]={DUST};
struct context{uintptr_t base;struct file_view v;int fd;char name[1024];unsigned char guest[262144],file[262144];};
static struct context contexts[6];static int selected=-1;static unsigned char *legacy;static size_t legacy_bytes=32768000;
static void *owned(size_t bytes){void*p=mmap(NULL,bytes+P,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);assert(p!=MAP_FAILED);uintptr_t b=((uintptr_t)p+P-1)&~(uintptr_t)(P-1);size_t lead=b-(uintptr_t)p;if(lead)assert(!munmap(p,lead));if(P>lead)assert(!munmap((void*)(b+bytes),P-lead));return(void*)b;}
static int backing(char *name){assert(snprintf(name,1024,"%s/private-receipt-XXXXXX",getenv("TMPDIR")?getenv("TMPDIR"):"/tmp")<1024);int fd=mkstemp(name);assert(fd>=0&&!ftruncate(fd,(size_t)1<<30));return fd;}
static void select_view(unsigned i){if(selected>=0){memcpy(contexts[selected].guest,guest,sizeof(guest));memcpy(contexts[selected].file,file,sizeof(file));contexts[selected].v=view;}selected=i;reservation=contexts[i].base;fixture_working_base=reservation;view=contexts[i].v;memcpy(guest,contexts[i].guest,sizeof(guest));memcpy(file,contexts[i].file,sizeof(file));fds[0]=contexts[i].fd;ios_swap_fd=fds[0];}
static void forget_extents(uintptr_t b,size_t bytes){for(unsigned i=0;i<ios_swap_n;){uintptr_t at=(uintptr_t)ios_swap_ext[i].va;if(at>=b&&at+ios_swap_ext[i].len<=b+bytes){ios_swap_ext[i]=ios_swap_ext[--ios_swap_n];continue;}i++;}}
static void remake(unsigned i,size_t bytes){contexts[i].base=(uintptr_t)owned((size_t)1<<30);contexts[i].v=(struct file_view){(void*)contexts[i].base,bytes,3,0,owner,++now,NULL,NULL};memset(contexts[i].guest,0,sizeof(guest));memset(contexts[i].file,0,sizeof(file));}
static void retire(unsigned i){select_view(i);assert(!munmap((void*)reservation,(size_t)1<<30));md_churn_unmapped(reservation,(size_t)1<<30,++now);uint64_t held=MD_CHURN_GET(adaptive_held);md_churn_unmapped(reservation,(size_t)1<<30,++now);assert(MD_CHURN_GET(adaptive_held)==held);forget_extents(reservation,(size_t)1<<30);punch(contexts[i].fd,0,(size_t)1<<30);contexts[i].base=0;selected=-1;}
static void commit_at(unsigned i,size_t offset,size_t bytes){select_view(i);assert(!pthread_mutex_lock(&vm_lock));assert(!ios_commit_existing_view(&view,(void*)(reservation+offset),bytes,PAGE_READWRITE));assert(!pthread_mutex_unlock(&vm_lock));
#ifndef FROZEN
 assert(fixture_private_debt()==MD_CHURN_GET(adaptive_held)+MD_CHURN_GET(held));
#endif
}
static void population(void){for(unsigned i=0;i<MD_CHURN_VIEWS;i++){const struct md_churn_view *v=&md_churn_views[i];if(!v->charged)continue;for(unsigned p=0;p<v->bytes/P;p++)if(v->pages[p/64]&(UINT64_C(1)<<(p%64)))((unsigned char*)v->base)[p*P]=0x5d;}}
static void setup(void){mode=3;fixture_set_available(2048*M);
 legacy=owned(32*M);
 for(unsigned i=0;i<8;i++){size_t bytes=i==7?legacy_bytes-28*M:4*M;struct md_churn_view*v=md_churn_begin(owner,lease,1000+i,(uintptr_t)legacy+i*4*M,bytes,++now,1);assert(v);v->streaming=i>=2;v->bulk=i>=2;v->band=i;assert(md_churn_can_admit(v,native_available,native_floor));assert(ios_churn_private_map(&v,1,(void*)v->base,v->bytes,3,native_available,native_floor));}
 assert(MD_CHURN_GET(held)==legacy_bytes);
 for(unsigned i=0;i<6;i++){contexts[i].fd=backing(contexts[i].name);remake(i,(size_t)1<<30);}
 // Identical 29 x 4 MiB startup requests. Only the frozen policy charges
 // every body. The candidate maps the unproven remainder externally.
 select_view(0);for(unsigned i=0;i<29;i++){unsigned char*b=(void*)(reservation+i*4*M);struct file_view v={b,4*M,3,0,owner,++now,NULL,NULL};fixture_lookup=&v;ios_swap_commit(b,4*M,3|VPROT_COMMITTED,&v,IOS_SWAP_FRESH_VIEW);fixture_lookup=NULL;}
#ifdef FROZEN
 assert(MD_CHURN_GET(ordinary_held)==116*M);
#else
 assert(MD_CHURN_GET(ordinary_held)==16*M);
#endif
 uintptr_t tail=reservation+114*M+(192<<10);size_t released=116*M-(114*M+(192<<10));assert(!munmap((void*)tail,released));md_churn_unmapped(tail,released,++now);
 for(unsigned i=1;i<5;i++)commit_at(i,96*M,96*M);
#ifdef FROZEN
 // The installed per-view planner rounds to host pages. Retire actual native
 // pages to match the recorded preactivation commitment, not a synthetic count.
 uint64_t target=99893248;
 for(unsigned i=0;MD_CHURN_GET(reservation_held)>target&&i<MD_CHURN_VIEWS;i++){struct md_churn_view*v=&md_churn_views[i];if(!v->charged||v->adaptive!=2)continue;uint64_t remaining=MD_CHURN_GET(reservation_held)-target;size_t remove=v->bytes<remaining?v->bytes:remaining;assert(!munmap((void*)v->base,remove));md_churn_unmapped(v->base,remove,++now);}
 assert(MD_CHURN_GET(adaptive_held)==219627520&&MD_CHURN_GET(held)==32768000);
#else
 assert(MD_CHURN_GET(reservation_held)==16*M && MD_CHURN_GET(adaptive_held)==32*M && MD_CHURN_GET(held)==32768000);
#endif
 printf("RECEIPT_STARTUP variant=%s adaptive=%llu legacy=%llu native-debt=%llu old-next-requires-MiB=834.15625 budget=modeled-with-real-native-receipts\n",BENCH_VARIANT,(unsigned long long)MD_CHURN_GET(adaptive_held),(unsigned long long)MD_CHURN_GET(held),(unsigned long long)fixture_private_debt());
}
static unsigned coverage(size_t at,size_t bytes){unsigned cover=0;for(unsigned i=0;i<sizeof(offsets)/sizeof(*offsets);i++){size_t off=offsets[i];assert(off<bytes);cover+=!file[(at+off)/page_size];}return cover;}
static void measure(unsigned id,const char*stage,size_t at,size_t bytes,unsigned pattern,int stress){workload=id;working_bytes=bytes;working_anonymous=0;uint64_t lat[128],logical=0;pthread_t worker;
 uint64_t pressure_before=atomic_load(&pressure_cycles);
 if(stress){atomic_store(&go,0);atomic_store(&stop,0);atomic_store(&fixture_pressure_start,0);assert(!pthread_create(&worker,NULL,pressure,NULL));atomic_store(&go,1);while(atomic_load(&pressure_cycles)==pressure_before)sched_yield();}
 struct counters b=counters();if(stress)atomic_store(&fixture_pressure_start,1);unsigned rounds=stress?128:32;
 for(unsigned round=0;round<rounds;round++){uint64_t begin=ns();for(unsigned i=0;i<32768;i++){size_t offset;
 if(pattern==0)offset=offsets[(i+round)%(sizeof(offsets)/sizeof(*offsets))]&~(size_t)7;
 else if(pattern==2)offset=prior_dust[(i+round)%(sizeof(prior_dust)/sizeof(*prior_dust))]%(bytes-8)&~(size_t)7;
 else if(pattern==3)offset=prior_inferno[(i+round)%(sizeof(prior_inferno)/sizeof(*prior_inferno))]*P;
 else if(pattern==4)offset=50*M+(((uint64_t)i*7919+round*P)%(9*M/8))*8;
 else if(pattern==5)offset=22*M+(((uint64_t)i*7919+round*P)%(3*M/8))*8;
 else if(pattern==6)offset=(((uint64_t)i*7919+round*P)%((M+(M/10))/8))*8;
 else if(pattern==7)offset=(((uint64_t)i*7919+round*P)%(M/8))*8;
 else if(pattern==8)offset=((i+round)%(bytes/P-1)+1)*P-8;
 else offset=((uint64_t)i*7919+round*P)%(bytes/8)*8;
 if(pattern==8){unsigned char *p=(void*)(reservation+at+offset);unsigned char value[16];memset(value,0x12,16);memcpy(p,value,16);atomic_thread_fence(memory_order_release);assert(!memcmp(p,value,16));logical+=16;continue;}assert(offset+8<=bytes);unsigned char*p=(void*)(reservation+at+offset);if(i&1){atomic_store_explicit((_Atomic uint32_t*)p,UINT32_C(0x12345678),memory_order_release);assert(atomic_load_explicit((_Atomic uint32_t*)p,memory_order_relaxed)==UINT32_C(0x12345678));logical+=4;}else{atomic_store_explicit((_Atomic uint64_t*)p,UINT64_C(0x1234567812345678),memory_order_release);assert(atomic_load_explicit((_Atomic uint64_t*)p,memory_order_relaxed)==UINT64_C(0x1234567812345678));logical+=8;}}lat[round]=ns()-begin;}
 struct counters e=counters();result(stage,bytes,b,e,lat,rounds,logical);
 if(stress){assert(!pthread_join(worker,NULL));struct counters final=counters();assert(atomic_load(&pressure_cycles)-pressure_before==8);unsigned foreground=workload;workload=foreground+1000;uint64_t total=final.wall-b.wall;result("pressure-completed",bytes,b,final,&total,1,logical);workload=foreground;printf("RECEIPT_PRESSURE variant=%s workload=%u cycles=8 dirty-bytes=268435456 prefix-cycles-outside-timing=1 foreground-waits=0\n",BENCH_VARIANT,workload);}
}
static void verify(size_t at,size_t bytes){unsigned char*b=(void*)(reservation+at);for(size_t i=0;i<bytes;i++)assert(!b[i]||b[i]==0x5d||b[i]==0x12||b[i]==0x34||b[i]==0x56||b[i]==0x78);}
int main(int argc,char **argv){setvbuf(stdout,NULL,_IONBF,0);assert(argc==2);unsigned delay=atoi(argv[1]);
#ifdef REQUIRE_DARWIN
#ifndef __APPLE__
#error Real Darwin required
#endif
#endif
 printf("RECEIPT_IDENTITY variant=%s platform=%s native-producer=actual-budget-and-graphics-receipts VM-view-ledger=owned-adapters headroom=modeled-minus-new-settled-charge real-counters=separate-TU\n",BENCH_VARIANT,
#ifdef __APPLE__
 "Darwin"
#else
 "Linux-correctness-only"
#endif
 );
 for(unsigned i=0;i<32;i++)(void)counters();workload=190;struct counters startup_before=counters();uint64_t startup_begin=ns();setup();uint64_t startup_latency=ns()-startup_begin;struct counters startup_after=counters();result("startup-commit-and-materialize",0,startup_before,startup_after,&startup_latency,1,0);
 const uint64_t levels[]={835,768,695,683};
 for(unsigned test=0;test<4;test++){
  retire(5);remake(5,medium);fixture_set_available(levels[test]*M);uint64_t gpu=fixture_graphics_acquire((test<2?32:16)*M);assert(gpu);
  uint64_t before=MD_CHURN_GET(adaptive_held),denied=MD_CHURN_GET(adaptive_pressure_denied);size_t chunk=test==1?512<<10:test==2?256<<10:medium;
  workload=205+test*10;struct counters commit_before=counters();uint64_t commit_latencies[64];unsigned commit_count=0;
  for(size_t at=0;at<medium;at+=chunk){uint64_t begin=ns();commit_at(5,at,medium-at<chunk?medium-at:chunk);assert(commit_count<64);commit_latencies[commit_count++]=ns()-begin;}
  struct counters commit_after=counters();result("commit-and-materialize",medium,commit_before,commit_after,commit_latencies,commit_count,0);
#ifndef FROZEN
  uint64_t refreshed=0,refreshed_floor=0;assert(madeira_private_commit_budget(&refreshed,&refreshed_floor));
  const uint64_t new_settled=MD_CHURN_GET(adaptive_held)-before;
  assert(!fixture_future_debt()&&fixture_modeled_available()+new_settled==levels[test]*M);
#ifdef __APPLE__
  // REAL Mach measurement, separate from modeled admission. Warmed counters
  // precede this sole owned mapping operation. Allow64KiB measurement noise;
  // a lazy-zero mapping or read-only prefault cannot satisfy this charge gate.
  assert(commit_after.footprint+65536>=commit_before.footprint+new_settled);
  printf("RECEIPT_DARWIN_CHARGE variant=%s workload=%u expected-materialized=%llu before-footprint=%llu after-footprint=%llu tolerance=65536\n",BENCH_VARIANT,test,(unsigned long long)new_settled,(unsigned long long)commit_before.footprint,(unsigned long long)commit_after.footprint);
#endif
  assert(refreshed+((test<2?32:16)*M)==fixture_modeled_available()&&refreshed_floor==native_floor);
  printf("RECEIPT_TRANSFER variant=%s workload=%u new-settled=%llu prospective=%llu raw-modeled-available=%llu graphics-adjusted-available=%llu\n",BENCH_VARIANT,test,(unsigned long long)new_settled,(unsigned long long)fixture_future_debt(),(unsigned long long)fixture_modeled_available(),(unsigned long long)refreshed);
#endif
  unsigned covered=coverage(0,medium);printf("RECEIPT_COVERAGE variant=%s workload=%u whole-or-step=%zu headroom=%llu graphics=%llu new-anonymous=%llu external=%zu selected-accesses=%u/%zu pressure-refusals=%llu debt=%llu future=%llu modeled-available=%llu\n",BENCH_VARIANT,test,chunk,(unsigned long long)levels[test],(unsigned long long)((test<2?32:16)*M),(unsigned long long)(MD_CHURN_GET(adaptive_held)-before),medium-(size_t)(MD_CHURN_GET(adaptive_held)-before),covered,sizeof(offsets)/sizeof(*offsets),(unsigned long long)(MD_CHURN_GET(adaptive_pressure_denied)-denied),(unsigned long long)fixture_private_debt(),(unsigned long long)fixture_future_debt(),(unsigned long long)fixture_modeled_available());
#ifndef FROZEN
  assert(covered>0&&fixture_private_debt()==MD_CHURN_GET(adaptive_held)+MD_CHURN_GET(held));
#else
  assert(!covered);
#endif
  for(unsigned i=0;i<32;i++)(void)counters();measure(200+test*10,"initial-prefix",0,medium,7,0);
  if(delay&&test==2){uint64_t begin=ns();struct timespec t={delay,0};while(nanosleep(&t,&t)&&errno==EINTR){}printf("RECEIPT_DELAY variant=%s workload=%u hold-ns=%llu locks-held=0\n",BENCH_VARIANT,test,(unsigned long long)(ns()-begin));}
  measure(201+test*10,"delayed-scatter",0,medium,0,0);measure(202+test*10,"resident-scatter",0,medium,0,0);
  // Pressure mapping remains inside the owned1GiB address space; view metadata
  // is medium-sized, but the background owned file adapter has its own range.
  measure(203+test*10,"dirty-turnover",0,medium,0,1);measure(204+test*10,"independent-uniform",0,medium,1,1);verify(0,medium);
  uint64_t held=MD_CHURN_GET(adaptive_held);unsigned char*b=(void*)reservation;memset(b,0xa7,medium);
  workload=206+test*10;struct counters reuse_before=counters();uint64_t reuse_begin=ns();
  md_churn_zero_begin(reservation,medium,view.ios_evidence_id);assert(ios_churn_decommit_zero(&view,b,medium)==b);forget_extents(reservation,medium);memset(file,0,sizeof(file));memset(guest,0,sizeof(guest));punch(fds[0],0,medium);
  commit_at(5,0,medium);uint64_t reuse_latency=ns()-reuse_begin;struct counters reuse_after=counters();result("decommit-and-recommit",medium,reuse_before,reuse_after,&reuse_latency,1,0);for(size_t k=0;k<medium;k++)assert(!b[k]);assert(MD_CHURN_GET(adaptive_held)==held);
  fixture_graphics_release(gpu);retire(5);remake(5,(size_t)1<<30);
 }
 // Conservative alternative to anchoring the captured snapshot after settled
 // startup: charge the ENTIRE captured252395520-byte allowance again before
 // permitting new growth. This is a deliberately lower modeled input, not a
 // claim that all captured pages were originally untouched or uncharged.
 const uint64_t conservative_levels[]={695,683},captured=UINT64_C(252395520);
 for(unsigned test=0;test<2;test++){
  retire(5);remake(5,medium);const uint64_t raw=conservative_levels[test]*M-captured;
  fixture_set_available(raw);uint64_t gpu=fixture_graphics_acquire(16*M);assert(gpu);
  const uint64_t before=MD_CHURN_GET(adaptive_held);workload=280+test*2;
  struct counters b=counters();uint64_t begin=ns();commit_at(5,0,medium);uint64_t elapsed=ns()-begin;struct counters e=counters();result("conservative-commit-and-materialize",medium,b,e,&elapsed,1,0);
  uint64_t available=0,floor=0;assert(madeira_private_commit_budget(&available,&floor));
  const uint64_t granted=MD_CHURN_GET(adaptive_held)-before;unsigned covered=coverage(0,medium);
  assert(fixture_modeled_available()+granted==raw&&available+16*M==fixture_modeled_available());
#ifndef FROZEN
  assert(granted>0&&covered>0&&!fixture_future_debt()&&available>=2*floor);
#else
  assert(!granted&&!covered);
#endif
  printf("RECEIPT_CONSERVATIVE variant=%s captured-snapshot-MiB=%llu extra-startup-charge=%llu input-available=%llu new-anonymous=%llu graphics=%llu post-growth-available=%llu selected-accesses=%u/%zu\n",BENCH_VARIANT,(unsigned long long)conservative_levels[test],(unsigned long long)captured,(unsigned long long)raw,(unsigned long long)granted,(unsigned long long)(16*M),(unsigned long long)available,covered,sizeof(offsets)/sizeof(*offsets));
  measure(281+test*2,"conservative-delayed-scatter",0,medium,0,0);verify(0,medium);
  fixture_graphics_release(gpu);retire(5);remake(5,(size_t)1<<30);
 }
 // Previous large-reservation and independent allocation workloads run through
 // the SAME secured producer under the same preactivation debt and GPU credit.
 fixture_set_available(695*M);
 for(unsigned pattern=2;pattern<=6;pattern++) {
  retire(5);remake(5,(size_t)1<<30);uint64_t gpu=fixture_graphics_acquire(16*M);assert(gpu);
  size_t bytes=pattern==2||pattern==3?96*M:pattern==4?64*M:128*M;
  workload=260+pattern;struct counters large_before=counters();uint64_t large_begin=ns();commit_at(5,96*M,bytes);uint64_t large_latency=ns()-large_begin;struct counters large_after=counters();result("commit-and-materialize",bytes,large_before,large_after,&large_latency,1,0);measure(240+pattern,"prior-independent-pressure",96*M,bytes,pattern,1);verify(96*M,bytes);
  measure(250+pattern,"ordinary-crossing16",96*M,bytes,8,0);verify(96*M,bytes);fixture_graphics_release(gpu);
 }
 // Touch EVERY still owned CPU receipt late while genuine GPU credits remain.
 fixture_set_available(683*M);uint64_t gpu=fixture_graphics_acquire(16*M);assert(gpu);workload=270;struct counters pop_before=counters();uint64_t pop_start=ns();population();uint64_t pop_latency=ns()-pop_start;struct counters pop_after=counters();result("all-outstanding-population",0,pop_before,pop_after,&pop_latency,1,MD_CHURN_GET(adaptive_held)+MD_CHURN_GET(held));fixture_graphics_release(gpu);
 for(unsigned i=0;i<5;i++)retire(i);retire(5);
 for(unsigned i=0;i<6;i++){assert(!close(contexts[i].fd)&&!unlink(contexts[i].name));}
 assert(!munmap(legacy,32*M));md_churn_unmapped((uintptr_t)legacy,32*M,++now);
 assert(!MD_CHURN_GET(adaptive_held)&&!MD_CHURN_GET(held)&&!fixture_private_debt());
#ifndef FROZEN
 // A normal incomplete-creation cleanup has a native pending receipt but no
 // published Wine charge or escaped stack/token pointer. Actual munmap must
 // recover it before the next lifetime, including duplicate/stale finish.
 remake(5,4*M);select_view(5);struct md_churn_view *pending=md_churn_begin(owner,lease,view.ios_evidence_id,reservation,4*M,++now,1);assert(pending);pending->adaptive=1;pending->prepared=1;
 struct md_private_commit_range range={owner,reservation,lease,view.ios_evidence_id,4*M,0};
 assert(madeira_private_commit_acquire(&range,1,0));assert(fixture_private_debt()==4*M);
 assert(!munmap((void*)reservation,(size_t)1<<30));md_churn_unmapped(reservation,(size_t)1<<30,++now);madeira_private_commit_finish(&range,1,1);
 assert(!fixture_private_debt()&&!MD_CHURN_GET(active));
#endif
 puts("PASS actual private receipts/producer: whole and256/512KiB medium commits, startup+retained views, measured upfront materialization, modeled-headroom charge transfer, delayed writes/all-debt touching, GPU reservations, 835/768/695/683MiB, poisoned recommit, retirement and zero final debt");return 0;
}
'''
fixture=json.loads((root/'tests/fixtures/cs2-private-medium-access.json').read_text());code=code.replace('OFFSETS',','.join(map(str,fixture['offsets'])))
code=code.replace('INFERNO',','.join(map(str,json.loads((root/'tests/fixtures/cs2-successive-access-workloads.json').read_text())['latePages'])))
code=code.replace('DUST',','.join(map(str,json.loads((root/'tests/fixtures/cs2-large-access-workloads.json').read_text())['offsets'])))
# The CPU fixture uses real syscalls. Only the separate receipt TU sees these
# explicit mock query types and owner hooks; its symbols are renamed to avoid
# interposing on the benchmark's REAL Darwin task/footprint measurement APIs.
with tempfile.TemporaryDirectory(prefix='madeira-private-receipts-') as tmp:
 w=Path(tmp);(w/'mach').mkdir();(w/'os').mkdir();(w/'sys').mkdir()
 (w/'mach/mach.h').write_text('''#pragma once
#include <stdint.h>
extern "C" {
typedef struct {uint64_t phys_footprint;} task_vm_info_data_t;typedef unsigned mach_msg_type_number_t;typedef int* task_info_t;
#define TASK_VM_INFO_COUNT 42
#define TASK_VM_INFO_REV1_COUNT 12
#define TASK_VM_INFO 22
#define KERN_SUCCESS 0
int mach_task_self(void);int task_info(int,int,task_info_t,mach_msg_type_number_t*);
}
''')
 (w/'os/proc.h').write_text('#include <stddef.h>\nextern "C" size_t os_proc_available_memory(void);\n')
 (w/'sys/sysctl.h').write_text('#include <stddef.h>\nextern "C" int sysctlbyname(const char*,void*,size_t*,void*,size_t);\n')
 abi=(root/'dxmt/src/winemetal/winemetal.h').read_text();abi=abi[abi.index('struct madeira_ctl_args {'):abi.index('WINEMETAL_API void MadeiraCtl')];(w/'winemetal.h').write_text('#pragma once\n#include <stdint.h>\n'+abi)
 for variant in a.variants.split(','):
  assert variant in ('installed','candidate');c=code
  if variant=='installed':
   c=c.replace('#include "cs2_churn_backing.h"','#include "'+str(root/'tests/fixtures/cs2-private-header-fa0e5181.h')+'"')
   c=c.replace(n['n']['n']['ns']['adaptive'],(root/'tests/fixtures/cs2-private-adaptive-fa0e5181.c').read_text()).replace(n['n']['n']['function']('static void ios_swap_commit('),(root/'tests/fixtures/cs2-private-commit-fa0e5181.c').read_text())
  src=w/(variant+'.c');src.write_text(c.replace('host_page_size','fixture_host_page_size'))
  flags=['-DFROZEN=1'] if variant=='installed' else []
  if a.require_darwin:flags+=['-DREQUIRE_DARWIN=1']
  if a.sanitizers:flags+=['-fsanitize=address,undefined','-fno-omit-frame-pointer','-fno-sanitize-recover=all']
  common=['-O2','-g','-pthread','-Wall','-Wextra','-Werror','-Wno-unused-function','-Wno-unused-variable','-Wno-misleading-indentation',*flags]
  obj=w/(variant+'.o');provider=w/(variant+'-provider.o');binary=w/variant
  # Do NOT put the mock Mach include directory on the real mapping TU.
  subprocess.run([os.getenv('CC','cc'),'-std=c11',*common,'-I'+str(root/'build/ntdll-unix'),'-c',str(src),'-o',str(obj)],check=True)
  subprocess.run([os.getenv('CXX','c++'),'-std=c++17',*common,'-I'+str(w),'-I'+str(root/'build/dxmt-ios'),'-I'+str(root/'tests/fixtures'),'-c',str(root/'tests/host/fixtures/private-budget-provider.cpp'),'-o',str(provider)],check=True)
  subprocess.run([os.getenv('CXX','c++'),*common,str(obj),str(provider),'-o',str(binary)],check=True)
  result=subprocess.run([str(binary),str(a.hold_seconds)],text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=180+4*a.hold_seconds,env=dict(os.environ,TMPDIR=str(w)))
  if a.output:a.output.mkdir(parents=True,exist_ok=True);(a.output/(variant+'.log')).write_text(result.stdout)
  print(result.stdout,end='',flush=True);result.check_returncode()
