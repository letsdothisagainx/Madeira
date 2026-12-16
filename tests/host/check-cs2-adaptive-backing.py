#!/usr/bin/env python3
"""Frozen installed producer versus actual fresh-plan/caller/controller.
Distribution replay uses owned metadata and a modeled graphics-adjusted native
budget, not measured RAM. Separate native cases use real owned RW mmap/file
producers and sentinels. No live guest mapping, protected-page probe or fault.
"""
from private_receipt_link import optional_private_link
from pathlib import Path
import hashlib,os,subprocess,tempfile
root=Path(__file__).resolve().parents[2]
h=root/'tests/host/check-cs2-fresh-subcommit.py';n={'__file__':str(h)}
exec(compile(h.read_text().split('baseline=')[0],str(h),'exec'),n)
old_h=root/'tests/fixtures/cs2-adaptive-fcd44fc9.h';old_c=root/'tests/fixtures/cs2-adaptive-commit-fcd44fc9.c'
assert hashlib.sha256(old_h.read_bytes()).hexdigest()=='5b6f67959ea964e6bf635a96e8861319c49da9d5b33b4106d0a3ad6388faf985'
assert hashlib.sha256(old_c.read_bytes()).hexdigest()=='986a95ad6c2caca4a77433629db42af33040a2397b5e7361dc8228e0243fc99d'
replay=r'''
#include <pthread.h>
#define M (UINT64_C(1)<<20)
struct replay_view {unsigned char guest[262144],file[262144];struct file_view view;};
static struct replay_view views[6];static unsigned current;
static void save(void){memcpy(views[current].guest,guest,sizeof(guest));memcpy(views[current].file,file,sizeof(file));views[current].view=view;}
static void choose(unsigned i){save();current=i;reservation=UINT64_C(0x100000000)+(uint64_t)i*(UINT64_C(1)<<30);memcpy(guest,views[i].guest,sizeof(guest));memcpy(file,views[i].file,sizeof(file));view=views[i].view;if(!view.size)view=(struct file_view){(void*)reservation,UINT64_C(1)<<30,3,0,owner,++generation,NULL,NULL};}
static void retire_all(void){for(unsigned i=0;i<6;i++)md_churn_unmapped(UINT64_C(0x100000000)+(uint64_t)i*(UINT64_C(1)<<30),UINT64_C(1)<<30,++now);}
static pthread_mutex_t vm=PTHREAD_MUTEX_INITIALIZER;
static void *worker(void *arg){unsigned index=(unsigned)(uintptr_t)arg;for(unsigned i=0;i<32;i++){assert(!pthread_mutex_lock(&vm));choose(index);assert(!commit(800*M+i*M,M));assert(!pthread_mutex_unlock(&vm));}return NULL;}
int main(void){
 reset();memset(views,0,sizeof(views));current=0;native_available=512*M;
 for(unsigned i=0;i<16;i++)CHECK(!commit(i*M,512u<<10));
 for(unsigned v=0;v<4;v++){choose(v);for(unsigned i=1;i<=4;i++)CHECK(!commit(i*64*M,M));}
 choose(0);CHECK(!commit(768*M,32*M));CHECK(MD_CHURN_GET(held)==32*M);
 /* Full old allowance, then twelve early large allocations and 128 later
  * small ranges across four skewed views. No elapsed-time/map/address rule. */
 native_available=875*M;uint64_t before=mapped_bytes,coverage=0,logical=0;
 for(unsigned v=0;v<4;v++){
  choose(v);
  for(unsigned i=0;i<3;i++){
   size_t offset=(320+128*i)*M;CHECK(!commit(offset,128*M));
   for(unsigned p=0;p<71;p++){coverage+=!file[(offset+p*MD_CHURN_PAGE)/page_size];logical++;}
  }
  for(unsigned i=0;i<32;i++){
   size_t offset=(16+i)*M;CHECK(!commit(offset,M));
   for(unsigned p=0;p<64;p++){coverage+=!file[(offset+p*MD_CHURN_PAGE)/page_size];logical++;}
  }
 }
#ifdef FROZEN
 CHECK(!coverage&&mapped_bytes-before==(12*128+128)*M&&MD_CHURN_GET(held)==32*M);
 printf("BASELINE fcd44fc9: representative-hot-pages=%llu/%llu external-transition=%llu legacy-held=%llu\n",(unsigned long long)coverage,(unsigned long long)logical,(unsigned long long)(mapped_bytes-before),(unsigned long long)MD_CHURN_GET(held));
#else
 CHECK(coverage>0&&mapped_bytes-before<(12*128+128)*M&&MD_CHURN_GET(adaptive_held)<=MD_CHURN_ADAPTIVE_CAP&&MD_CHURN_GET(held)==32*M);
 CHECK(MD_CHURN_GET(reservation_held)>0&&MD_CHURN_GET(ordinary_held)<=MD_CHURN_ORDINARY_CAP);
 printf("CANDIDATE representative-hot-pages=%llu/%llu external-transition=%llu legacy-held=%llu adaptive-held=%llu modeled-available=%llu\n",(unsigned long long)coverage,(unsigned long long)logical,(unsigned long long)(mapped_bytes-before),(unsigned long long)MD_CHURN_GET(held),(unsigned long long)MD_CHURN_GET(adaptive_held),(unsigned long long)native_available);
 struct md_churn_large_range large_plan[MD_CHURN_LARGE_INTERVALS];
 CHECK(md_churn_large_plan(reservation,UINT64_C(1)<<30,reservation+96*M,96*M,64*M,large_plan)==8);
 CHECK(large_plan[7].bytes==16*M);
 for(unsigned i=0;i<8;i++){CHECK(large_plan[i].bytes>=M);if(i)CHECK(large_plan[i-1].base+large_plan[i-1].bytes<=large_plan[i].base);}
 CHECK(md_churn_large_plan(reservation,UINT64_C(1)<<30,reservation+64*M,32*M,128*M,large_plan)==1&&large_plan[0].bytes==32*M);
 CHECK(!md_churn_large_plan(reservation,UINT64_C(1)<<30,reservation+1,64*M,64*M,large_plan));
 CHECK(!md_churn_large_plan(reservation,UINT64_C(1)<<30,reservation+1000*M,64*M,64*M,large_plan));
 CHECK(!md_churn_large_plan(UINTPTR_MAX-M,UINT64_C(1)<<30,UINTPTR_MAX-M,64*M,64*M,large_plan));
 CHECK(!md_churn_large_plan(reservation,UINT64_C(1)<<30,reservation,64*M,M-1,large_plan));
 /* Exhaust the bounded planner's low-budget and host-page boundaries without
  * touching payloads. A canary detects writing beyond its eight ranges. */
 for(uint64_t allowance=0;allowance<=MD_CHURN_REQUEST_CAP+MD_CHURN_PAGE;allowance+=MD_CHURN_PAGE){
  struct {struct md_churn_large_range p[8];uint64_t canary;} bounded={.canary=UINT64_C(0x123456789abcdef0)};
  unsigned count=md_churn_large_plan(reservation,UINT64_C(1)<<30,reservation+96*M,96*M,allowance,bounded.p);uint64_t total=0;
  CHECK(count<=8&&bounded.canary==UINT64_C(0x123456789abcdef0));
  if(allowance<M)CHECK(!count);else CHECK(count);
  for(unsigned i=0;i<count;i++){CHECK(bounded.p[i].bytes>=M&&!(bounded.p[i].bytes&(MD_CHURN_PAGE-1))&&!(bounded.p[i].base&(MD_CHURN_PAGE-1)));CHECK(bounded.p[i].base>=reservation+96*M&&bounded.p[i].base+bounded.p[i].bytes<=reservation+192*M);if(i)CHECK(bounded.p[i-1].base+bounded.p[i-1].bytes<=bounded.p[i].base);total+=bounded.p[i].bytes;}
  CHECK(total<=allowance&&total<=MD_CHURN_REQUEST_CAP);if(count)CHECK(bounded.p[0].base==reservation+96*M);
  if(allowance>=2*M)CHECK(bounded.p[count-1].base+bounded.p[count-1].bytes==reservation+192*M);
 }
 uint64_t held=MD_CHURN_GET(adaptive_held),active=MD_CHURN_GET(active);
 choose(4);native_available=4*native_floor-1;CHECK(!commit(0,M));CHECK(MD_CHURN_GET(adaptive_held)==held&&MD_CHURN_GET(active)==active);
 native_available=2*native_floor+MD_CHURN_GET(held)+2*(held+M)-1;CHECK(!commit(2*M,M));CHECK(MD_CHURN_GET(adaptive_held)==held);
 native_available=875*M;budget_valid=0;CHECK(!commit(4*M,M));CHECK(MD_CHURN_GET(adaptive_held)==held);budget_valid=1;
 native_available=2048*M;
 pthread_t threads[4];for(unsigned i=0;i<4;i++)CHECK(!pthread_create(&threads[i],NULL,worker,(void*)(uintptr_t)i));
 for(unsigned i=0;i<4;i++)CHECK(!pthread_join(threads[i],NULL));
 CHECK(MD_CHURN_GET(adaptive_held)<=MD_CHURN_ADAPTIVE_CAP&&MD_CHURN_GET(ordinary_held)==MD_CHURN_ORDINARY_CAP&&MD_CHURN_GET(reservation_held)<=4*MD_CHURN_RESERVATION_CAP);
 choose(4);CHECK(!commit(128*M,96*M));choose(5);CHECK(!commit(128*M,96*M));
 CHECK(MD_CHURN_GET(adaptive_held)>MD_CHURN_ADAPTIVE_CAP-MD_CHURN_ADAPTIVE_MIN&&MD_CHURN_GET(adaptive_held)<=MD_CHURN_ADAPTIVE_CAP&&MD_CHURN_GET(adaptive_peak)==MD_CHURN_GET(adaptive_held)&&MD_CHURN_GET(held)==MD_CHURN_CAP);
 choose(4);CHECK(!commit(8*M,M));CHECK(MD_CHURN_GET(adaptive_held)>MD_CHURN_ADAPTIVE_CAP-MD_CHURN_ADAPTIVE_MIN);
 retire_all();CHECK(!MD_CHURN_GET(held)&&!MD_CHURN_GET(adaptive_held)&&!MD_CHURN_GET(active));
 /* Ordinary metadata retirement cycles include partial/duplicate receipts,
  * unchanged owner address with a new lease, native failure and table bounds. */
 for(unsigned cycle=0;cycle<96;cycle++){
  reset();native_available=875*M;lease=100+cycle;view.ios_evidence_owner=owner;
  CHECK(!commit(0,M));CHECK(MD_CHURN_GET(adaptive_held)==M);
  md_churn_unmapped(reservation,MD_CHURN_PAGE,++now);CHECK(MD_CHURN_GET(adaptive_held)==M-MD_CHURN_PAGE);
  md_churn_unmapped(reservation,MD_CHURN_PAGE,++now);CHECK(MD_CHURN_GET(adaptive_held)==M-MD_CHURN_PAGE);
  md_churn_unmapped(reservation,M,++now);CHECK(!MD_CHURN_GET(adaptive_held));
 }
 reset();native_available=875*M;release_ok=0;map_result=IOS_SW_MAPFAIL;
 CHECK(!commit(0,M));CHECK(!MD_CHURN_GET(adaptive_held)&&!MD_CHURN_GET(held)&&!MD_CHURN_GET(active)&&MD_CHURN_GET(adaptive_map_failures)==1);
 reset();native_available=875*M;fixture_drop_after_map=1;
 CHECK(!commit(96*M,96*M));fixture_drop_after_map=0;
 CHECK(MD_CHURN_GET(reservation_maps)==1&&MD_CHURN_GET(reservation_bytes)==12*M&&MD_CHURN_GET(adaptive_held)==12*M&&mapped_bytes==84*M);
 CHECK(file[(96*M)/page_size]&&!file[(180*M)/page_size]&&!file[(191*M)/page_size]);
 reset();native_available=875*M;release_ok=0;map_result=IOS_SW_MAPFAIL;
 CHECK(!commit(96*M,96*M));CHECK(!MD_CHURN_GET(adaptive_held)&&!MD_CHURN_GET(reservation_held)&&!MD_CHURN_GET(active)&&MD_CHURN_GET(adaptive_map_failures)>=8);
 reset();native_available=875*M;budget_valid=0;CHECK(!commit(96*M,96*M));CHECK(!MD_CHURN_GET(adaptive_held)&&!MD_CHURN_GET(active));
 reset();native_available=875*M;protection_result=-2;CHECK(commit(96*M,96*M)==-2);CHECK(!query_calls&&!MD_CHURN_GET(adaptive_grants));
 reset();native_available=875*M;protection_result=-2;CHECK(commit(0,M)==-2);CHECK(!query_calls&&!maps&&!MD_CHURN_GET(adaptive_grants));
 reset();native_available=875*M;view.ios_flags=IOS_VIEW_QUARANTINED;CHECK(!commit(0,M));CHECK(!MD_CHURN_GET(adaptive_held)&&!query_calls);
 reset();native_available=875*M;alias=1;CHECK(!commit(0,M));CHECK(!MD_CHURN_GET(adaptive_held)&&!query_calls);
 reset();native_available=875*M;lease=0;CHECK(!commit(0,M));CHECK(!MD_CHURN_GET(adaptive_held)&&!query_calls);
 reset();native_available=875*M;view.ios_evidence_owner=owner+1;CHECK(!commit(0,M));CHECK(!MD_CHURN_GET(adaptive_held)&&!query_calls);
 CHECK(!md_churn_adaptive_size(M-1)&&!md_churn_adaptive_size(8*M)&&md_churn_adaptive_size(128*M)==2*M);
 struct md_churn_view fake={.bytes=M,.owner=1,.lease=1,.generation=1,.direct=1,.adaptive=1};
 CHECK(!md_churn_adaptive_can_admit(&fake,UINT64_MAX,UINT64_MAX/4+1));
 /* Fragmented native survivors can occupy the bounded table without using
  * much logical credit. No eviction or stale-address adoption is permitted. */
 reset();native_available=2048*M;
 for(unsigned i=0;i<MD_CHURN_VIEWS;i++){
  uintptr_t at=UINT64_C(0x100000000)+(uint64_t)i*2*M;
  struct md_churn_view *v=md_churn_begin(owner,lease,1000+i,at,M,++now,1);
  CHECK(v);v->adaptive=1;CHECK(md_churn_admit(v,native_available,native_floor));
  md_churn_unmapped(at+MD_CHURN_PAGE,M-MD_CHURN_PAGE,++now);
 }
 CHECK(MD_CHURN_GET(active)==MD_CHURN_VIEWS&&MD_CHURN_GET(adaptive_held)==MD_CHURN_VIEWS*MD_CHURN_PAGE);
 CHECK(!md_churn_begin(owner,lease,9999,UINT64_C(0x200000000),M,++now,1));
 /* One free row cannot satisfy a multi-row native group. Preparation must not
  * evict its own unpublished members and publish duplicate row pointers. */
 md_churn_unmapped(UINT64_C(0x100000000),MD_CHURN_PAGE,++now);
 uint64_t rows_held=MD_CHURN_GET(adaptive_held),rows_active=MD_CHURN_GET(active);
 struct file_view limited_view={(void*)UINT64_C(0x200000000),UINT64_C(1)<<30,3,0,owner,++generation,NULL,NULL};
 struct ios_churn_budget limited_budget={0};
 CHECK(!ios_churn_reservation_commit((void*)(UINT64_C(0x200000000)+96*M),24*M,3,&limited_view,owner,lease,&limited_budget));
 CHECK(MD_CHURN_GET(adaptive_held)==rows_held&&MD_CHURN_GET(active)==rows_active);
 for(unsigned i=0;i<MD_CHURN_VIEWS;i++)CHECK(!md_churn_views[i].prepared);

 md_churn_unmapped(UINT64_C(0x100000000),UINT64_C(1)<<30,++now);CHECK(!MD_CHURN_GET(adaptive_held)&&!MD_CHURN_GET(active));
 reset();native_available=2048*M;
 memset(views,0,sizeof(views));current=0;reservation=UINT64_C(0x100000000);reset();native_available=2048*M;
 for(unsigned i=0;i<32;i++)CHECK(!commit(i*4*M,4*M));
 for(unsigned i=0;i<3;i++){choose(i);CHECK(!commit(256*M,24*M));}choose(3);
 CHECK(MD_CHURN_GET(adaptive_held)==200*M);
 struct md_churn_view boundary={.bytes=M,.owner=owner,.lease=lease,.generation=view.ios_evidence_id,.direct=1,.adaptive=2};
 uint64_t exact=2*native_floor+2*(MD_CHURN_GET(adaptive_held)+M);
 CHECK(exact>4*native_floor&&!md_churn_adaptive_can_admit(&boundary,exact-1,native_floor));
 CHECK(md_churn_adaptive_can_admit(&boundary,exact,native_floor));
 retire_all();CHECK(!MD_CHURN_GET(adaptive_held));
 puts("PASS pressure/unknown/graphics-adjusted boundary, 256-MiB ceiling plus unchanged legacy32, concurrent serialized grants, 96 retirement lifetimes, failure rollback, exclusions and checked arithmetic");
#endif
 retire_all();return 0;
}
'''
provider='#include <stdint.h>\nextern uint64_t native_available,native_floor,query_calls;extern int budget_valid;\nint madeira_private_commit_budget(uint64_t*a,uint64_t*f){++query_calls;*a=native_available;*f=native_floor;return budget_valid;}\n'
mh=root/'tests/host/check-cs2-retained-recommit.py';m={'__file__':str(mh)}
exec(compile(mh.read_text().split('with tempfile.TemporaryDirectory')[0],str(mh),'exec'),m)
mapped=r'''
#define M (UINT64_C(1)<<20)
int main(void){
 init_native();fresh();native_available=875*M;
 view.size=M;
 ios_swap_commit(bytes(),M,VPROT_READ|VPROT_WRITE|VPROT_COMMITTED,&view,IOS_SWAP_FRESH_VIEW);
 CHECK(MD_CHURN_GET(adaptive_held)==M&&!maps&&zero_bytes(bytes(),M));
 fresh();native_available=875*M;
 memset(bytes()+2*M,0x5d,MD_CHURN_PAGE);CHECK(!commit(0,2*M));
 CHECK(MD_CHURN_GET(adaptive_held)==2*M&&!MD_CHURN_GET(held)&&!maps&&zero_bytes(bytes(),2*M));
#ifdef __APPLE__
 CHECK(!external_pager(bytes()));
#endif
 memset(bytes(),0x9b,2*M);CHECK(decommit(0,2*M)==bytes());CHECK(MD_CHURN_GET(adaptive_held)==2*M);
 memset(bytes(),0xa7,2*M);CHECK(!commit(0,2*M));CHECK(zero_bytes(bytes(),2*M)&&MD_CHURN_GET(retained_reuses)==1&&MD_CHURN_GET(adaptive_held)==2*M);
 for(unsigned p=0;p<MD_CHURN_PAGE;p++)CHECK(bytes()[2*M+p]==0x5d);
 memset(bytes(),0x69,2*M);CHECK(decommit(M,M)==bytes()+M);CHECK(!commit(M,M));
 for(unsigned p=0;p<M;p++)CHECK(bytes()[p]==0x69);CHECK(zero_bytes(bytes()+M,M));
 /* A failed optional replacement cannot refund old native ownership. */
 CHECK(decommit(0,M)==bytes());native_refuse=1;map_result=IOS_SW_MAPFAIL;
 uint64_t before=MD_CHURN_GET(adaptive_held);CHECK(!commit(0,M));CHECK(MD_CHURN_GET(adaptive_held)==before);
 native_refuse=0;map_result=IOS_SW_BACKED;
 fresh();native_available=875*M;memset(bytes(),0x71,MD_CHURN_PAGE);guest[0]=3|VPROT_COMMITTED;
 memset(bytes()+2*M,0x5d,MD_CHURN_PAGE);CHECK(!commit(0,2*M));
 for(unsigned p=0;p<MD_CHURN_PAGE;p++)CHECK(bytes()[p]==0x71);CHECK(zero_bytes(bytes()+MD_CHURN_PAGE,2*M-MD_CHURN_PAGE));
 for(unsigned p=0;p<MD_CHURN_PAGE;p++)CHECK(bytes()[2*M+p]==0x5d);
 fresh();native_available=875*M;CHECK(!commit(0,128*M));uint64_t selected=MD_CHURN_GET(adaptive_held);CHECK(selected<=MD_CHURN_RESERVATION_CAP&&selected>=16*M&&mapped_bytes==128*M-selected);
 memset(bytes(),0x3b,128*M);CHECK(decommit(0,128*M)==bytes());CHECK(!commit(0,128*M));CHECK(zero_bytes(bytes(),128*M)&&MD_CHURN_GET(adaptive_held)==selected);
#ifdef __APPLE__
 CHECK(!external_pager(bytes())&&external_pager(bytes()+2*M));
#endif
 CHECK(!munmap((void*)reservation,UINT64_C(1)<<30));md_churn_unmapped(reservation,UINT64_C(1)<<30,++now);close(backing_fd);
 CHECK(!MD_CHURN_GET(held)&&!MD_CHURN_GET(adaptive_held)&&!MD_CHURN_GET(active));
 puts("PASS real owned anonymous/file mmap: complete small range, distributed bounded fresh reservation subcommit, zero-on-recommit, partial reuse, native refusal, mixed committed-page and neighboring sentinels, full 128-MiB content verification and native retirement");return 0;
}
'''
with tempfile.TemporaryDirectory(prefix='madeira-adaptive-') as tmp:
 p=Path(tmp);(p/'provider.c').write_text(provider)
 for label in ('baseline','candidate','mapped'):
  if label=='mapped':
   code=m['common']+m['darwin']+n['function']('static int __attribute__((noinline)) ios_churn_recommit_zero(')+n['function']('static int __attribute__((noinline)) ios_churn_interior_commit(')+n['function']('static void ios_swap_commit(')+n['mixed']+n['caller']+n['function']('static void *__attribute__((noinline)) ios_churn_decommit_zero(')+m['setup']+mapped
  else:
   code=n['common'].replace('static const uintptr_t reservation=','static uintptr_t reservation=')+(old_c.read_text() if label=='baseline' else n['function']('static void ios_swap_commit('))+n['mixed']+n['caller']+n['unmap_adapters']+n['setup']+replay
   if label=='baseline':code=code.replace('#include "cs2_churn_backing.h"','#include "'+str(old_h)+'"')
  if label!='mapped':
   old='static void *anon_mmap_fixed(void*b,size_t n,int p,int f){(void)n;(void)p;(void)f;return release_ok?b:MAP_FAILED;}'
   replacement='static int fixture_drop_after_map;\nstatic void *anon_mmap_fixed(void*b,size_t n,int p,int f){(void)n;(void)p;(void)f;if(release_ok&&fixture_drop_after_map)native_available=UINT64_C(512)<<20;return release_ok?b:MAP_FAILED;}'
   assert old in code;code=code.replace(old,replacement)
  src=p/(label+'.c');src.write_text(code.replace('host_page_size','fixture_host_page_size'))
  for san in (False,True):
   binary=p/(label+('-san' if san else ''));cmd=[os.getenv('CC','cc'),*optional_private_link(),'-std=c11','-O1' if san else '-O2','-g','-pthread','-Wall','-Wextra','-Werror','-Wno-unused-function','-Wno-unused-variable','-Wno-misleading-indentation','-I'+str(root/'build/ntdll-unix')]
   if label=='baseline':cmd+=['-DFROZEN=1']
   if san:cmd+=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
   subprocess.run(cmd+[str(src),str(p/'provider.c'),'-o',str(binary)],check=True);subprocess.run([str(binary)],check=True,timeout=45)
   print('PASS',label,'ASan/UBSan' if san else 'normal',flush=True)
