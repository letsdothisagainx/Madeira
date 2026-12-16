#!/usr/bin/env python3
"""Production decoder, fresh planner, commit caller and allocation controller.
The replay matches observed early count/bytes and large-reservation class, not
an unavailable exact allocation trace. TLS, VM metadata, budget and file-map
receipts are explicit adapters. No guest payload or captured code executes.
"""
from private_receipt_link import optional_private_link
from pathlib import Path
import hashlib, os, subprocess, tempfile
root=Path(__file__).resolve().parents[2]
harness=root/'tests/host/check-cs2-fresh-subcommit.py'
n={'__file__':str(harness)}
exec(compile(harness.read_text().split('baseline=')[0],str(harness),'exec'),n)
old_h=root/'tests/fixtures/cs2-allowance-cd40f520.h'
old_c=root/'tests/fixtures/cs2-allowance-cd40f520.c'
assert hashlib.sha256(old_h.read_bytes()).hexdigest()=='8b5d77b3df62bb12474fe793e59f081b945c8cf3dfa589475170a123881ab239'
assert hashlib.sha256(old_c.read_bytes()).hexdigest()=='91590c5ab0c7d30f350dd160efa15f0726d9fa3ff03c70a5b9abf8dd38008d83'
code=n['common'].replace('static const uintptr_t reservation=','static uintptr_t reservation=')
body=n['function']('static void ios_swap_commit(')
setup=n['setup']+r'''
#define M (UINT64_C(1)<<20)
struct replay_view {unsigned char guest[262144],file[262144];struct file_view view;};
static struct replay_view views[8];
static unsigned current;
static void save(void){memcpy(views[current].guest,guest,sizeof(guest));memcpy(views[current].file,file,sizeof(file));views[current].view=view;}
static void choose(unsigned index){
 save();current=index;reservation=UINT64_C(0x100000000)+(uint64_t)index*(UINT64_C(1)<<30);
 memcpy(guest,views[index].guest,sizeof(guest));memcpy(file,views[index].file,sizeof(file));view=views[index].view;
 if(!view.size)view=(struct file_view){(void*)reservation,UINT64_C(1)<<30,3,0,owner,++generation,NULL,NULL};
}
static void begin(void){memset(views,0,sizeof(views));current=0;reservation=UINT64_C(0x100000000);reset();}
static void clear_guest(size_t offset,size_t bytes){for(size_t i=offset/page_size;i<(offset+bytes)/page_size;i++)guest[i]&=~VPROT_COMMITTED;}
static void actual_release(size_t offset,size_t bytes){
 /* Authoritative successful native removal receipt adapter. Mere decommit
  * never invokes this; its distinct assertion is below. */
 md_churn_unmapped(reservation+offset,bytes,++now);clear_guest(offset,bytes);
 for(size_t i=offset/page_size;i<(offset+bytes)/page_size;i++)file[i]=0;
 for(unsigned i=0;i<ios_swap_n;){
  uintptr_t a=(uintptr_t)ios_swap_ext[i].va,b=a+ios_swap_ext[i].len;
  if(a>=reservation+offset && b<=reservation+offset+bytes){ios_swap_ext[i]=ios_swap_ext[--ios_swap_n];continue;}++i;
 }
}
#include <pthread.h>
static pthread_mutex_t vm=PTHREAD_MUTEX_INITIALIZER;
static void *concurrent(void *arg){
 unsigned index=(unsigned)(uintptr_t)arg;
 for(unsigned life=0;life<100;life++){
  assert(!pthread_mutex_lock(&vm));choose(index);owner=1000;lease=20000;
  view.ios_evidence_owner=owner;view.ios_evidence_id=++generation;
  assert(!commit(128*M,M));save();assert(!pthread_mutex_unlock(&vm));
  assert(!pthread_mutex_lock(&vm));choose(index);owner=1000;lease=20000;
  actual_release(0,view.size);save();assert(!pthread_mutex_unlock(&vm));
 }
 return NULL;
}
int main(void){
 begin();size_t offset=0;
 for(unsigned i=0;i<35;i++){size_t bytes=i<30?M:384u<<10;CHECK(!commit(offset,bytes));offset+=bytes;}
 CHECK(offset==33423360);
 uint64_t early=MD_CHURN_GET(held),early_maps=mapped_bytes;
#ifdef FROZEN
 CHECK(early==33423360&&MD_CHURN_GET(bypasses)==35);
#else
 CHECK(early==8*M&&MD_CHURN_GET(general_held)==8*M&&MD_CHURN_GET(active)==8);
#endif
 uint64_t late_before=MD_CHURN_GET(bypasses),backed_before=mapped_bytes;
 /* Six simultaneous growing 1-GiB private views. Four independent fresh
  * interior regions per view; no sampled address, map or timestamp enters
  * production. Each request retains the normal committed anonymous remainder
  * if its optional file producer cannot install backing. */
 for(unsigned v=0;v<6;v++){
  choose(v);
  for(unsigned region=1;region<=4;region++)CHECK(!commit(region*64*M,4*M));
  if(v==3){
#ifdef FROZEN
   CHECK(MD_CHURN_GET(bypasses)==late_before);
#else
   CHECK(MD_CHURN_GET(bypasses)-late_before==16&&MD_CHURN_GET(stream_held)==16*M);
#endif
   printf("FOUR observed-class large views: late-bypasses=%llu late-anonymous=%llu\n",(unsigned long long)(MD_CHURN_GET(bypasses)-late_before),(unsigned long long)(MD_CHURN_GET(bytes)-early));
  }
 }
 uint64_t late=MD_CHURN_GET(bypasses)-late_before,late_backed=mapped_bytes-backed_before;
#ifdef FROZEN
 CHECK(!late&&MD_CHURN_GET(held)==33423360&&late_backed==96*M);
 /* Ordinary return-value assertion only: do not execute an old OOB access. */
 for(unsigned i=0;i<1000;i++){choose(7);CHECK(!commit((i<600?i:599)*M,M));clear_guest((i<600?i:599)*M,M);memset(file,0,sizeof(file));ios_swap_n=0;}
 CHECK(MD_CHURN_GET(active)==512&&MD_CHURN_GET(tracking_denied)>0);
 printf("BASELINE cd40: early=%llu late-bypasses=%llu late-file=%llu tracking-active=%llu denied=%llu\n",(unsigned long long)early,(unsigned long long)late,(unsigned long long)late_backed,(unsigned long long)MD_CHURN_GET(active),(unsigned long long)MD_CHURN_GET(tracking_denied));return 0;
#else
 CHECK(late==24&&late_backed==72*M&&MD_CHURN_GET(stream_held)==24*M&&MD_CHURN_GET(held)==32*M);
 CHECK(MD_CHURN_GET(peak)==32*M&&MD_CHURN_GET(active)==32);
 /* The new tier queries fresh headroom even after the old lane fills, but
  * a below-threshold result must not allocate a tracking row. Rejected records cannot steal capacity or a successor lifetime. */
 uint64_t queries=query_calls,tracked=MD_CHURN_GET(active);
 for(unsigned i=0;i<1000;i++){choose(7);CHECK(!commit((i<600?i:599)*M,M));clear_guest((i<600?i:599)*M,M);memset(file,0,sizeof(file));ios_swap_n=0;}
 CHECK(query_calls==queries+1000&&MD_CHURN_GET(active)==tracked&&!MD_CHURN_GET(tracking_denied));
 /* Sustained actual native retirement/reallocation, same process and region.
  * The FIFO of charged rows must recycle without exceeding any lane cap. */
 choose(0);
 for(unsigned cycle=0;cycle<200;cycle++){
  actual_release(64*M,M);CHECK(MD_CHURN_GET(held)==31*M&&MD_CHURN_GET(stream_held)==23*M);
  CHECK(!commit(64*M,M));CHECK(MD_CHURN_GET(held)==32*M&&MD_CHURN_GET(stream_held)==24*M);
 }
 CHECK(MD_CHURN_GET(stream_bypasses)==224&&MD_CHURN_GET(stream_bytes)==224*M);
 /* Guest decommit and failed native retirement retain the complete charge.
  * Partial successful removal returns exactly the selected live pages. */
 clear_guest(64*M,M);CHECK(MD_CHURN_GET(held)==32*M);
 actual_release(64*M,M/2);CHECK(MD_CHURN_GET(held)==32*M-M/2);
 actual_release(64*M,M/2);CHECK(MD_CHURN_GET(held)==32*M-M/2);
 CHECK(!commit(64*M,M/2)&&MD_CHURN_GET(held)==32*M-M/2); /* conservative split-envelope fallback */
 actual_release(64*M,M);CHECK(MD_CHURN_GET(held)==31*M);
 CHECK(!commit(64*M,M)&&MD_CHURN_GET(held)==32*M);
 /* Unknown/insufficient native pressure: rejection rolls back only the
  * candidate row; current charged neighbors and all other owners stay live. */
 actual_release(64*M,M);queries=query_calls;tracked=MD_CHURN_GET(active);budget_valid=0;
 CHECK(!commit(64*M,M)&&query_calls==queries+1&&MD_CHURN_GET(active)==tracked&&MD_CHURN_GET(direct_aborted)==1);
 CHECK(MD_CHURN_GET(held)==31*M&&MD_CHURN_GET(stream_held)==23*M);
 actual_release(64*M,M);memset(file+(64*M/page_size),0,M/page_size);ios_swap_n=0;
 budget_valid=1;native_available=2*native_floor+32*M-1;tracked=MD_CHURN_GET(active);
 CHECK(!commit(64*M,M)&&MD_CHURN_GET(active)==tracked&&MD_CHURN_GET(direct_aborted)==2&&MD_CHURN_GET(pressure_denied)==1);
 /* Same address with a foreign view generation cannot inherit a live record.
  * Optional backing failure keeps the guest status and old owned charge. */
 choose(1);clear_guest(64*M,M);memset(file+(64*M/page_size),0,M/page_size);ios_swap_n=0;view.ios_evidence_id=++generation;
 native_available=UINT64_C(512)<<20;map_result=IOS_SW_MAPFAIL;uint64_t held=MD_CHURN_GET(held);
 CHECK(!commit(64*M,M)&&MD_CHURN_GET(held)==held);map_result=IOS_SW_BACKED;
 /* A later owned lifetime starts only after authoritative native release. */
 md_churn_unmapped(reservation,view.size,++now);memset(guest,0,sizeof(guest));memset(file,0,sizeof(file));ios_swap_n=0;
 owner=2;lease=35;view.ios_evidence_owner=owner;view.ios_evidence_id=++generation;
 CHECK(!commit(128*M,M)&&MD_CHURN_GET(held)==held-4*M+M);
 printf("CANDIDATE early=%llu early-file=%llu late-bypasses=%llu late-file=%llu cumulative-stream=%llu peak=%llu active=%llu tracking-denied=%llu\n",(unsigned long long)early,(unsigned long long)early_maps,(unsigned long long)late,(unsigned long long)late_backed,(unsigned long long)MD_CHURN_GET(stream_bytes),(unsigned long long)MD_CHURN_GET(peak),(unsigned long long)MD_CHURN_GET(active),(unsigned long long)MD_CHURN_GET(tracking_denied));
 for(unsigned v=0;v<8;v++){choose(v);actual_release(0,view.size);}
 CHECK(!MD_CHURN_GET(held)&&!MD_CHURN_GET(general_held)&&!MD_CHURN_GET(stream_held));
 for(unsigned life=0;life<128;life++){
  owner=(life&1)?42:10;lease=life+100;view.ios_evidence_owner=owner;view.ios_evidence_id=++generation;
  for(unsigned band=2;band<6;band++)CHECK(!commit(band*64*M,M));
  CHECK(MD_CHURN_GET(stream_held)==4*M&&MD_CHURN_GET(active)==4);
  uint64_t q=query_calls,vdeny=MD_CHURN_GET(view_denied),bdeny=MD_CHURN_GET(band_denied);
  CHECK(!commit(6*64*M,M)&&query_calls==q+1&&MD_CHURN_GET(view_denied)==vdeny+1);
  CHECK(!commit(128*M+4*M,M)&&query_calls==q+2&&MD_CHURN_GET(band_denied)==bdeny+1);
  actual_release(0,view.size);CHECK(!MD_CHURN_GET(held)&&!MD_CHURN_GET(active));
 }
 unsigned lane;uint64_t region;
 CHECK(!md_churn_select(0,lease,view.ios_evidence_id,reservation,view.size,reservation,M,1,&lane,&region));
 CHECK(!md_churn_select(owner,lease,0,reservation,view.size,reservation,M,1,&lane,&region));
 CHECK(!md_churn_select(owner,lease,view.ios_evidence_id,UINTPTR_MAX-M,2*M,UINTPTR_MAX-M,M,1,&lane,&region));
 CHECK(!md_churn_select(owner,lease,view.ios_evidence_id,reservation,view.size,reservation+1,M,1,&lane,&region));
 pthread_t workers[4];for(unsigned i=0;i<4;i++)CHECK(!pthread_create(workers+i,NULL,concurrent,(void*)(uintptr_t)(i+1)));
 for(unsigned i=0;i<4;i++)CHECK(!pthread_join(workers[i],NULL));
 CHECK(!MD_CHURN_GET(held)&&!MD_CHURN_GET(active)&&!MD_CHURN_GET(stream_held));
 puts("PASS four concurrent direct allocators through serialized production decisions, release and owner-lifetime changes; all lane/commitment balances return to zero");
 puts("PASS 128 repeated owner/lease/view lifetimes; exact native retirement, per-view/per-region ceilings and same-region fallback with bounded fresh headroom queries and no retained rejected rows");
 puts("PASS actual production selection/caller/planner: distributed fresh interior backing, sustained releases, lane/view/region caps, pressure rollback, partial decommit and lifetime isolation; logical coverage, not measured physical savings");return 0;
#endif
}
'''
with tempfile.TemporaryDirectory(prefix='madeira-reservation-distribution-') as tmp:
 p=Path(tmp);(p/'provider.c').write_text('''#include <stdint.h>
extern uint64_t native_available,native_floor,query_calls;extern int budget_valid;
int madeira_private_commit_budget(uint64_t*a,uint64_t*f){++query_calls;*a=native_available;*f=native_floor;return budget_valid;}
''')
 for label in ('baseline','candidate'):
  c=code+(old_c.read_text() if label=='baseline' else body)+n['mixed']+n['caller']+n['unmap_adapters']+setup
  if label=='baseline':c=c.replace('#include "cs2_churn_backing.h"','#include "'+str(old_h)+'"')
  src=p/(label+'.c');src.write_text(c)
  for san in (False,True):
   binary=p/(label+('-san' if san else ''));cmd=[os.getenv('CC','cc'),*optional_private_link(),'-std=c11','-O1' if san else '-O2','-g','-pthread','-Wall','-Wextra','-Werror','-Wno-unused-function','-Wno-unused-variable','-I'+str(root/'build/ntdll-unix')]
   if label=='baseline':cmd+=['-DFROZEN=1']
   if san:cmd+=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
   subprocess.run(cmd+[str(src),str(p/'provider.c'),'-o',str(binary)],check=True)
   subprocess.run([str(binary)],check=True,timeout=30)
   print('PASS',label,'ASan/UBSan' if san else 'normal',flush=True)
