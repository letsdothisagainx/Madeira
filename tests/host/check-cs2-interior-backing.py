#!/usr/bin/env python3
"""Installed-vs-candidate actual planner/caller replay, explicit metadata adapters.
The six animation offsets are fixture data only. No captured code executes.
Native budget/headroom is modeled; separate owned mmap workload measures CPU.
"""
from private_receipt_link import optional_private_link
from pathlib import Path
import hashlib,os,subprocess,tempfile
root=Path(__file__).resolve().parents[2]
harness=root/'tests/host/check-cs2-fresh-subcommit.py';n={'__file__':str(harness)}
exec(compile(harness.read_text().split('baseline=')[0],str(harness),'exec'),n)
old_h=root/'tests/fixtures/cs2-allowance-ad43b5dc.h';old_c=root/'tests/fixtures/cs2-allowance-ad43b5dc.c'
premature_h=root/'tests/fixtures/cs2-interior-premature-75c0e4fb.h'
assert hashlib.sha256(premature_h.read_bytes()).hexdigest()=='2730963e1138e2fc0e480ce2b37ca0351bf31251679a49dea79cbc486a352a04'
assert hashlib.sha256(old_h.read_bytes()).hexdigest()=='ec2474d5a0de50e14f9ca85bfe4b9028bbf26e23f44f83bc04b0222c97c88f12'
assert hashlib.sha256(old_c.read_bytes()).hexdigest()=='ea63f30d6cca4c0b65cc05a44fac111703c3a5f09af2d7d8619b5ed5eed6c549'
code=n['common'].replace('static const uintptr_t reservation=','static uintptr_t reservation=')
setup=r'''
#include <pthread.h>
#define M (UINT64_C(1)<<20)
struct replay_view {unsigned char guest[262144],file[262144];struct file_view view;};
static struct replay_view views[5];static unsigned current;
static void save(void){memcpy(views[current].guest,guest,sizeof(guest));memcpy(views[current].file,file,sizeof(file));views[current].view=view;}
static void choose(unsigned i){save();current=i;reservation=UINT64_C(0x100000000)+(uint64_t)i*(UINT64_C(1)<<30);memcpy(guest,views[i].guest,sizeof(guest));memcpy(file,views[i].file,sizeof(file));view=views[i].view;if(!view.size)view=(struct file_view){(void*)reservation,UINT64_C(1)<<30,3,0,owner,++generation,NULL,NULL};}
static void release(size_t offset,size_t bytes){md_churn_unmapped(reservation+offset,bytes,++now);for(size_t i=offset/page_size;i<(offset+bytes)/page_size;i++){guest[i]=0;file[i]=0;}for(unsigned i=0;i<ios_swap_n;){uintptr_t a=(uintptr_t)ios_swap_ext[i].va,b=a+ios_swap_ext[i].len;if(a>=reservation+offset&&b<=reservation+offset+bytes){ios_swap_ext[i]=ios_swap_ext[--ios_swap_n];continue;}++i;}}
static int anonymous(size_t offset){return !file[offset/page_size];}
static pthread_mutex_t vm=PTHREAD_MUTEX_INITIALIZER;
static void *worker(void *arg){
 unsigned index=(unsigned)(uintptr_t)arg;
 for(unsigned cycle=0;cycle<32;cycle++){
  assert(!pthread_mutex_lock(&vm));choose(index);owner=42;lease=900;view.ios_evidence_owner=owner;view.ios_evidence_id=++generation;
  assert(!commit(768*M,32*M));assert(MD_CHURN_GET(held)<=MD_CHURN_CAP);save();assert(!pthread_mutex_unlock(&vm));
  assert(!pthread_mutex_lock(&vm));choose(index);release(768*M,32*M);save();assert(!pthread_mutex_unlock(&vm));
 }return NULL;
}
int main(void){
 reset();memset(views,0,sizeof(views));current=0;
 for(unsigned i=0;i<16;i++)CHECK(!commit(i*512*1024,512*1024));
 for(unsigned v=0;v<4;v++){choose(v);for(unsigned b=1;b<=4;b++){CHECK(!commit(b*64*M,512*1024));CHECK(!commit(b*64*M+512*1024,512*1024));}}
 CHECK(MD_CHURN_GET(general_held)==8*M&&MD_CHURN_GET(stream_held)==16*M);
 /* Real source logs contain earlier 32-MiB mappings as well as the later
  * scattered-store class. Keep early bulk allocations LIVE through this test. */
 for(unsigned v=0;v<4;v++){choose(v);CHECK(!commit(384*M,32*M));}
 choose(0);uint64_t before=mapped_bytes,q=query_calls;
 CHECK(!commit(768*M,32*M));
 /* Exact observed region-relative byte offsets, not production constants. */
 size_t offsets[]={5808136,8804368,7524360,9975816,8117848,16515080};unsigned covered=0;
 for(unsigned i=0;i<6;i++)covered+=anonymous(768*M+offsets[i]);
#ifdef FROZEN
 CHECK(covered==0&&mapped_bytes-before==32*M&&MD_CHURN_GET(stream_held)==16*M&&query_calls==q);
 printf("BASELINE installed: representative-writes=%u/6 file-transition=%llu held=%llu\n",covered,(unsigned long long)(mapped_bytes-before),(unsigned long long)MD_CHURN_GET(held));return 0;
#else
#ifdef PREMATURE
 CHECK(covered==0&&mapped_bytes-before==32*M&&MD_CHURN_GET(held)==32*M);
 puts("REJECTED first candidate: early 32-MiB request consumes the unused loan; later target remains 0/6 covered");return 0;
#endif
 CHECK(covered==4&&mapped_bytes-before==24*M&&MD_CHURN_GET(stream_held)==24*M&&MD_CHURN_GET(held)==32*M);
 CHECK(MD_CHURN_GET(interior_grants)==2&&MD_CHURN_GET(interior_bytes)==8*M);
 printf("CANDIDATE representative-writes=%u/6 file-transition=%llu held=%llu peak=%llu\n",covered,(unsigned long long)(mapped_bytes-before),(unsigned long long)MD_CHURN_GET(held),(unsigned long long)MD_CHURN_GET(peak));
 /* Busy legacy cap: the large tier probes and refuses the low budget, with no new rows. Later owner receives real
  * capacity only after an authoritative native retirement, never migration. */
 choose(4);q=query_calls;CHECK(!commit(768*M,32*M)&&query_calls==q+1);release(768*M,32*M);
 choose(0);release(768*M,32*M);CHECK(MD_CHURN_GET(stream_held)==16*M);
 choose(4);CHECK(!commit(768*M,32*M)&&MD_CHURN_GET(stream_held)==24*M);release(768*M,32*M);
 choose(0);
 for(unsigned cycle=0;cycle<64;cycle++){CHECK(!commit(768*M,32*M));CHECK(MD_CHURN_GET(held)==32*M);release(768*M,32*M);CHECK(MD_CHURN_GET(held)==24*M);}
 /* Partial success: the second fresh measurement is unavailable. Keep the
  * first exact charge, coalesce the other window into ordinary file backing. */
 query_calls=0;budget_valid=2;CHECK(!commit(768*M,32*M));
 CHECK(MD_CHURN_GET(held)==28*M&&anonymous(775*M)&&!anonymous(791*M));
 release(768*M,32*M);budget_valid=1;
 /* Refused physical sample must not retain either row or charge. */
 native_available=2*native_floor+MD_CHURN_GET(held);q=query_calls;uint64_t active=MD_CHURN_GET(active);
 CHECK(!commit(768*M,32*M)&&query_calls==q+3&&MD_CHURN_GET(active)==active&&MD_CHURN_GET(held)==24*M);release(768*M,32*M);
 native_available=UINT64_C(1024)<<20;budget_valid=0;CHECK(!commit(768*M,32*M)&&MD_CHURN_GET(active)==active);release(768*M,32*M);budget_valid=1;native_available=UINT64_C(512)<<20;
 /* Zero producer refusal and file failure preserve the original commit
  * result, no successful charge, and no unowned tracking row. */
 release_ok=0;map_result=IOS_SW_MAPFAIL;CHECK(!commit(768*M,32*M)&&MD_CHURN_GET(held)==24*M&&MD_CHURN_GET(active)==active);release_ok=1;map_result=IOS_SW_BACKED;release(768*M,32*M);
 CHECK(!commit(768*M,32*M));uint64_t held=MD_CHURN_GET(held);
 md_churn_unmapped(reservation+774*M,MD_CHURN_MIN,++now);CHECK(MD_CHURN_GET(held)==held-MD_CHURN_MIN);md_churn_unmapped(reservation+774*M,MD_CHURN_MIN,++now);CHECK(MD_CHURN_GET(held)==held-MD_CHURN_MIN);release(768*M,32*M);
 struct md_churn_interior p[2];CHECK(!md_churn_interior_plan(UINTPTR_MAX-M,2*M,UINTPTR_MAX-M,32*M,p));CHECK(!md_churn_interior_plan(reservation,view.size,reservation+768*M+1,32*M,p));
 for(unsigned v=0;v<5;v++){choose(v);release(0,view.size);}CHECK(!MD_CHURN_GET(held)&&!MD_CHURN_GET(active));
 for(unsigned life=0;life<64;life++){owner=42;lease=life+100;view.ios_evidence_owner=owner;view.ios_evidence_id=++generation;CHECK(!commit(768*M,32*M));CHECK(MD_CHURN_GET(held)==8*M);release(768*M,32*M);CHECK(!MD_CHURN_GET(held));}
 pthread_t threads[4];for(unsigned i=0;i<4;i++)CHECK(!pthread_create(threads+i,NULL,worker,(void*)(uintptr_t)i));
 for(unsigned i=0;i<4;i++){CHECK(!pthread_join(threads[i],NULL));}
 CHECK(!MD_CHURN_GET(held)&&!MD_CHURN_GET(active));
 printf("PASS four concurrent interior allocators; bounded, serialized ownership/accounting and clean teardown\n");
 printf("PASS four-view/skewed mixed 512-KiB and 32-MiB production replay, 64 retirement cycles, late competitor, pressure/unknown/native/file failures, partial/duplicate retirement and 64 reused-owner lifetimes; cumulative interior bytes=%llu\n",(unsigned long long)MD_CHURN_GET(interior_bytes));return 0;
#endif
}
'''
with tempfile.TemporaryDirectory(prefix='madeira-interior-') as tmp:
 p=Path(tmp);(p/'provider.c').write_text('#include <stdint.h>\nextern uint64_t native_available,native_floor,query_calls;extern int budget_valid;\nint madeira_private_commit_budget(uint64_t*a,uint64_t*f){++query_calls;*a=native_available;*f=native_floor;return budget_valid==2?(query_calls<=2):budget_valid;}\n')
 for label in ('baseline','premature','candidate'):
  c=code+(old_c.read_text() if label=='baseline' else (root/'tests/fixtures/cs2-adaptive-commit-fcd44fc9.c').read_text() if label=='premature' else n['function']('static void ios_swap_commit('))+n['mixed']+n['caller']+n['unmap_adapters']+n['setup']+setup
  if label=='baseline':c=c.replace('#include "cs2_churn_backing.h"','#include "'+str(old_h)+'"')
  if label=='premature':c=c.replace('#include "cs2_churn_backing.h"','#include "'+str(premature_h)+'"')
  src=p/(label+'.c');src.write_text(c)
  for san in (False,True):
   binary=p/(label+('-san' if san else ''));cmd=[os.getenv('CC','cc'),*optional_private_link(),'-std=c11','-O1' if san else '-O2','-g','-pthread','-Wall','-Wextra','-Werror','-Wno-unused-function','-Wno-unused-variable','-I'+str(root/'build/ntdll-unix')]
   if label=='baseline':cmd+=['-DFROZEN=1']
   if label=='premature':cmd+=['-DPREMATURE=1']
   if san:cmd+=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
   subprocess.run(cmd+[str(src),str(p/'provider.c'),'-o',str(binary)],check=True);subprocess.run([str(binary)],check=True,timeout=40)
   print('PASS',label,'ASan/UBSan' if san else 'normal',flush=True)
