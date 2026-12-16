#!/usr/bin/env python3
"""Actual fresh caller/native zero producer + owned anonymous/sparse-file mmap.
Logical other-view reservations are explicit metadata adapters, not resident RAM.
Normal release-store workload only; no msync, eviction, protected pages or faults
are injected. Timing is a host sample, not an iPhone pager benchmark.
"""
from private_receipt_link import optional_private_link
from pathlib import Path
import os,subprocess,tempfile
root=Path(__file__).resolve().parents[2]
harness=root/'tests/host/check-cs2-retained-recommit.py';n={'__file__':str(harness)}
exec(compile(harness.read_text().split('with tempfile.TemporaryDirectory')[0],str(harness),'exec'),n)
common=n['common']
body=n['function']('static int __attribute__((noinline)) ios_churn_recommit_zero(')+'\n#ifdef MD_CHURN_BULK_MIN\n'+n['function']('static int __attribute__((noinline)) ios_churn_interior_commit(')+'\n#endif\n'
test=r'''
#include <stdatomic.h>
#include <time.h>
#include <sys/resource.h>
#define M (UINT64_C(1)<<20)
static uint64_t ns(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return(uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static double cpu(struct timeval t){return t.tv_sec+t.tv_usec/1e6;}
static int cmp(const void*a,const void*b){uint64_t x=*(const uint64_t*)a,y=*(const uint64_t*)b;return(x>y)-(x<y);}
int main(void){
 init_native();fresh();for(unsigned i=0;i<8;i++)CHECK(!commit(i*M,M));
 for(unsigned b=1;b<=4;b++)CHECK(!commit(b*64*M,M));
 /* Three other views' live commitment is a budget/identity adapter. The
  * full four-view caller workload is exercised by the companion replay. */
 for(unsigned i=0;i<12;i++){
  struct md_churn_view*v=md_churn_begin(owner,lease,100+i/4,UINT64_C(0x2000000000)+i*M,M,++now,1);CHECK(v);v->streaming=1;v->band=i%4+1;
  CHECK(md_churn_admit(v,native_available,native_floor));
 }
 CHECK(MD_CHURN_GET(held)==24*M);
 const size_t start=512*M,length=32*M;memset(bytes()+start-P,0x61,P);memset(bytes()+start+length,0x7c,P);
 CHECK(!commit(start,length));
#ifdef FROZEN
 CHECK(MD_CHURN_GET(held)==24*M&&file[start/page_size]);
#else
 CHECK(MD_CHURN_GET(held)==32*M&&!file[(start+7*M)/page_size]&&file[(start+15*M)/page_size]);
#ifdef __APPLE__
 CHECK(!external_pager(bytes()+start+7*M)&&external_pager(bytes()+start+15*M));
#endif
#endif
 size_t offsets[]={5808136,8804368,7524360,9975816,8117848,16515080};uint64_t samples[128];struct rusage before,after;getrusage(RUSAGE_SELF,&before);
 for(unsigned round=0;round<128;round++){
  uint64_t t=ns();for(unsigned repeat=0;repeat<4096;repeat++)for(unsigned i=0;i<6;i++)atomic_store_explicit((_Atomic uint64_t*)(bytes()+start+offsets[i]),round+1,memory_order_release);
  samples[round]=ns()-t;
 }
 getrusage(RUSAGE_SELF,&after);qsort(samples,128,sizeof(*samples),cmp);
 printf("MAPPED variant=%s store-writes=%u p50-ns=%llu p95-ns=%llu max-ns=%llu kernel-s=%.6f user-s=%.6f minor-faults=%ld major-faults=%ld file-bytes=%llu held=%llu\n",
#ifdef FROZEN
 "installed",
#else
 "candidate",
#endif
 128*4096*6,(unsigned long long)samples[64],(unsigned long long)samples[121],(unsigned long long)samples[127],cpu(after.ru_stime)-cpu(before.ru_stime),cpu(after.ru_utime)-cpu(before.ru_utime),after.ru_minflt-before.ru_minflt,after.ru_majflt-before.ru_majflt,(unsigned long long)mapped_bytes,(unsigned long long)MD_CHURN_GET(held));
 /* Every byte verified separately AFTER measurement; zeroing check never
  * prefaults the timed workload. Native mapping identity is separately queried. */
 for(size_t i=0;i<length;i++){
  unsigned char want=0;for(unsigned j=0;j<6;j++)if(i>=offsets[j]&&i<offsets[j]+8)want=(i==offsets[j]?128:0);
  CHECK(bytes()[start+i]==want);
 }
 for(size_t i=0;i<P;i++)CHECK(bytes()[start-P+i]==0x61&&bytes()[start+length+i]==0x7c);
#ifndef FROZEN
 memset(bytes()+start,0xda,length);CHECK(decommit(start,length)==bytes()+start);
 /* Decommit stays writable: simulate an ordinary permitted write before the
  * recommit. Each interior receipt must still establish fresh zeros. */
 memset(bytes()+start,0xb6,length);uint64_t held=MD_CHURN_GET(held);CHECK(!commit(start,length));CHECK(zero_bytes(bytes()+start,length));
 CHECK(MD_CHURN_GET(held)==held&&MD_CHURN_GET(interior_reuses)==2);
 for(size_t i=0;i<P;i++)CHECK(bytes()[start-P+i]==0x61&&bytes()[start+length+i]==0x7c);
 CHECK(decommit(start,length)==bytes()+start);native_refuse=1;map_result=IOS_SW_MAPFAIL;CHECK(!commit(start,length));CHECK(MD_CHURN_GET(held)==held);native_refuse=0;map_result=IOS_SW_BACKED;
#endif
 CHECK(!munmap((void*)reservation,UINT64_C(1)<<30));md_churn_unmapped(reservation,UINT64_C(1)<<30,++now);md_churn_unmapped(UINT64_C(0x2000000000),16*M,++now);CHECK(!MD_CHURN_GET(held));close(backing_fd);
 puts("PASS actual native zero/file producers, interior data and neighboring sentinels, full byte verification after timing, identity-bound fresh recommit, refusal and native retirement");return 0;
}
'''
with tempfile.TemporaryDirectory(prefix='madeira-interior-mapped-') as tmp:
 p=Path(tmp);(p/'provider.c').write_text('#include <stdint.h>\nextern uint64_t native_available,native_floor,query_calls;extern int budget_valid;\nint madeira_private_commit_budget(uint64_t*a,uint64_t*f){++query_calls;*a=native_available;*f=native_floor;return budget_valid;}\n')
 for label in ('baseline','candidate'):
  c=common+body+((root/'tests/fixtures/cs2-allowance-ad43b5dc.c').read_text() if label=='baseline' else n['function']('static void ios_swap_commit('))+n['ns']['mixed']+n['ns']['caller']+n['function']('static void *__attribute__((noinline)) ios_churn_decommit_zero(')+n['darwin']+n['setup']+test
  c=c.replace('host_page_size','fixture_host_page_size')
  if label=='baseline':c=c.replace('#include "cs2_churn_backing.h"','#include "'+str(root/'tests/fixtures/cs2-allowance-ad43b5dc.h')+'"')
  src=p/(label+'.c');src.write_text(c)
  for san in (False,True):
   binary=p/(label+('-san' if san else ''));cmd=[os.getenv('CC','cc'),*optional_private_link(),'-std=c11','-O1' if san else '-O2','-g','-Wall','-Wextra','-Werror','-Wno-unused-function','-Wno-unused-variable','-I'+str(root/'build/ntdll-unix')]
   if label=='baseline':cmd+=['-DFROZEN=1']
   if san:cmd+=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
   subprocess.run(cmd+[str(src),str(p/'provider.c'),'-o',str(binary)],check=True);subprocess.run([str(binary)],check=True,timeout=45)
   print('PASS',label,'ASan/UBSan' if san else 'normal',flush=True)
