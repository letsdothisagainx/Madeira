#!/usr/bin/env python3
"""Installed-vs-candidate production caller/plan/controller and real owned mmap.
Owned VM/identity/ledger adapters and graphics-adjusted budget model are explicit.
Darwin measurements do not establish the phone kernel cause or gameplay speed.
"""
from private_receipt_link import optional_private_link
from pathlib import Path
import argparse,ast,hashlib,json,os,subprocess,sys,tempfile
root=Path(__file__).resolve().parents[2]
if '--successive' in sys.argv:
 args=[x for x in sys.argv[1:] if x!='--successive']
 subprocess.run([sys.executable,str(root/'tests/host/check-cs2-successive-coverage.py'),*args],check=True)
 raise SystemExit
p=argparse.ArgumentParser();p.add_argument('--require-darwin',action='store_true');p.add_argument('--hold-seconds',type=int,default=0);p.add_argument('--sanitizers',action='store_true');p.add_argument('--output',type=Path);a=p.parse_args();assert 0<=a.hold_seconds<=180
script=root/'tests/host/check-private-pager-pressure.py';n={'__file__':str(script)}
argv=sys.argv;sys.argv=[str(script)]
try:exec(compile(script.read_text().split("with tempfile.TemporaryDirectory(prefix='madeira-pager-pressure-')")[0],str(script),'exec'),n)
finally:sys.argv=argv
frozen={}
for name,digest in [('cs2-large-header-01d9d636.h','4c2f20db3bfe977814591677b0b3fb9b5c8fffa769ae6eba4d2d293c279f7c7f'),('cs2-large-adaptive-01d9d636.c','91d7ec1e4f98f2d530d11a8f780a18ce240dc8f63680a97d3b848e7925e905aa'),('cs2-large-commit-01d9d636.c','af571f69a9b09f33d47eb4f3579e4ea58e2b570a43c90296983dc19f5ba47cca')]:
 f=root/'tests/fixtures'/name;assert hashlib.sha256(f.read_bytes()).hexdigest()==digest;frozen[name]=f
code=n['code'];code=code[:code.index('static void run(')]
# The original native map/zero/advice and candidate commit producers stay intact.
# File offsets and owned lookup metadata are adapters, not a copied selector.
code=code.replace('static int ios_swap_map(', 'static uintptr_t fixture_working_base,fixture_startup_base;static int fixture_startup_fd;\nstatic int ios_swap_map(',1)
code=n['n']['replace_function'](code,'static int ios_swap_overlaps(',n['n']['function']('static int ios_swap_overlaps('))
code=n['n']['replace_function'](code,'static int ios_swap_map(',r'''static int ios_swap_map(void*b,size_t bytes,int prot){
 int saved_fd=ios_swap_fd;size_t off;
 if((uintptr_t)b>=fixture_startup_base && (uintptr_t)b-fixture_startup_base<((size_t)1<<30)){
  off=(uintptr_t)b-fixture_startup_base;ios_swap_fd=fixture_startup_fd;
 }else off=(uintptr_t)b-fixture_working_base;
 void *mapped=ios_ev_swap_map(b,bytes,prot,off);ios_swap_fd=saved_fd;
 if(mapped!=b)return IOS_SW_MAPFAIL;
 md_churn_replaced((uintptr_t)b,bytes,now);ios_swap_private_pager_advice(b,bytes);
 ios_swap_ext[ios_swap_n]=(struct ios_swap_extent){b,bytes,off,ios_swap_n+1};++ios_swap_n;++maps;mapped_bytes+=bytes;
 if((uintptr_t)b>=reservation && (uintptr_t)b-reservation<((size_t)1<<30))
  for(size_t i=((uintptr_t)b-reservation)/page_size;i<((uintptr_t)b-reservation+bytes)/page_size;i++)file[i]=1;
 return IOS_SW_BACKED;
}''')
code=code.replace('static struct file_view view;','static struct file_view view;static struct file_view *fixture_lookup;')
code=n['n']['replace_function'](code,'static struct file_view *find_view(','''static struct file_view *find_view(void*b,size_t n){
 struct file_view *v=fixture_lookup?fixture_lookup:&view;
 return(uintptr_t)b>=(uintptr_t)v->base&&n<=v->size&&(uintptr_t)b-(uintptr_t)v->base<=v->size-n?v:NULL;
}''')
code=code.replace('int madeira_private_commit_budget(uint64_t*a,uint64_t*f){*a=UINT64_C(875)<<20;*f=UINT64_C(192)<<20;return 1;}', 'int madeira_private_commit_budget(uint64_t*a,uint64_t*f){++query_calls;*a=native_available;*f=native_floor;return budget_valid;}')
where=code.index('#define M ')
code=code[:where]+n['n']['ns']['protection']+n['n']['ns']['mixed']+n['n']['ns']['caller']+n['n']['function']('static void *__attribute__((noinline)) ios_churn_decommit_zero(')+'\n'+code[where:]
code=n['n']['replace_function'](code,'static void map_at(','''static void map_at(unsigned char*b,size_t bytes,int is_pressure){
 assert(!pthread_mutex_lock(&vm_lock));
 if(!is_pressure){fixture_lookup=&view;ios_swap_fd=fds[0];assert(!ios_commit_existing_view(&view,b,bytes,PAGE_READWRITE));fixture_lookup=NULL;}
 else{ios_swap_fd=fds[0];assert(ios_ev_swap_map(b,bytes,PROT_READ|PROT_WRITE,256*M+((uintptr_t)b-reservation-512*M))==b);ios_swap_private_pager_advice(b,bytes);}
 assert(!pthread_mutex_unlock(&vm_lock));
}''')
code=code.replace('"adaptive-production"','BENCH_VARIANT')
code='''#ifdef FROZEN
#define BENCH_VARIANT "installed-01d9d636"
#else
#define BENCH_VARIANT "candidate"
#endif
'''+code
extra=r'''
static unsigned char *startup,*legacy;static size_t startup_len[256],startup_offset[256];static unsigned startup_count;static int startup_live[256];
static unsigned char *owned(size_t n){void*p=mmap(NULL,n+P,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);assert(p!=MAP_FAILED);uintptr_t aligned=((uintptr_t)p+P-1)&~(uintptr_t)(P-1);size_t lead=aligned-(uintptr_t)p;if(lead)assert(!munmap(p,lead));if(P>lead)assert(!munmap((void*)(aligned+n),P-lead));return(void*)aligned;}
static void remove_extents(uintptr_t base,size_t bytes){for(unsigned i=0;i<ios_swap_n;){uintptr_t b=(uintptr_t)ios_swap_ext[i].va;if(b>=base&&b+ios_swap_ext[i].len<=base+bytes){ios_swap_ext[i]=ios_swap_ext[--ios_swap_n];continue;}i++;}}
static void ordinary(unsigned index){
 unsigned char*b=startup+startup_offset[index];size_t bytes=startup_len[index];
 assert(anon_mmap_fixed(b,bytes,PROT_READ|PROT_WRITE,0)==b);
 struct file_view v={b,bytes,3,0,owner,++now,NULL,NULL};fixture_lookup=&v;ios_swap_fd=fds[0];
 ios_swap_commit(b,bytes,3|VPROT_COMMITTED,&v,IOS_SWAP_FRESH_VIEW);fixture_lookup=NULL;startup_live[index]=1;
 /* Equal payload/population in both variants. Large mostly-cold bodies keep
  * their first two MiB populated; every byte of small retained buffers is set. */
 memset(b,0x5d,bytes<2*M?bytes:2*M);
}
static void startup_init(void){
 startup=owned((size_t)1<<30);fixture_startup_base=(uintptr_t)startup;
 native_available=1152*M;size_t offset=0;unsigned sizes[6]={128,224,96,128,64,64};
 for(unsigned i=0;i<6;i++){startup_offset[startup_count]=offset;startup_len[startup_count]=sizes[i]*M;offset+=sizes[i]*M;ordinary(startup_count++);}
 for(unsigned i=0;i<248;i++){startup_offset[startup_count]=offset;startup_len[startup_count]=M;offset+=M;ordinary(startup_count++);}assert(offset<((size_t)1<<30));
 native_available=875*M;
 printf("STARTUP variant=%s held=%llu grants=%llu logical-bytes=%llu current-small-and-prefix-cap-is-policy-dependent=1\n",BENCH_VARIANT,(unsigned long long)MD_CHURN_GET(adaptive_held),(unsigned long long)MD_CHURN_GET(adaptive_grants),(unsigned long long)offset);
#ifdef FROZEN
 assert(MD_CHURN_GET(adaptive_held)==MD_CHURN_ADAPTIVE_CAP);
#else
 assert(MD_CHURN_GET(ordinary_held)==MD_CHURN_ORDINARY_CAP&&!MD_CHURN_GET(reservation_held));
#endif
}
static void startup_turnover(void){
 for(unsigned i=6;i<86;i++){
  unsigned char*b=startup+startup_offset[i];assert(anon_mmap_fixed(b,M,PROT_READ|PROT_WRITE,0)==b);
  md_churn_unmapped((uintptr_t)b,M,++now);remove_extents((uintptr_t)b,M);punch(fixture_startup_fd,startup_offset[i],M);startup_live[i]=0;
 }
 for(unsigned i=6;i<52;i++)ordinary(i);
}
static const uint64_t dust_offsets[]={DUST_OFFSETS};
static size_t offset_for(unsigned pattern,unsigned i,unsigned round,size_t bytes){
 if(pattern==6)return dust_offsets[(i+round)%19]&~(size_t)15;
 if(pattern==7)return (50*M+((uint64_t)i*7919*P+round*P)%(9*M))&~(size_t)15;
 if(pattern==8)return (22*M+((uint64_t)i*7919*P+round*P)%(3*M))&~(size_t)15;
 if(pattern==9)return ((uint64_t)i*7919*P+round*P)%((11*M)/10)&~(size_t)15;
 if(pattern==10){size_t deep[]={5808136,8804368,7524360,9975816,8117848,16515080};return(deep[i%6]+round*P)%bytes&~(size_t)15;}
 return ((uint64_t)i*UINT64_C(11400714819323198485)+round*7919)%bytes&~(size_t)15;
}
static void run_large(size_t at,size_t bytes,unsigned pattern,unsigned hold){
 memset(guest,0,sizeof(guest));memset(file,0,sizeof(file));fixture_working_base=reservation+at;working_bytes=bytes;workload=pattern;
 view=(struct file_view){(void*)reservation,(size_t)1<<30,3,0,owner,++now,NULL,NULL};
 unsigned char*b=(void*)fixture_working_base;memset(b-P,0x71,P);memset(b+bytes,0x93,P);
 uint64_t held=MD_CHURN_GET(adaptive_held),t=ns();map_at(b,bytes,0);uint64_t mapping_ns=ns()-t;
 unsigned covered=0,checks=pattern==6?19:128;
 for(unsigned i=0;i<checks;i++){size_t off=offset_for(pattern,i,0,bytes);covered+=!file[(at+off)/page_size];}
 printf("COVERAGE variant=%s workload=%u virtual-bytes=%zu selected-hot-pages=%u/%u mapping-ns=%llu adaptive-before=%llu after=%llu\n",BENCH_VARIANT,pattern,bytes,covered,checks,(unsigned long long)mapping_ns,(unsigned long long)held,(unsigned long long)MD_CHURN_GET(adaptive_held));fflush(stdout);
#ifdef FROZEN
 if(pattern==6)assert(!covered);
#else
 if(pattern==6)assert(covered>0&&covered<19);
 assert(MD_CHURN_GET(adaptive_held)<=MD_CHURN_ADAPTIVE_CAP);
#endif
 /* Native allocations remain live while unrelated allocations retire/reuse.
  * This is before the first target payload access. No payload correctness scan
  * or initial population hides the cold-path measurement. */
 startup_turnover();
 if(hold){uint64_t begin=ns();struct timespec req={hold,0};while(nanosleep(&req,&req)&&errno==EINTR){}assert(ns()-begin>=(uint64_t)hold*1000000000);printf("DELAY variant=%s workload=%u actual-hold-ns=%llu locks-held=0\n",BENCH_VARIANT,pattern,(unsigned long long)(ns()-begin));}
 uint64_t lat[512];
 for(unsigned phase=0;phase<3;phase++){
  pthread_t worker;
  if(phase==2){atomic_store(&stop,0);atomic_store(&go,0);assert(!pthread_create(&worker,NULL,pressure,NULL));atomic_store(&go,1);}
  struct counters begin=counters();uint64_t logical=0;
  unsigned rounds=phase?256:32;
  for(unsigned r=0;r<rounds;r++){
   t=ns();for(unsigned i=0;i<32768;i++){
    size_t off=offset_for(pattern,i,r,bytes);
    if(i&1){atomic_store_explicit((_Atomic uint32_t*)(b+off),UINT32_C(0x12345678),memory_order_release);assert(atomic_load_explicit((_Atomic uint32_t*)(b+off),memory_order_relaxed)==UINT32_C(0x12345678));logical+=4;}
    else{atomic_store_explicit((_Atomic uint64_t*)(b+off),UINT64_C(0x1234567812345678),memory_order_release);assert(atomic_load_explicit((_Atomic uint64_t*)(b+off),memory_order_relaxed)==UINT64_C(0x1234567812345678));logical+=8;}
   }lat[r]=ns()-t;
  }
  struct counters end=counters();if(phase==2){atomic_store(&stop,1);assert(!pthread_join(worker,NULL));}
  result(phase==0?"initial-population":phase==1?"resident":"dirty-turnover-pressure",bytes,begin,end,lat,rounds,logical);
 }
 /* Full byte verification follows all measurements; writes use only these
  * four byte values, while neighboring live allocations retain sentinels. */
 for(size_t i=0;i<bytes;i++)assert(b[i]==0||b[i]==0x12||b[i]==0x34||b[i]==0x56||b[i]==0x78);
 for(unsigned i=0;i<P;i++)assert(b[(ptrdiff_t)i-P]==0x71&&b[bytes+i]==0x93);
 for(unsigned cycle=0;cycle<3;cycle++){
  memset(b,0xa7,bytes);md_churn_zero_begin((uintptr_t)b,bytes,view.ios_evidence_id);
  assert(ios_churn_decommit_zero(&view,b,bytes)==b);
  remove_extents((uintptr_t)b,bytes);memset(file,0,sizeof(file));memset(guest,0,sizeof(guest));punch(fds[0],0,bytes);
  assert(!ios_commit_existing_view(&view,b,bytes,PAGE_READWRITE));
  for(size_t i=0;i<bytes;i++)assert(!b[i]);
 }
 assert(anon_mmap_fixed(b,bytes,PROT_READ|PROT_WRITE,0)==b);md_churn_unmapped((uintptr_t)b,bytes,++now);remove_extents((uintptr_t)b,bytes);punch(fds[0],0,bytes);
}
int main(int argc,char**argv){assert(argc==2);unsigned hold=atoi(argv[1]);mode=3;
#ifdef REQUIRE_DARWIN
#ifndef __APPLE__
#error Actual Darwin required
#endif
#endif
 printf("LARGE_IDENTITY variant=%s platform=%s policy=actual-installed-or-candidate-producer budget-model=1152MiB-startup-875MiB-target owner-lease-ledger=owned-adapters legacy=32MiB-owned-adapter max-main=128MiB pressure-live=128MiB IO-scope=whole-process-not-main-or-physical-device\n",BENCH_VARIANT,
#ifdef __APPLE__
 "Darwin"
#else
 "Linux-no-Darwin-speed-claim"
#endif
 );fflush(stdout);
 reservation=(uintptr_t)owned((size_t)1<<30);view=(struct file_view){(void*)reservation,(size_t)1<<30,3,0,owner,++now,NULL,NULL};
 for(unsigned i=0;i<2;i++){assert(snprintf(names[i],sizeof(names[i]),"%s/madeira-large-XXXXXX",getenv("TMPDIR")?getenv("TMPDIR"):"/tmp")<(int)sizeof(names[i]));fds[i]=mkstemp(names[i]);assert(fds[i]>=0);assert(!ftruncate(fds[i],i?((size_t)1<<30):512*M));}
 fixture_startup_fd=fds[1];legacy=owned(32*M);
 for(unsigned i=0;i<8;i++){
  struct md_churn_view*v=md_churn_begin(owner,lease,1000+i,(uintptr_t)legacy+i*4*M,4*M,++now,1);assert(v);v->streaming=i>=2;v->bulk=i>=2;v->band=i;
  assert(md_churn_admit(v,512*M,native_floor));
 }
 startup_init();for(unsigned i=0;i<32;i++){(void)ns();(void)counters();}
 run_large(96*M,96*M,6,hold);
 run_large(64*M,64*M,7,0);run_large(64*M,128*M,8,0);run_large(64*M,128*M,9,0);
 run_large(768*M,32*M,10,0);run_large(64*M,128*M,11,0);
 for(unsigned i=0;i<startup_count;i++)if(startup_live[i]){
  unsigned char*b=startup+startup_offset[i];for(size_t k=0;k<(startup_len[i]<2*M?startup_len[i]:2*M);k++)assert(b[k]==0x5d);
 }
 assert(!munmap(startup,(size_t)1<<30));md_churn_unmapped((uintptr_t)startup,(size_t)1<<30,++now);
 assert(!munmap(legacy,32*M));md_churn_unmapped((uintptr_t)legacy,32*M,++now);
 assert(!munmap((void*)reservation,(size_t)1<<30));md_churn_unmapped(reservation,(size_t)1<<30,++now);
 assert(!MD_CHURN_GET(held)&&!MD_CHURN_GET(adaptive_held)&&!MD_CHURN_GET(active));
 for(unsigned i=0;i<2;i++){assert(!close(fds[i]));assert(!unlink(names[i]));}
 puts("PASS actual original/candidate producer, delayed large allocation, startup competition, normal release stores, independent ranges, neighbors, repeated zero recommits and complete native retirement");return 0;
}
'''
# Current namespace helpers include the actual normal decommit producer.
extra=extra.replace('DUST_OFFSETS',','.join(str(x) for x in json.loads((root/'tests/fixtures/cs2-large-access-workloads.json').read_text())['offsets']))
code+=extra
with tempfile.TemporaryDirectory(prefix='madeira-large-coverage-') as tmp:
 work=Path(tmp)
 for variant in ['installed','candidate']:
  c=code
  if variant=='installed':
   c=c.replace('#include "cs2_churn_backing.h"','#include "'+str(frozen['cs2-large-header-01d9d636.h'])+'"')
   c=c.replace(n['n']['ns']['adaptive'],frozen['cs2-large-adaptive-01d9d636.c'].read_text())
   c=c.replace(n['n']['function']('static void ios_swap_commit('),frozen['cs2-large-commit-01d9d636.c'].read_text())
  c=c.replace('host_page_size','fixture_host_page_size')
  src=work/(variant+'.c');src.write_text(c);binary=work/variant
  command=[os.getenv('CC','cc'),*optional_private_link(),'-std=c11','-O2','-g','-pthread','-Wall','-Wextra','-Werror','-Wno-unused-function','-Wno-unused-variable','-Wno-misleading-indentation','-I'+str(root/'build/ntdll-unix')]
  if variant=='installed':command+=['-DFROZEN=1']
  if a.require_darwin:command+=['-DREQUIRE_DARWIN=1']
  if a.sanitizers:command+=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
  subprocess.run(command+[str(src),'-o',str(binary)],check=True)
  r=subprocess.run([str(binary),str(a.hold_seconds)],check=True,timeout=a.hold_seconds+180,text=True,stdout=subprocess.PIPE,env=dict(os.environ,TMPDIR=str(work)));print(r.stdout,end='')
  if a.output:a.output.mkdir(exist_ok=True,parents=True);(a.output/(variant+'.log')).write_text(r.stdout)
