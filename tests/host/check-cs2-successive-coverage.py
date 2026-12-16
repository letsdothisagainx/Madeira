#!/usr/bin/env python3
"""Actual installed/candidate producers with retained competing reservations.
Owned VM/view/ledger/file-offset and graphics-budget adapters are explicit.
Darwin counters are measured; budget values are modeled, not phone headroom.
"""
from private_receipt_link import optional_private_link
from pathlib import Path
import argparse,hashlib,json,os,subprocess,sys,tempfile
root=Path(__file__).resolve().parents[2]
p=argparse.ArgumentParser();p.add_argument('--require-darwin',action='store_true');p.add_argument('--sanitizers',action='store_true');p.add_argument('--hold-seconds',type=int,default=0);p.add_argument('--output',type=Path);p.add_argument('--variants',default='installed,even32,suffix32,candidate');a=p.parse_args();assert 0<=a.hold_seconds<=180
script=root/'tests/host/check-cs2-large-coverage.py';n={'__file__':str(script)};argv=sys.argv;sys.argv=[str(script)]
try:exec(compile(script.read_text().split("extra=r'''")[0],str(script),'exec'),n)
finally:sys.argv=argv
frozen={}
for name,sha in [('cs2-large-header-b100272e.h','67975e36918f3ceff480f88b875640f1594639b4097ee67fb32e647906a127f0'),('cs2-large-adaptive-b100272e.c','28ee59d185b9fa7e241c0691148326307e7b28b443d1e48134334f8e8b637265'),('cs2-large-commit-b100272e.c','c0732fe6df5eaaad886d037f9200af0acce2e7aa958aada1f196530b616a4198')]:
 f=root/'tests/fixtures'/name;assert hashlib.sha256(f.read_bytes()).hexdigest()==sha;frozen[name]=f
code=n['code'];start=code.index('#ifdef FROZEN');end=code.index('#endif',start)+len('#endif');code=code[:start]+code[end:]
provider='int madeira_private_commit_budget(uint64_t*a,uint64_t*f){++query_calls;*a=native_available;*f=native_floor;return budget_valid;}'
assert provider in code
code=code.replace(provider,'static int fixture_budget_cut;\nint madeira_private_commit_budget(uint64_t*a,uint64_t*f){++query_calls;*a=native_available;*f=native_floor;if(fixture_budget_cut){fixture_budget_cut=0;native_available=UINT64_C(512)<<20;}return budget_valid;}')

replace=n['n']['n']['replace_function']
code=replace(code,'static int ios_swap_map(',r'''static int ios_swap_map(void*b,size_t bytes,int prot){
 int fd=ios_swap_fd;uint64_t off=(uintptr_t)b-reservation;
 if((uintptr_t)b>=fixture_startup_base && (uintptr_t)b-fixture_startup_base<((size_t)1<<30)){ios_swap_fd=fixture_startup_fd;off=(uintptr_t)b-fixture_startup_base;}
 void *mapped=ios_ev_swap_map(b,bytes,prot,off);ios_swap_fd=fd;if(mapped!=b)return IOS_SW_MAPFAIL;
 md_churn_replaced((uintptr_t)b,bytes,now);ios_swap_private_pager_advice(b,bytes);
 ios_swap_ext[ios_swap_n]=(struct ios_swap_extent){b,bytes,off,ios_swap_n+1};++ios_swap_n;++maps;mapped_bytes+=bytes;
 if((uintptr_t)b>=reservation && (uintptr_t)b-reservation<((size_t)1<<30))for(size_t i=((uintptr_t)b-reservation)/page_size;i<((uintptr_t)b-reservation+bytes)/page_size;i++)file[i]=1;
 return IOS_SW_BACKED;
}''')
extra=r'''
struct fixture_context {uintptr_t base;struct file_view view;int fd;char name[1024];unsigned char guest[262144],file[262144];};
static struct fixture_context contexts[5];static int current=-1;static unsigned char *startup,*legacy;static int startup_fd;static char startup_name[1024];
static const unsigned early[]={EARLY},late[]={LATE};static const uint64_t dust[]={DUST};
static void *owned(size_t n){void*p=mmap(NULL,n+P,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);assert(p!=MAP_FAILED);uintptr_t b=((uintptr_t)p+P-1)&~(uintptr_t)(P-1);size_t lead=b-(uintptr_t)p;if(lead)assert(!munmap(p,lead));if(P>lead)assert(!munmap((void*)(b+n),P-lead));return(void*)b;}
static int backing(char*name){assert(snprintf(name,1024,"%s/madeira-successive-XXXXXX",getenv("TMPDIR")?getenv("TMPDIR"):"/tmp")<1024);int fd=mkstemp(name);assert(fd>=0);assert(!ftruncate(fd,(size_t)1<<30));return fd;}
static void choose(unsigned i){assert(i<5);assert(!pthread_mutex_lock(&vm_lock));if(current>=0){memcpy(contexts[current].guest,guest,sizeof(guest));memcpy(contexts[current].file,file,sizeof(file));}current=i;reservation=contexts[i].base;view=contexts[i].view;memcpy(guest,contexts[i].guest,sizeof(guest));memcpy(file,contexts[i].file,sizeof(file));fds[0]=contexts[i].fd;ios_swap_fd=fds[0];assert(!pthread_mutex_unlock(&vm_lock));}
static uint64_t held_here(void){uint64_t held=0;for(unsigned i=0;i<MD_CHURN_VIEWS;i++){struct md_churn_view*v=&md_churn_views[i];if(v->charged&&v->adaptive==2&&v->owner==owner&&v->lease==lease&&v->generation==view.ios_evidence_id)for(unsigned k=0;k<4;k++)held+=(uint64_t)__builtin_popcountll(v->pages[k])*P;}return held;}
static unsigned coverage(const unsigned*pages,unsigned count,size_t at){unsigned covered=0;for(unsigned i=0;i<count;i++)covered+=!file[(at+(size_t)pages[i]*P)/page_size];return covered;}
static void commit_at(unsigned idx,size_t at,size_t bytes){choose(idx);unsigned char*b=(void*)(reservation+at);memset(b-P,0x71,P);memset(b+bytes,0x93,P);uint64_t begin=ns(),held=MD_CHURN_GET(reservation_held);map_at(b,bytes,0);printf("FAIR_GRANT variant=%s view=%u bytes=%zu before=%llu after=%llu per-view=%llu mapping-ns=%llu budget=%llu\n",BENCH_VARIANT,idx,bytes,(unsigned long long)held,(unsigned long long)MD_CHURN_GET(reservation_held),(unsigned long long)held_here(),(unsigned long long)(ns()-begin),(unsigned long long)native_available);fflush(stdout);assert(MD_CHURN_GET(adaptive_held)<=MD_CHURN_ADAPTIVE_CAP&&MD_CHURN_GET(reservation_held)<=MD_CHURN_LARGE_CAP);}
static void remove_extents(uintptr_t base,size_t bytes){for(unsigned i=0;i<ios_swap_n;){uintptr_t b=(uintptr_t)ios_swap_ext[i].va;if(b>=base&&b+ios_swap_ext[i].len<=base+bytes){ios_swap_ext[i]=ios_swap_ext[--ios_swap_n];continue;}i++;}}
static size_t at_for(unsigned pattern,unsigned i,unsigned round,size_t bytes){
 if(pattern==0)return(size_t)early[(i+round)%18]*P;
 if(pattern==1)return(size_t)late[(i+round)%22]*P;
 if(pattern==2)return dust[(i+round)%19]&~(size_t)15;
 if(pattern==4)return(50*M+((uint64_t)i*7919*P+round*P)%(9*M))&~(size_t)15;
 if(pattern==5)return(22*M+((uint64_t)i*7919*P+round*P)%(3*M))&~(size_t)15;
 if(pattern==6)return((uint64_t)i*7919*P+round*P)%((11*M)/10)&~(size_t)15;
 return((uint64_t)i*UINT64_C(11400714819323198485)+round*7919)%bytes&~(size_t)15;
}
static void measure(size_t at,size_t bytes,unsigned pattern,unsigned id,const char*stage,int stress){unsigned char*b=(void*)(reservation+at);workload=id;working_bytes=bytes;uint64_t lat[256],logical=0;pthread_t worker;
 if(stress){atomic_store(&stop,0);atomic_store(&go,0);assert(!pthread_create(&worker,NULL,pressure,NULL));atomic_store(&go,1);}
 struct counters begin=counters();unsigned rounds=stress?256:32;
 for(unsigned r=0;r<rounds;r++){uint64_t t=ns();for(unsigned i=0;i<32768;i++){size_t off=at_for(pattern,i,r,bytes);assert(off+8<=bytes);if(i&1){atomic_store_explicit((_Atomic uint32_t*)(b+off),UINT32_C(0x12345678),memory_order_release);assert(atomic_load_explicit((_Atomic uint32_t*)(b+off),memory_order_relaxed)==UINT32_C(0x12345678));logical+=4;}else{atomic_store_explicit((_Atomic uint64_t*)(b+off),UINT64_C(0x1234567812345678),memory_order_release);assert(atomic_load_explicit((_Atomic uint64_t*)(b+off),memory_order_relaxed)==UINT64_C(0x1234567812345678));logical+=8;}}lat[r]=ns()-t;}
 struct counters end=counters();if(stress){atomic_store(&stop,1);assert(!pthread_join(worker,NULL));}result(stage,bytes,begin,end,lat,rounds,logical);
}
static void verify(size_t at,size_t bytes){unsigned char*b=(void*)(reservation+at);for(size_t i=0;i<bytes;i++)assert(!b[i]||b[i]==0x12||b[i]==0x34||b[i]==0x56||b[i]==0x78);for(unsigned i=0;i<P;i++)assert(b[(ptrdiff_t)i-P]==0x71&&b[bytes+i]==0x93);}
static void retire(unsigned i){choose(i);uintptr_t b=reservation;assert(!munmap((void*)b,(size_t)1<<30));md_churn_unmapped(b,(size_t)1<<30,++now);uint64_t held=MD_CHURN_GET(adaptive_held);md_churn_unmapped(b,(size_t)1<<30,++now);assert(MD_CHURN_GET(adaptive_held)==held);remove_extents(b,(size_t)1<<30);punch(contexts[i].fd,0,(size_t)1<<30);contexts[i].base=0;current=-1;memset(guest,0,sizeof(guest));memset(file,0,sizeof(file));}
static void remake(unsigned i){assert(!contexts[i].base);contexts[i].base=(uintptr_t)owned((size_t)1<<30);contexts[i].view=(struct file_view){(void*)contexts[i].base,(size_t)1<<30,3,0,owner,++now,NULL,NULL};memset(contexts[i].guest,0,sizeof(guest));memset(contexts[i].file,0,sizeof(file));}
static void ordinary_init(void){startup=owned((size_t)1<<30);fixture_startup_base=(uintptr_t)startup;startup_fd=backing(startup_name);fixture_startup_fd=startup_fd;native_available=1152*M;
 for(unsigned i=0;i<112;i++){unsigned char*b=startup+i*M;struct file_view v={b,M,3,0,owner,++now,NULL,NULL};fixture_lookup=&v;ios_swap_fd=startup_fd;ios_swap_commit(b,M,3|VPROT_COMMITTED,&v,IOS_SWAP_FRESH_VIEW);fixture_lookup=NULL;memset(b,0x5d,M);}
 assert(MD_CHURN_GET(ordinary_held)==112*M);printf("FAIR_STARTUP variant=%s ordinary=%llu reservation=%llu legacy=%llu\n",BENCH_VARIANT,(unsigned long long)MD_CHURN_GET(ordinary_held),(unsigned long long)MD_CHURN_GET(reservation_held),(unsigned long long)MD_CHURN_GET(held));
}
static void logical_plan(void){struct md_churn_large_range p[8];unsigned n=md_churn_large_plan(0x100000000ULL,(size_t)1<<30,0x106000000ULL,96*M,32*M,p),e=0,l=0;for(unsigned i=0;i<18;i++)for(unsigned k=0;k<n;k++)if(0x106000000ULL+(uint64_t)early[i]*P>=p[k].base&&0x106000000ULL+(uint64_t)early[i]*P<p[k].base+p[k].bytes)e++;for(unsigned i=0;i<22;i++)for(unsigned k=0;k<n;k++)if(0x106000000ULL+(uint64_t)late[i]*P>=p[k].base&&0x106000000ULL+(uint64_t)late[i]*P<p[k].base+p[k].bytes)l++;printf("FAIR_LOGICAL variant=%s approved=33554432 early=%u/18 late=%u/22\n",BENCH_VARIANT,e,l);
#ifdef EVEN_PLAN
 assert(e==10&&l==1);
#else
 assert(e==7&&l==22);
#endif
}
int main(int argc,char**argv){assert(argc==2);unsigned hold=atoi(argv[1]);mode=3;
#ifdef REQUIRE_DARWIN
#ifndef __APPLE__
#error Real Darwin required
#endif
#endif
 printf("FAIR_IDENTITY variant=%s platform=%s budget=model1152-875-848MiB floor=192MiB main-CPU=thread-on-Darwin IO=process-wide-not-file-or-device VM-view-ledger-offset=owned-adapters max-live-payload-less-than768MiB\n",BENCH_VARIANT,
#ifdef __APPLE__
 "Darwin"
#else
 "Linux-correctness-only"
#endif
 );logical_plan();legacy=owned(32*M);for(unsigned i=0;i<8;i++){struct md_churn_view*v=md_churn_begin(owner,lease,1000+i,(uintptr_t)legacy+i*4*M,4*M,++now,1);assert(v);v->streaming=i>=2;v->bulk=i>=2;v->band=i;assert(md_churn_admit(v,512*M,native_floor));}ordinary_init();
 for(unsigned i=0;i<5;i++){contexts[i].fd=backing(contexts[i].name);remake(i);}
 for(unsigned i=0;i<3;i++){commit_at(i,96*M,64*M);memset((void*)(reservation+96*M),0x5d,64*M);if(!i){commit_at(i,256*M,64*M);memset((void*)(reservation+256*M),0x5d,64*M);}}
 printf("FAIR_COMPETITION variant=%s early-large-held=%llu\n",BENCH_VARIANT,(unsigned long long)MD_CHURN_GET(reservation_held));
#ifdef INSTALLED
 assert(MD_CHURN_GET(reservation_held)==128*M);
#else
 assert(MD_CHURN_GET(reservation_held)<=3*MD_CHURN_RESERVATION_CAP);
#endif
 native_available=875*M;commit_at(3,96*M,96*M);unsigned ec=coverage(early,18,96*M),lc=coverage(late,22,96*M);
 printf("FAIR_COVERAGE variant=%s fourth-early=%u/18 fourth-late=%u/22 held=%llu per-view=%llu\n",BENCH_VARIANT,ec,lc,(unsigned long long)MD_CHURN_GET(reservation_held),(unsigned long long)held_here());
#ifdef INSTALLED
 assert(!ec&&!lc);
#elif defined(CANDIDATE)
 assert(ec==8&&lc==22&&held_here()<=MD_CHURN_RESERVATION_CAP);
#endif
 for(unsigned i=0;i<32;i++)(void)counters();measure(96*M,96*M,0,100,"early-population",0);
 if(hold){uint64_t begin=ns();struct timespec t={hold,0};while(nanosleep(&t,&t)&&errno==EINTR){}assert(ns()-begin>=(uint64_t)hold*1000000000);printf("FAIR_DELAY variant=%s actual-hold-ns=%llu locks-held=0\n",BENCH_VARIANT,(unsigned long long)(ns()-begin));}
 measure(96*M,96*M,1,101,"late-first-touch",0);measure(96*M,96*M,1,102,"late-resident",0);measure(96*M,96*M,1,103,"late-pressure",1);measure(96*M,96*M,2,104,"previous-Dust-scatter",1);measure(96*M,96*M,3,105,"independent-uniform",1);verify(96*M,96*M);
 native_available=848*M;commit_at(4,96*M,96*M);printf("FAIR_FIFTH variant=%s per-view=%llu\n",BENCH_VARIANT,(unsigned long long)held_here());measure(96*M,96*M,1,106,"fifth-falling-headroom",1);verify(96*M,96*M);
 for(unsigned i=0;i<3;i++){choose(i);unsigned char*b=(void*)(reservation+96*M);for(size_t k=0;k<64*M;k++)assert(b[k]==0x5d);if(!i){b=(void*)(reservation+256*M);for(size_t k=0;k<64*M;k++)assert(b[k]==0x5d);}}
 retire(0);choose(4);native_available=1152*M;commit_at(4,256*M,32*M);assert(held_here()<=MD_CHURN_RESERVATION_CAP);verify(96*M,96*M);
 choose(3);unsigned char*b=(void*)(reservation+96*M);uint64_t held=MD_CHURN_GET(adaptive_held);for(unsigned cycle=0;cycle<3;cycle++){memset(b,0xa7,96*M);md_churn_zero_begin((uintptr_t)b,96*M,view.ios_evidence_id);assert(ios_churn_decommit_zero(&view,b,96*M)==b);remove_extents((uintptr_t)b,96*M);punch(fds[0],96*M,96*M);memset(file,0,sizeof(file));memset(guest,0,sizeof(guest));assert(!ios_commit_existing_view(&view,b,96*M,PAGE_READWRITE));for(size_t k=0;k<96*M;k++)assert(!b[k]);}
#ifndef INSTALLED
 assert(MD_CHURN_GET(adaptive_held)==held);
#endif

 uintptr_t part=0;for(unsigned i=0;i<MD_CHURN_VIEWS;i++){struct md_churn_view*v=&md_churn_views[i];if(v->charged&&v->adaptive==2&&v->owner==owner&&v->lease==lease&&v->generation==view.ios_evidence_id&&v->bytes>=M){part=v->base;break;}}assert(part);
 memset(b,0x7b,96*M);held=MD_CHURN_GET(adaptive_held);md_churn_zero_begin(part,M,view.ios_evidence_id);assert(ios_churn_decommit_zero(&view,(void*)part,M)==(void*)part);
 for(size_t k=(part-reservation)/page_size;k<(part-reservation+M)/page_size;k++)guest[k]=0;
 assert(!ios_commit_existing_view(&view,(void*)part,M,PAGE_READWRITE));assert(MD_CHURN_GET(adaptive_held)==held);
 for(size_t k=0;k<96*M;k++)assert(b[k]==(((uintptr_t)b+k>=part&&(uintptr_t)b+k<part+M)?0:0x7b));
 for(unsigned i=1;i<5;i++)retire(i);
 for(unsigned pattern=4;pattern<=6;pattern++){remake(4);commit_at(4,64*M,pattern==4?64*M:128*M);size_t bytes=pattern==4?64*M:128*M;measure(64*M,bytes,pattern,110+pattern,"independent-previous-range",1);verify(64*M,bytes);retire(4);}
 remake(4);native_available=875*M;fixture_budget_cut=1;commit_at(4,96*M,96*M);
 unsigned tail=coverage(late,22,96*M);printf("FAIR_MIDCALL variant=%s late=%u/22 charged=%llu refreshed-budget=%llu\n",BENCH_VARIANT,tail,(unsigned long long)held_here(),(unsigned long long)native_available);
#ifdef EVEN_PLAN
 assert(!tail);
#else
 assert(tail==22);
#endif
 assert(native_available==512*M);retire(4);native_available=1152*M;
 for(unsigned pass=0;pass<2;pass++){remake(4);commit_at(4,96*M,96*M);unsigned char*z=(void*)(reservation+96*M);for(size_t k=0;k<96*M;k++)assert(!z[k]);memset(z,0xa7,96*M);retire(4);}
 for(unsigned i=0;i<112*M;i++)assert(startup[i]==0x5d);assert(!munmap(startup,(size_t)1<<30));md_churn_unmapped((uintptr_t)startup,(size_t)1<<30,++now);assert(!munmap(legacy,32*M));md_churn_unmapped((uintptr_t)legacy,32*M,++now);assert(!MD_CHURN_GET(adaptive_held)&&!MD_CHURN_GET(held)&&!MD_CHURN_GET(active));
 for(unsigned i=0;i<5;i++){assert(!close(contexts[i].fd));assert(!unlink(contexts[i].name));}assert(!close(startup_fd));assert(!unlink(startup_name));puts("PASS actual successive production producers: competing retained large views, ordinary pressure, delayed early/late writes, falling headroom, rollback-safe bounded receipts, payload/neighbor integrity, poisoned recommit, native retirement and zero final ownership");return 0;
}
'''
fixture=json.loads((root/'tests/fixtures/cs2-successive-access-workloads.json').read_text());extra=extra.replace('EARLY',','.join(map(str,fixture['earlyPages']))).replace('LATE',','.join(map(str,fixture['latePages']))).replace('DUST',','.join(map(str,json.loads((root/'tests/fixtures/cs2-large-access-workloads.json').read_text())['offsets'])))
code+=extra
with tempfile.TemporaryDirectory(prefix='madeira-successive-') as tmp:
 work=Path(tmp)
 for variant in a.variants.split(','):
  assert variant in ('installed','even32','suffix32','candidate');c=code
  if variant in ('installed','even32'):
   header=frozen['cs2-large-header-b100272e.h'].read_text()
   if variant=='even32':header=header.replace('#define MD_CHURN_RESERVATION_CAP (UINT64_C(128) << 20)','#define MD_CHURN_RESERVATION_CAP (UINT64_C(32) << 20)').replace('#define MD_CHURN_REQUEST_CAP (UINT64_C(64) << 20)','#define MD_CHURN_REQUEST_CAP (UINT64_C(32) << 20)')
   hp=work/(variant+'.h');hp.write_text(header);c=c.replace('#include "cs2_churn_backing.h"','#include "'+str(hp)+'"')
   c=c.replace(n['n']['n']['ns']['adaptive'],frozen['cs2-large-adaptive-b100272e.c'].read_text()).replace(n['n']['n']['function']('static void ios_swap_commit('),frozen['cs2-large-commit-b100272e.c'].read_text())
  elif variant=='suffix32':
   header=(root/'build/ntdll-unix/cs2_churn_backing.h').read_text().replace('#define MD_CHURN_RESERVATION_CAP (UINT64_C(24) << 20)','#define MD_CHURN_RESERVATION_CAP (UINT64_C(32) << 20)');hp=work/'suffix32.h';hp.write_text(header);c=c.replace('#include "cs2_churn_backing.h"','#include "'+str(hp)+'"')
  c='#define BENCH_VARIANT "'+variant+'"\n'+c;c=c.replace('host_page_size','fixture_host_page_size');src=work/(variant+'.c');src.write_text(c)
  cmd=[os.getenv('CC','cc'),*optional_private_link(),'-std=c11','-O2','-g','-pthread','-Wall','-Wextra','-Werror','-Wno-unused-function','-Wno-unused-variable','-Wno-misleading-indentation','-I'+str(root/'build/ntdll-unix')]
  if variant=='installed':cmd+=['-DINSTALLED=1']
  if variant in ('installed','even32'):cmd+=['-DEVEN_PLAN=1']
  if variant=='candidate':cmd+=['-DCANDIDATE=1']
  if a.require_darwin:cmd+=['-DREQUIRE_DARWIN=1']
  if a.sanitizers:cmd+=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
  binary=work/variant;subprocess.run(cmd+[str(src),'-o',str(binary)],check=True)
  r=subprocess.run([str(binary),str(a.hold_seconds)],text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=a.hold_seconds+180,env=dict(os.environ,TMPDIR=str(work)))
  if a.output:a.output.mkdir(parents=True,exist_ok=True);(a.output/(variant+'.log')).write_text(r.stdout)
  print(r.stdout,end='',flush=True);r.check_returncode()
