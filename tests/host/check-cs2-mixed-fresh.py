#!/usr/bin/env python3
"""Current production caller/selector/backing/offset core on owned RW mappings.

No protected-page probes or deliberate memory faults. Failure cases use bounded
API-result adapters on owned fixtures. No device memory-savings claim.
"""
from private_receipt_link import optional_private_link
from pathlib import Path
import hashlib,os,subprocess,tempfile
ROOT=Path(__file__).resolve().parents[2]
fixture=ROOT/'tests/host/check-swap-coverage.py'
ns={'__file__':str(fixture)}
exec(compile(fixture.read_text().split("\nharness = r'''",1)[0],str(fixture),'exec'),ns)
source=ns['virt'];core=ns['core'];prelude=ns['prelude']
baseline=(ROOT/'tests/fixtures/run40-commit-existing-baseline.c').read_text()
assert hashlib.sha256(baseline.encode()).hexdigest()=='580efa8277e8ff06aae18162ee7c2dae96cadc106d1931f005a5115d19891207'
current=ns['production_function']('static NTSTATUS ios_commit_existing_view(')
adapter=r'''
static unsigned fixture_map_calls,fixture_map_fail,fixture_meta_change;
static NTSTATUS fixture_protect(struct file_view*v,void*b,size_t n,ULONG p){
 NTSTATUS result=set_protection(v,b,n,p);
 if(!result)switch(fixture_meta_change){case 1:++coverage_lease;break;case 2:++v->ios_evidence_id;break;case 3:v->ios_flags|=IOS_VIEW_QUARANTINED;break;case 4:++v->ios_evidence_owner;break;case 5:v->size-=16384;break;}
 return result;
}
#define set_protection(v,b,n,p) fixture_protect(v,b,n,p)
static void *fixture_map(void *b,size_t n,int p,int f,int fd,off_t off){
 if((f&MAP_FIXED)&&fd>=0){++fixture_map_calls;if(fixture_map_fail==fixture_map_calls){errno=ENOMEM;return MAP_FAILED;}}
 return mmap(b,n,p,f,fd,off);
}
#define mmap(b,n,p,f,fd,off) fixture_map(b,n,p,f,fd,off)
'''
harness=r'''
#undef mmap
#define P 16384u
#define M (1u<<20)
#define N (32u<<20)
#define CHECK(c) do{if(!(c)){fprintf(stderr,"mixed-fresh line %d: %s\n",__LINE__,#c);exit(2);}}while(0)
static unsigned long long ios_swap_footprint_mb(void){return 0;}
static unsigned long long ios_swap_disk_used(void){return 0;}
static void ios_swap_cfg(int*a,int*b){*a=1;*b=0;}
static unsigned char *region;static struct file_view view;
static void reset(void){
 if(region){CHECK(!munmap(region,N));CHECK(!close(ios_swap_fd));}
 char path[]="/tmp/madeira-mixed-fresh-XXXXXX";ios_swap_fd=mkstemp(path);CHECK(ios_swap_fd>=0);unlink(path);
 CHECK(!ftruncate(ios_swap_fd,64u*M));
 void *raw=mmap(NULL,N+P,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);CHECK(raw!=MAP_FAILED);
 region=(void*)(((uintptr_t)raw+P-1)&~(uintptr_t)(P-1));
 if((void*)region>raw)CHECK(!munmap(raw,region-(unsigned char*)raw));
 size_t tail=N+P-(region-(unsigned char*)raw)-N;if(tail)CHECK(!munmap(region+N,tail));
 view=(struct file_view){.base=region,.size=N,.protect=3,.ios_evidence_owner=1,.ios_evidence_id=123};coverage_view=&view;
 coverage_owner=1;coverage_lease=87;coverage_cs2=1;coverage_alias=fixture_force_exec=ios_alloc_ec_code=0;
 coverage_protection_calls=0;coverage_protection_result=0;memset(coverage_guest,0,sizeof(coverage_guest));
 ios_swap_v2=ios_swap_wide=1;ios_swap_broad=0;ios_swap_n=ios_swap_nfree=0;ios_swap_bump=ios_swap_bytes=ios_swap_backs=0;
 ios_swap_cap=ios_swap_logical=64u*M;ios_swap_min=256u<<10;ios_swap_pq_state=-1;ios_swap_pq_n=0;
 ios_swap_map_failures=0;fixture_map_calls=fixture_map_fail=fixture_meta_change=0;memset(&ios_swap_fresh_stats,0,sizeof(ios_swap_fresh_stats));
 memset(md_churn_views,0,sizeof(md_churn_views));memset(&md_churn_stats,0,sizeof(md_churn_stats));
}
static int commit(size_t off,size_t n){return ios_commit_existing_view(&view,region+off,n,PAGE_READWRITE);}
static void old_page(size_t off,unsigned char value){
 CHECK(!(off&(P-1)));memset(region+off,value,P);coverage_guest[off/4096+1]=VPROT_COMMITTED|3;
}
static void value(size_t off,size_t n,unsigned char v){for(size_t i=0;i<n;++i)CHECK(region[off+i]==v);}
static struct ios_swap_extent seed(size_t off,size_t n,unsigned char v){
 CHECK(ios_swap_map(region+off,n,PROT_READ|PROT_WRITE)==IOS_SW_BACKED);memset(region+off,v,n);return ios_swap_ext[ios_swap_n-1];
}
static void same(const struct ios_swap_extent *e){
 unsigned hits=0;for(unsigned i=0;i<ios_swap_n;++i)if(ios_swap_ext[i].evidence_id==e->evidence_id){CHECK(!memcmp(e,&ios_swap_ext[i],sizeof(*e)));++hits;}
 CHECK(hits==1);
}
static void disjoint(void){
 uint64_t bytes=0;for(unsigned i=0;i<ios_swap_n;++i){
  CHECK(!((uintptr_t)ios_swap_ext[i].va&(P-1))&&!(ios_swap_ext[i].len&(P-1)));bytes+=ios_swap_ext[i].len;
  for(unsigned j=0;j<i;++j)CHECK(ios_swap_ext[i].va+ios_swap_ext[i].len<=ios_swap_ext[j].va||ios_swap_ext[j].va+ios_swap_ext[j].len<=ios_swap_ext[i].va);
 }CHECK(bytes==ios_swap_bytes);
}
int main(void){
 reset();old_page(0,0xa5);CHECK(!commit(0,2*M));value(0,P,0xa5);
#ifdef OLD_WHOLE_SPAN
 CHECK(!ios_swap_n&&!ios_swap_bytes);puts("BASELINE fb097e01 actual caller: one committed 4-KiB page excludes the whole 2-MiB request");
 reset();struct ios_swap_extent initial=seed(M,256u<<10,0x5b);CHECK(!commit(0,2*M));same(&initial);CHECK(ios_swap_n==1);
 puts("BASELINE actual caller/decision: one existing file extent excludes every fresh gap");
#else
 CHECK(coverage_protection_calls==1&&ios_swap_n==1&&ios_swap_bytes==2*M-P);
 CHECK(ios_swap_fresh_stats.selected==2*M-P&&ios_swap_fresh_stats.committed==P&&ios_swap_fresh_stats.backed==2*M-P);
 CHECK(ios_swap_ext[0].va==(char*)region+P);value(P,2*M-P,0);disjoint();
 CHECK(!commit(0,2*M));CHECK(ios_swap_n==1&&ios_swap_fresh_stats.backed==2*M-P);value(0,P,0xa5);
 puts("PASS real caller + mapper: one committed guest page preserves its entire host-page sentinel, fresh remainder zero-backed once");
 reset();struct ios_swap_extent b=seed(1536u<<10,256u<<10,0x6c),a=seed(512u<<10,256u<<10,0x5b);
 old_page(256u<<10,0xa5);old_page(3*M,0xa6);CHECK(!commit(0,4*M));same(&a);same(&b);
 value(512u<<10,256u<<10,0x5b);value(1536u<<10,256u<<10,0x6c);value(256u<<10,P,0xa5);value(3*M,P,0xa6);disjoint();
 CHECK(ios_swap_fresh_stats.present==(512u<<10)&&ios_swap_fresh_stats.committed==2*P);
 CHECK(ios_swap_fresh_stats.backed==ios_swap_fresh_stats.selected&&ios_swap_bytes==4*M-2*P-ios_swap_fresh_stats.small);
 puts("PASS multiple unsorted file extents and committed pages: disjoint gap mapping, original extent/offset/identity/content preserved");
 reset();old_page(0,0x31);memset(region+2*M,0x32,P);CHECK(!commit(4096,2*M));
 value(0,P,0x31);value(2*M,P,0x32);CHECK(ios_swap_fresh_stats.partial==P);CHECK(ios_swap_bytes==2*M-P);disjoint();
 reset();for(size_t off=0;off<2*M;off+=128u<<10)old_page(off,0x45);CHECK(!commit(0,2*M));CHECK(!ios_swap_n&&ios_swap_fresh_stats.small>0);
 puts("PASS partial host-page boundaries and below-minimum gaps remain untouched by backing");
 reset();old_page(M,0x77);coverage_protection_result=-7;CHECK(commit(0,2*M)==-7);
 CHECK(coverage_protection_calls==1&&!fixture_map_calls&&!ios_swap_bytes&&!ios_swap_fresh_stats.backed&&!MD_CHURN_GET(decisions));value(M,P,0x77);
 reset();struct ios_swap_extent e=seed(768u<<10,256u<<10,0x88);fixture_map_fail=fixture_map_calls+2;
 CHECK(!commit(0,2*M));CHECK(coverage_protection_calls==1&&ios_swap_fresh_stats.mapping_failures==1);
 CHECK(ios_swap_bytes==(256u<<10)+(768u<<10)&&ios_swap_fresh_stats.backed==(768u<<10));same(&e);value(768u<<10,256u<<10,0x88);value(M,M,0);disjoint();
 reset();e=seed(768u<<10,256u<<10,0x88);ios_swap_logical=ios_swap_bump+(768u<<10);
 CHECK(!commit(0,2*M));CHECK(ios_swap_bytes==(1u<<20)&&ios_swap_fresh_stats.backed==(768u<<10));
 CHECK(!ios_swap_fresh_stats.mapping_failures);same(&e);disjoint();
 puts("PASS failed protection has no map/admission/receipt; later native-map/cap refusal preserves guest success, earlier backing and exact success-only accounting");
 unsigned exclusions[]={VPROT_EXEC,VPROT_GUARD,VPROT_WRITECOPY,VPROT_WRITEWATCH,VPROT_ARM64EC,VPROT_SYSTEM,VPROT_PLACEHOLDER,VPROT_FREE_PLACEHOLDER,SEC_FILE,SEC_IMAGE,SEC_RESERVE,SEC_COMMIT};
 for(unsigned i=0;i<ARRAY_SIZE(exclusions);++i){reset();old_page(0,0x91);view.protect|=exclusions[i];CHECK(!commit(0,2*M));CHECK(!fixture_map_calls);value(0,P,0x91);}
 for(unsigned i=0;i<8;++i){reset();old_page(0,0x92);
  switch(i){case 0:view.ios_evidence_owner=2;break;case 1:coverage_lease=0;break;case 2:view.ios_evidence_id=0;break;case 3:view.ios_flags=IOS_VIEW_QUARANTINED;break;case 4:coverage_alias=1;break;case 5:fixture_force_exec=1;break;case 6:view.ios_fex_owner=&view;break;case 7:view.ios_cef_owner=&view;break;}
  CHECK(!commit(0,2*M));CHECK(!fixture_map_calls);value(0,P,0x92);
 }
 for(unsigned i=1;i<=5;++i){reset();old_page(0,0x96);fixture_meta_change=i;
  CHECK(!commit(0,2*M));CHECK(!fixture_map_calls&&ios_swap_fresh_stats.fallbacks==1);value(0,P,0x96);
 }
 struct ios_swap_fresh_plan plan;
 reset();for(unsigned i=0;i<65;++i)ios_swap_ext[i]=(struct ios_swap_extent){.va=(char*)region+i*2*P,.len=P};
 ios_swap_n=65;CHECK(ios_swap_fresh_plan(&view,region,3*M,3,&plan)==2);CHECK(!fixture_map_calls);
 reset();ios_swap_n=1;ios_swap_ext[0]=(struct ios_swap_extent){.va=(char*)(UINTPTR_MAX-P+1),.len=2*P};
 CHECK(ios_swap_fresh_plan(&view,region,2*M,3,&plan)==2);CHECK(!fixture_map_calls);
 reset();CHECK(ios_swap_fresh_plan(&view,(void*)(UINTPTR_MAX-4095),8192,3,&plan)==2);
 view.base=(void*)(UINTPTR_MAX-4*P+1);view.size=8*P;
 CHECK(ios_swap_fresh_plan(&view,view.base,P,3,&plan)==2);reset();
 view.size=(size_t)2<<30;CHECK(ios_swap_fresh_plan(&view,region,((size_t)1<<30)+P,3,&plan)==0);view.size=N;
 for(unsigned i=0;i<65;++i)old_page((size_t)i*((256u<<10)+P)+(256u<<10),0x93);
 CHECK(!commit(0,65*((256u<<10)+P)));CHECK(!fixture_map_calls&&ios_swap_fresh_stats.fallbacks==1);
 puts("PASS owner/lease/generation/quarantine/native/alias/protection exclusions, checked arithmetic and post-protection identity changes, malformed/overfull extent metadata and bounded-plan exhaustion fail closed");
 reset();CHECK(!commit(0,2*M));CHECK(ios_swap_bytes==2*M&&ios_swap_fresh_stats.backed==2*M&&MD_CHURN_GET(held)==0);
 uint64_t off=ios_swap_ext[0].off;memset(region,0xaa,2*M);
 /* Authoritative native replacement before the production extent retirement;
  * committed bits are cleared as the normal decommit caller does. */
 CHECK(mmap(region,2*M,PROT_READ|PROT_WRITE,MAP_FIXED|MAP_PRIVATE|MAP_ANONYMOUS,-1,0)==region);
 ios_swap_release_range(region,2*M,0);memset(coverage_guest,0,2*M/4096);CHECK(!ios_swap_bytes&&!ios_swap_n);
 unsigned char check=99;CHECK(pread(ios_swap_fd,&check,1,(off_t)off)==1&&!check);
 CHECK(!commit(0,2*M));CHECK(ios_swap_ext[0].off==off);value(0,2*M,0);disjoint();
 CHECK(mmap(region,N,PROT_READ|PROT_WRITE,MAP_FIXED|MAP_PRIVATE|MAP_ANONYMOUS,-1,0)==region);
 ios_swap_release_range(region,N,0);CHECK(!ios_swap_n&&!ios_swap_bytes&&ios_swap_bump==0);
 ios_swap_release_range(region,N,0);CHECK(!ios_swap_n&&!ios_swap_bytes);
 puts("PASS all-fresh path, real zero-on-offset-reuse, decommit/recommit and partial-backing release with no duplicate accounting");
 reset();old_page(0,0x94);struct timespec t0,t1;clock_gettime(CLOCK_MONOTONIC,&t0);
 for(unsigned i=0;i<1000;++i)CHECK(ios_swap_fresh_plan(&view,region,2*M,3,&plan)==1);
 clock_gettime(CLOCK_MONOTONIC,&t1);
 long long ns=(t1.tv_sec-t0.tv_sec)*1000000000LL+t1.tv_nsec-t0.tv_nsec;
 printf("Host-only 2-MiB metadata plan: %lld ns/op; fixed plan storage %zu bytes plus %zu-byte hole scratch; no iPhone latency/savings claim\n",ns/1000,sizeof(plan),sizeof(struct ios_swap_fresh_range)*IOS_SWAP_FRESH_INTERVALS);
#endif
 CHECK(!munmap(region,N));CHECK(!close(ios_swap_fd));return 0;
}
'''
with tempfile.TemporaryDirectory(prefix='madeira-mixed-fresh-') as d:
    d=Path(d)
    for name,body in [('baseline',core.replace(current,baseline)),('candidate',core)]:
        c=d/(name+'.c');exe=d/name;c.write_text(prelude+adapter+body+harness)
        command=[os.environ.get('CC','cc'),*optional_private_link(),'-std=gnu11','-O1','-Wall','-Werror','-Wno-unused-function','-Wno-unused-variable','-pthread',str(c),str(ns['write_budget_provider'](d)),'-o',str(exe)]
        if name=='baseline':command.insert(1,'-DOLD_WHOLE_SPAN=1')
        subprocess.run(command,check=True,timeout=90);subprocess.run([str(exe)],check=True,timeout=30)
print('PASS production-extract baseline/candidate on ordinary owned RW/sparse-file mappings; no captured instructions or forced faults')
