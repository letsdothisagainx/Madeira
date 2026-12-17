#!/usr/bin/env python3
"""Real commit caller + decoder + backing decision; ordinary metadata only.

No mapped/protected guest pages, captured instructions or fault experiments.
Native success/failure receipts are modeled as data, never forced on the app.
"""
from private_receipt_link import optional_private_link
from pathlib import Path
import hashlib, os, subprocess, tempfile
root=Path(__file__).resolve().parents[2]
source=(root/'build/ntdll-unix/virtual_ios.c').read_text()
def function(sig):
    a=source.rindex(sig); b=source.index('{',a); e=b+1; d=1
    while d:
        d+=(source[e]=='{')-(source[e]=='}');e+=1
    return source[a:e]
pre=r'''
#define _POSIX_C_SOURCE 200809L
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <assert.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#define MAP_FAILED ((void*)-1)
static void *anon_mmap_fixed(void*,size_t,int,int);
#include "cs2_churn_backing.h"
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
#define CHECK(x) do {if(!(x)){fprintf(stderr,"CHECK line %d: %s\n",__LINE__,#x);return 1;}}while(0)
typedef unsigned DWORD,ULONG;typedef int BOOL,NTSTATUS;
enum {VPROT_READ=1,VPROT_WRITE=2,VPROT_EXEC=4,VPROT_WRITECOPY=8,VPROT_GUARD=16,VPROT_COMMITTED=32,
 VPROT_WRITEWATCH=64,VPROT_ARM64EC=256,VPROT_SYSTEM=512,VPROT_PLACEHOLDER=1024,VPROT_FREE_PLACEHOLDER=2048,
 SEC_FILE=0x800000,SEC_IMAGE=0x1000000,SEC_RESERVE=0x4000000,SEC_COMMIT=0x8000000,IOS_VIEW_QUARANTINED=4,
 PAGE_NOACCESS=1,PAGE_READONLY=2,PAGE_READWRITE=4,PAGE_WRITECOPY=8,PAGE_EXECUTE=16,
 PAGE_EXECUTE_READ=32,PAGE_EXECUTE_READWRITE=64,PAGE_EXECUTE_WRITECOPY=128,PAGE_GUARD=256,
 STATUS_SUCCESS=0,STATUS_INVALID_PAGE_PROTECTION=-1};
enum {IOS_SW_BACKED,IOS_SW_SMALL,IOS_SW_BAND,IOS_SW_FEXJIT,IOS_SW_PROT,IOS_SW_VIEW,
 IOS_SW_RECOMMIT,IOS_SW_PRESENT,IOS_SW_REFUSED,IOS_SW_MAPFAIL,IOS_SW_CHURN};
#define FORCE_EXEC_AT(p) force_exec
struct file_view {void*base;size_t size;unsigned protect,ios_flags;uint64_t ios_evidence_owner,ios_evidence_id;void *ios_fex_owner,*ios_cef_owner;};
static const uintptr_t reservation=UINT64_C(0x100000000);
static unsigned char guest[262144],file[262144]; /* 1-GiB reservation's 4-KiB metadata, not payload */
static size_t page_size=4096,host_page_size=MD_CHURN_PAGE,host_page_mask=MD_CHURN_PAGE-1;
static int ios_swap_fd=1,ios_swap_v2=1,ios_swap_wide=1,ios_swap_broad,ios_alloc_ec_code,force_exec;
struct ios_swap_extent {char *va;size_t len;uint64_t off,evidence_id;};
static struct ios_swap_extent ios_swap_ext[16384];
static uint64_t ios_swap_map_failures;
#define ios_swap_bytes mapped_bytes
static unsigned ios_swap_n;static size_t ios_swap_min=MD_CHURN_MIN;
static uint64_t ios_swap_churn_skips,now=1,maps,mapped_bytes,protect_calls;
static uintptr_t user_space_limit=UINTPTR_MAX-16384,owner=1;
static uint64_t lease=34;
static int cs2=1,alias,protection_result,map_result=IOS_SW_BACKED;
uint64_t native_available=UINT64_C(512)<<20,native_floor=UINT64_C(192)<<20,query_calls;
int budget_valid=1;
static unsigned last_reason,last_flags;
static uintptr_t map_base;static size_t map_bytes;
static int get_page_vprot(const void*p){return guest[((uintptr_t)p-reservation)/page_size];}
static void ios_swap_init(void){}
static int is_view_valloc(const struct file_view*v){return !(v->protect&(SEC_FILE|SEC_RESERVE|SEC_COMMIT));}
static int ios_swap_is_fexjit(uintptr_t b,size_t n){return b<UINT64_C(0x8000000000)&&b+n>UINT64_C(0x7c00000000);}
static int ios_jit_anon_alias_overlaps(const void*b,size_t n,uintptr_t*x,uintptr_t*y){(void)b;(void)n;(void)x;(void)y;return alias;}
static int ios_swap_churny(size_t n){(void)n;return 0;}
static int ios_swap_eligible(void*b,size_t n,unsigned p,struct file_view*v){(void)b;(void)n;(void)p;(void)v;return 0;}
static void ios_swap_back(void*b,size_t n,unsigned p){(void)b;(void)n;(void)p;}
static int ios_swap_overlaps(const void*b,size_t n){
 for(size_t i=((uintptr_t)b-reservation)/page_size;i<((uintptr_t)b-reservation+n)/page_size;i++)if(file[i])return 1;
 return 0;
}
static int get_unix_prot(unsigned p){last_flags=p;return p;}
static int ios_swap_map(void*b,size_t n,int p){
 (void)p;++maps;map_base=(uintptr_t)b;map_bytes=n;
 if(map_result!=IOS_SW_BACKED){if(map_result==IOS_SW_MAPFAIL)++ios_swap_map_failures;return map_result;}
 md_churn_replaced((uintptr_t)b,n,now);mapped_bytes+=n;ios_swap_ext[ios_swap_n]=(struct ios_swap_extent){b,n,0,ios_swap_n+1};++ios_swap_n;
 for(size_t i=((uintptr_t)b-reservation)/page_size;i<((uintptr_t)b-reservation+n)/page_size;i++)file[i]=1;
 return IOS_SW_BACKED;
}
static void ios_swap_note(int r,size_t n){(void)n;last_reason=r;}
static uint64_t ios_swap_now_ns(void){return now;}
int ios_cs2_current_private_owner(uintptr_t o){return cs2&&owner==o;}
int ios_native_current_process_identity(uintptr_t*o,uint64_t*l,unsigned*p){*o=owner;*l=lease;*p=1;return !!lease;}
'''
# The actual get_vprot_flags decoder is important: PAGE_READWRITE yields 3, not 35.
decoder=function('static NTSTATUS get_vprot_flags(')
protection=r'''
static NTSTATUS set_protection(struct file_view*v,void*b,size_t n,ULONG p){
 (void)v;unsigned flags=0;++protect_calls;if(protection_result)return protection_result;
 if(get_vprot_flags(p,&flags,0))return STATUS_INVALID_PAGE_PROTECTION;
 for(size_t i=((uintptr_t)b-reservation)/page_size;i<((uintptr_t)b-reservation+n)/page_size;i++)guest[i]=flags|VPROT_COMMITTED;
 return 0;
}
'''
enum=source[source.index('enum ios_swap_fresh_commit {'):source.index('static void ios_swap_commit(')]
mixed=source[source.index('/* mixed-fresh core begin:'):source.index('/* mixed-fresh core end */')]
common=pre+decoder+protection+enum+function('static int __attribute__((noinline)) ios_churn_recommit_zero(')+function('static inline __attribute__((always_inline)) int ios_churn_private_map(')+function('static int ios_swap_why(')+'\n#ifdef MD_CHURN_BULK_MIN\n'+function('static int __attribute__((noinline)) ios_churn_interior_commit(')+'\n#endif\n'
# Keep the established 32-MiB lane tests below the adaptive tier's four-floor
# entry threshold. The separate headroom fixture exercises the new tier using
# this same production caller and the real native mapping producer.
adaptive=source[source.index('/* One fresh native snapshot per commit decision.'):source.index('enum ios_swap_fresh_commit {')]
common+='\n#ifdef MD_CHURN_ADAPTIVE_CAP\n'+adaptive+'\n#endif\n'
caller=function('static NTSTATUS ios_commit_existing_view(')
unmap_adapters=r'''
typedef uintptr_t UINT_PTR;
#define ROUND_SIZE(b,n,m) (((uintptr_t)(b)+(uintptr_t)(n)+(m))&~(uintptr_t)(m))
#define PROT_NONE 0
#define MAP_NORESERVE 0
#define MAP_FAILED ((void*)-1)
struct reserved_area {void*base;size_t size;struct reserved_area*next;};
static struct reserved_area *reserved_areas;
#define LIST_FOR_EACH_ENTRY(a,list,type,entry) for((a)=*(list);(a);(a)=(a)->next)
static int release_ok=1;
static int ios_place_release_is_fresh(void*b,size_t n){(void)b;(void)n;return 1;}
static void ios_va_release_note(void){}
static void ios_jit_range_tripwire(const char*s,void*b,size_t n,int x,void*y){(void)s;(void)b;(void)n;(void)x;(void)y;}
static size_t unmap_area_above_user_limit(void*b,size_t n){(void)b;return n;}
static void ios_pool_va_warn(const char*s,void*b,size_t n){(void)s;(void)b;(void)n;}
static int fixture_munmap(void*b,size_t n){(void)b;(void)n;return release_ok?0:-1;}
static void *anon_mmap_fixed(void*b,size_t n,int p,int f){(void)n;(void)p;(void)f;return release_ok?b:MAP_FAILED;}
static unsigned detached;
static void ios_swap_release_range(void*b,size_t n,int copy){(void)b;(void)n;(void)copy;detached++;}
'''+function('static void ios_churn_unmap_note(')+function('static void unmap_area_impl(').replace('munmap(', 'fixture_munmap(')+function('static void unmap_area(')
setup=r'''
static uint64_t generation=1;
static struct file_view view;
static void reset(void){
 memset(guest,0,sizeof(guest));memset(file,0,sizeof(file));memset(md_churn_views,0,sizeof(md_churn_views));
 memset(md_churn_classes,0,sizeof(md_churn_classes));memset(&md_churn_stats,0,sizeof(md_churn_stats));
 view=(struct file_view){(void*)reservation,UINT64_C(1)<<30,VPROT_READ|VPROT_WRITE,0,owner,++generation,NULL,NULL};
 memset(&ios_swap_fresh_stats,0,sizeof(ios_swap_fresh_stats));ios_swap_map_failures=0;
 reserved_areas=NULL;release_ok=1;ios_swap_n=0;maps=mapped_bytes=query_calls=protect_calls=0;cs2=budget_valid=1;alias=force_exec=ios_alloc_ec_code=0;
 protection_result=0;map_result=IOS_SW_BACKED;native_available=UINT64_C(512)<<20;lease=34;now++;
}
static int commit(size_t offset,size_t n){return ios_commit_existing_view(&view,(void*)(reservation+offset),n,PAGE_READWRITE);}
'''
baseline=(root/'tests/fixtures/run27-swap-commit-baseline.c').read_text()
assert hashlib.sha256(baseline.encode()).hexdigest()=='5d59d6d6dfa463947b5a8bb0cfebc9b542420b76cf1e0b9ada081009b8248822'
# Interface adapter only: the immutable old production body ignores the new
# explicit freshness parameter and uses its old seven-argument learning helper.
baseline=baseline.replace('static void ios_swap_commit(', 'static void baseline_commit(')
baseline=baseline.replace('size,ios_swap_now_ns());','size,ios_swap_now_ns(),0);')
before=common+baseline+r'''
static void ios_swap_commit(void*b,size_t n,unsigned p,struct file_view*v,enum ios_swap_fresh_commit f){
 (void)f;baseline_commit(b,n,p,v);
}
'''+mixed+caller+unmap_adapters+setup+r'''
int main(void){
 CHECK(!md_churn_private_receipts());reset();CHECK(!commit(32u<<20,2u<<20));CHECK(maps==1&&mapped_bytes==(2u<<20));
 CHECK(!query_calls&&!MD_CHURN_GET(bypasses));
 puts("BASELINE fb64f16a: actual decoder/caller sends flags without COMMITTED; fresh subcommit takes full file mapping, zero budget queries");return 0;}
'''
after=common+function('static void ios_swap_commit(')+mixed+caller+unmap_adapters+setup+r'''
int main(void){
 unsigned flags;reset();CHECK(!get_vprot_flags(PAGE_READWRITE,&flags,0));CHECK(flags==3&&!(flags&VPROT_COMMITTED));
 CHECK(!commit(32u<<20,2u<<20));CHECK(!maps&&query_calls==1&&MD_CHURN_GET(bypasses)==1&&MD_CHURN_GET(held)==(2u<<20));
 CHECK(MD_CHURN_GET(subcommits)==1&&MD_CHURN_GET(owner)==owner&&MD_CHURN_GET(lease)==34);
 CHECK(md_churn_charged_range(reservation+(32u<<20),2u<<20,view.ios_evidence_id));
 puts("PASS actual fresh caller + real protection decoder + production decision: first reservation subcommit bypasses, no short-lived history or invented COMMITTED flag");
 reset();CHECK(!commit(32u<<20,128u<<20));
 CHECK(MD_CHURN_GET(held)==MD_CHURN_MAX&&maps==1&&map_base==reservation+(36u<<20)&&map_bytes==(124u<<20));
 CHECK(mapped_bytes+MD_CHURN_GET(held)==(128u<<20));
 puts("PASS large fresh commit: full bounded 4-MiB prefix charged, exact aligned remainder goes through ordinary file producer");
 reset();for(unsigned i=0;i<8;i++)CHECK(!commit((size_t)i*(8u<<20),4u<<20));
 CHECK(MD_CHURN_GET(held)==MD_CHURN_GENERAL_CAP&&query_calls==8&&maps==6&&MD_CHURN_GET(active)==2);
 CHECK(!commit(80u<<20,4u<<20));CHECK(query_calls==9&&maps==7&&MD_CHURN_GET(stream_held)==MD_CHURN_STREAM_SLICE);
 puts("PASS startup direct ceiling reserves capacity for growing interior subcommits; rejected direct rows do not remain tracked");
 reset();native_available=2*native_floor+(2u<<20)-1;CHECK(!commit(0,2u<<20));
 CHECK(!MD_CHURN_GET(held)&&maps==1&&MD_CHURN_GET(pressure_denied)==1);
 reset();budget_valid=0;CHECK(!commit(0,2u<<20));CHECK(maps==1&&!MD_CHURN_GET(held)&&MD_CHURN_GET(budget_unavailable)==1);
 puts("PASS fresh pressure/busy query failures keep unchanged floor and ordinary backing");
 reset();guest[2]=VPROT_COMMITTED|3;CHECK(!commit(0,2u<<20));CHECK(!maps&&query_calls==1&&ios_swap_fresh_stats.selected==(2u<<20)-16384&&MD_CHURN_GET(held)==(2u<<20)-16384);
 reset();protection_result=-2;CHECK(commit(0,2u<<20)==-2);CHECK(!maps&&!query_calls&&!MD_CHURN_GET(decisions));
 reset();file[0]=1;ios_swap_n=1;ios_swap_ext[0]=(struct ios_swap_extent){(char*)reservation,16384,0,1};CHECK(!commit(0,2u<<20));CHECK(!maps&&query_calls==1&&ios_swap_fresh_stats.present==16384&&ios_swap_fresh_stats.selected==(2u<<20)-16384);
 puts("PASS committed/mixed contents are not replaced; failed normal commit never authorizes decision; existing file backing unchanged");
 unsigned excluded[]={VPROT_EXEC,VPROT_GUARD,VPROT_WRITECOPY,VPROT_WRITEWATCH,VPROT_ARM64EC,VPROT_SYSTEM,
 SEC_FILE,SEC_IMAGE,SEC_RESERVE,SEC_COMMIT,VPROT_PLACEHOLDER,VPROT_FREE_PLACEHOLDER};
 for(size_t i=0;i<sizeof(excluded)/sizeof(*excluded);i++){
  reset();view.protect|=excluded[i];CHECK(!commit(0,2u<<20));CHECK(!query_calls&&!MD_CHURN_GET(held));
 }
 reset();view.ios_evidence_owner=2;CHECK(!commit(0,2u<<20));CHECK(!query_calls);
 reset();lease=0;CHECK(!commit(0,2u<<20));CHECK(!query_calls);
 reset();view.ios_flags=IOS_VIEW_QUARANTINED;CHECK(!commit(0,2u<<20));CHECK(!query_calls);
 reset();alias=1;CHECK(!commit(0,2u<<20));CHECK(!query_calls);
 reset();force_exec=1;CHECK(!commit(0,2u<<20));CHECK(!query_calls);
 reset();ios_alloc_ec_code=1;CHECK(!commit(0,2u<<20));CHECK(!query_calls);
 reset();CHECK(!commit(4096,2u<<20));CHECK(query_calls==1&&ios_swap_fresh_stats.partial==16384);
 reset();view.size=1u<<20;CHECK(!commit(0,2u<<20));CHECK(!query_calls);
 puts("PASS owner/lease, quarantine, aliases, image/section/executable/watch/guard/placeholder and containment exclusions; partial host boundaries stay excluded");
 reset();CHECK(!commit(0,4u<<20));uint64_t id=view.ios_evidence_id;
 /* Failure/no native receipt, decommit and quarantine are NOT release events. */
 view.ios_flags=IOS_VIEW_QUARANTINED;CHECK(MD_CHURN_GET(held)==(4u<<20));view.ios_flags=0;
 md_churn_unmapped(reservation+(1u<<20),2u<<20,++now);CHECK(MD_CHURN_GET(held)==(2u<<20));
 md_churn_unmapped(reservation+(1u<<20),2u<<20,++now);CHECK(MD_CHURN_GET(held)==(2u<<20));
 CHECK(md_churn_charged_range(reservation,1u<<20,id)&&!md_churn_charged_range(reservation,1u<<20,id+1));
 /* A new generation cannot inherit or double-charge a still live overlap. */
 memset(guest,0,sizeof(guest));view.ios_evidence_id=++generation;map_result=IOS_SW_MAPFAIL;
 CHECK(!commit(0,4u<<20));CHECK(MD_CHURN_GET(held)==(2u<<20));
 /* A real successful fixed file replacement removes the remaining charged pages. */
 memset(guest,0,sizeof(guest));map_result=IOS_SW_BACKED;CHECK(!commit(0,4u<<20));CHECK(!MD_CHURN_GET(held));
 md_churn_unmapped(reservation,4u<<20,++now);CHECK(!MD_CHURN_GET(held));
 reset();CHECK(!commit(0,2u<<20));md_churn_unmapped(reservation,2u<<20,++now);
 memset(guest,0,sizeof(guest));view.ios_evidence_id=++generation;CHECK(!commit(0,2u<<20));
 CHECK(MD_CHURN_GET(held)==(2u<<20)&&MD_CHURN_GET(bypasses)==2);
 puts("PASS partial/duplicate/failed receipts, generation reuse, quarantine, and successful native replacement accounting");
 reset();CHECK(!commit(0,2u<<20));release_ok=0;unmap_area((void*)reservation,2u<<20);
 CHECK(MD_CHURN_GET(held)==(2u<<20));release_ok=1;unmap_area((void*)reservation,2u<<20);CHECK(!MD_CHURN_GET(held));
 reset();CHECK(!commit(0,2u<<20));struct reserved_area area={(void*)reservation,view.size,NULL};reserved_areas=&area;
 release_ok=0;unmap_area((void*)reservation,2u<<20);CHECK(MD_CHURN_GET(held)==(2u<<20));
 release_ok=1;unmap_area((void*)reservation,2u<<20);CHECK(!MD_CHURN_GET(held));
 CHECK(!detached);release_ok=0;unmap_area_impl((void*)reservation,2u<<20,1);CHECK(!detached);
 release_ok=1;unmap_area_impl((void*)reservation,2u<<20,1);CHECK(detached==1);
 puts("PASS actual unmap_area receipt path: modeled failed munmap/PROT_NONE replacement retain charge, modeled success returns it");
 /* More than 64 distinct subcommit sizes do not need or exhaust learning classes. */
 reset();for(unsigned i=0;i<80;i++){
  size_t n=MD_CHURN_MIN+(size_t)i*MD_CHURN_PAGE;CHECK(!commit(0,n));
  md_churn_unmapped(reservation,n,++now);memset(guest,0,sizeof(guest));
 }
 CHECK(MD_CHURN_GET(bypasses)==80&&!MD_CHURN_GET(held));
 printf("PASS no learning-class prerequisite; fixed policy metadata %zu bytes; native query/iPhone performance unmeasured\n",
 sizeof(md_churn_views)+sizeof(md_churn_classes)+sizeof(md_churn_stats));return 0;
}
'''
provider='''#include <stdint.h>
extern uint64_t native_available,native_floor,query_calls;extern int budget_valid;
int madeira_private_commit_budget(uint64_t*a,uint64_t*f){++query_calls;*a=native_available;*f=native_floor;return budget_valid;}
'''
with tempfile.TemporaryDirectory(prefix='madeira-subcommit-normal-') as tmp:
    p=Path(tmp);(p/'provider.c').write_text(provider)
    for name,code in [('baseline',before),('candidate',after)]:
        (p/(name+'.c')).write_text(code)
        subprocess.run([os.getenv('CC','cc'),*optional_private_link(),'-std=c11','-O2','-Wall','-Wextra','-Werror','-Wno-unused-function',
          '-Wno-unused-variable','-I'+str(root/'build/ntdll-unix'),str(p/(name+'.c')),str(p/'provider.c'),'-o',str(p/name)],check=True)
        subprocess.run([str(p/name)],check=True)
# Actual allocator integration and authoritative replacement/release ordering.
allocate=function('static NTSTATUS allocate_virtual_memory(')
assert 'else status = ios_commit_existing_view( view, base, size, protect );' in allocate
assert 'ios_swap_commit( base, size, vprot, view, IOS_SWAP_FRESH_VIEW )' in allocate
assert 'set_protection(' not in allocate.split('else  /* commit the pages */')[1]
assert caller.index('ios_swap_fresh_plan(')<caller.index('set_protection')<caller.index('ios_swap_fresh_apply(')
assert mixed.index('get_page_vprot')<mixed.index('static void ios_swap_fresh_apply')
assert 'sv | VPROT_COMMITTED' not in caller
mapping=function('static int ios_swap_map(')
assert mapping.index('if (p == MAP_FAILED)')<mapping.index('md_churn_replaced(')<mapping.index('ios_swap_private_pager_advice(')
assert source.count('ios_churn_unmap_note(start,')==4
print('PASS real caller integration, explicit pre-mutation freshness, and success-only native replacement/unmap receipt hooks')
