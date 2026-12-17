#!/usr/bin/env python3
"""Actual commit/decision + fresh-anonymous decommit producer, owned RW memory.
Guest protection metadata, TLS and budget are controlled adapters. mmap and the
standalone file producer use real owned mappings; no guest instructions,
protected-page accesses, pressure injection or deliberate faults are executed.
"""
from private_receipt_link import optional_private_link
from pathlib import Path
import hashlib,os,subprocess,tempfile
root=Path(__file__).resolve().parents[2]
harness=root/'tests/host/check-cs2-fresh-subcommit.py'
ns={'__file__':str(harness)}
exec(compile(harness.read_text().split('baseline=')[0],str(harness),'exec'),ns)
source=ns['source'];function=ns['function']

def replace_function(text,sig,new):
    a=text.index(sig);b=text.index('{',a);e=b+1;depth=1
    while depth:depth+=(text[e]=='{')-(text[e]=='}');e+=1
    return text[:a]+new+text[e:]

pre='#define _GNU_SOURCE\n#define _DARWIN_C_SOURCE\n'+ns['pre']
pre=pre.replace('static void *anon_mmap_fixed(void*,size_t,int,int);','')
pre=pre.replace('#include "cs2_churn_backing.h"','''#include <sys/mman.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include "cs2_churn_backing.h"''')
pre=pre.replace('static const uintptr_t reservation=UINT64_C(0x100000000);','static uintptr_t reservation;')
pre=pre.replace('static int get_page_vprot(','''static int backing_fd=-1,native_refuse;
static size_t file_offset;
static unsigned long native_replacements;
typedef uintptr_t UINT_PTR;
static int ios_native_high_jit_intersects(void *p,size_t n){(void)p;(void)n;return native_refuse;}
static void ios_pool_va_warn(const char*s,void*p,size_t n){(void)s;(void)p;(void)n;}
static void ios_jit_range_tripwire(const char*s,void*p,size_t n,int prot,void*caller){(void)s;(void)p;(void)n;(void)prot;(void)caller;}
static int get_page_vprot(''')
pre=replace_function(pre,'static int ios_swap_map(',r'''
static int ios_swap_map(void*b,size_t n,int prot){
 (void)prot;++maps;map_base=(uintptr_t)b;map_bytes=n;
 if(map_result!=IOS_SW_BACKED){if(map_result==IOS_SW_MAPFAIL)++ios_swap_map_failures;return map_result;}
 assert(!ftruncate(backing_fd,file_offset+n));
 assert(mmap(b,n,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_FIXED,backing_fd,file_offset)==b);
 file_offset+=n;md_churn_replaced((uintptr_t)b,n,now);mapped_bytes+=n;
 ios_swap_ext[ios_swap_n]=(struct ios_swap_extent){b,n,0,ios_swap_n+1};++ios_swap_n;
 for(size_t i=((uintptr_t)b-reservation)/page_size;i<((uintptr_t)b-reservation+n)/page_size;i++)file[i]=1;
 return IOS_SW_BACKED;
}
''')
pre=pre.replace('static int get_unix_prot(unsigned p){last_flags=p;return p;}',
                'typedef unsigned char BYTE;\n'+function('static int get_unix_prot('))
producer=function('void *anon_mmap_fixed(')
common=pre+producer+function('static inline __attribute__((always_inline)) int ios_churn_private_map(')+ns['decoder']+ns['protection']+ns['enum']+function('static int ios_swap_why(')+'\n#ifdef MD_CHURN_ADAPTIVE_CAP\nstatic int ios_churn_recommit_zero(uintptr_t,uint64_t,uint64_t,void*,size_t,unsigned,uint64_t,uint64_t);\n'+ns['adaptive']+'\n#endif\n'
darwin=r'''
#ifdef __APPLE__
#include <mach/mach.h>
#include <mach/mach_vm.h>
static int external_pager(void *base){
 mach_vm_address_t a=(uintptr_t)base;mach_vm_size_t size=0;natural_t depth=0;
 for(unsigned tries=0;tries<16;tries++){
  vm_region_submap_info_data_64_t info;mach_msg_type_number_t count=VM_REGION_SUBMAP_INFO_COUNT_64;
  assert(mach_vm_region_recurse(mach_task_self(),&a,&size,&depth,(vm_region_recurse_info_t)&info,&count)==KERN_SUCCESS);
  assert(a<=(uintptr_t)base && (uintptr_t)base-a<size);
  if(info.is_submap){depth++;continue;}return info.external_pager;
 }assert(0);return -1;
}
#endif
'''
setup=ns['setup'].replace('reserved_areas=NULL;release_ok=1;','')+r'''
#define P MD_CHURN_PAGE
#define N (2u<<20)
static unsigned char *bytes(void){return (unsigned char*)reservation;}
static int zero_bytes(const void*data,size_t n){const unsigned char*p=data;for(size_t i=0;i<n;i++)if(p[i])return 0;return 1;}
static void init_native(void){
 size_t n=view.size?view.size:(UINT64_C(1)<<30);
 void *area=mmap(NULL,n+P,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);assert(area!=MAP_FAILED);
 uintptr_t a=((uintptr_t)area+P-1)&~(uintptr_t)(P-1);size_t lead=a-(uintptr_t)area;
 if(lead)assert(!munmap(area,lead));
 if(P>lead)assert(!munmap((void*)(a+n),P-lead));
 reservation=a;char name[]="/tmp/madeira-retained-XXXXXX";backing_fd=mkstemp(name);assert(backing_fd>=0);assert(!unlink(name));
}
static void fresh(void){
 native_refuse=0;assert(anon_mmap_fixed((void*)reservation,UINT64_C(1)<<30,PROT_READ|PROT_WRITE,0)==(void*)reservation);
 reset();native_replacements=0;file_offset=0;assert(!ftruncate(backing_fd,0));
}
static void *decommit(size_t offset,size_t n){
 void *base=(void*)(reservation+offset),*result;
 /* The unchanged guest metadata clear is adapted; the exact changed native
  * producer and actual commit caller below execute their production bodies. */
#ifndef BASELINE
 md_churn_zero_begin((uintptr_t)base,n,view.ios_evidence_id);
 result=ios_churn_decommit_zero(&view,base,n);
#else
 result=anon_mmap_fixed(base,n,PROT_READ|PROT_WRITE,0);
#endif
 if(result==base){
  ++native_replacements;
  /* Model the production release_range ledger step after this actual fresh
   * native replacement. These fixtures remove complete file extents only. */
  for(size_t i=offset/page_size;i<(offset+n)/page_size;i++)file[i]=0;
  for(unsigned i=0;i<ios_swap_n;){
   uintptr_t a=(uintptr_t)ios_swap_ext[i].va,b=a+ios_swap_ext[i].len;
   if(a>=(uintptr_t)base && b<=(uintptr_t)base+n){ios_swap_ext[i]=ios_swap_ext[--ios_swap_n];continue;}
   assert(b<=(uintptr_t)base || a>=(uintptr_t)base+n);++i;
  }
 }
 for(size_t i=offset/page_size;i<(offset+n)/page_size;i++)guest[i]&=~VPROT_COMMITTED;
 return result;
}
static void finish(void){assert(!munmap((void*)reservation,UINT64_C(1)<<30));md_churn_unmapped(reservation,UINT64_C(1)<<30,++now);assert(!MD_CHURN_GET(held));close(backing_fd);}
'''
base_header=root/'tests/fixtures/cs2-retained-header-0c794251.h';base_commit=root/'tests/fixtures/cs2-retained-commit-0c794251.c'
assert hashlib.sha256(base_header.read_bytes()).hexdigest()=='c7b17db362230cc16dd1da1542deb488e6b521f729fa9666a6d22520270a5ab4'
assert hashlib.sha256(base_commit.read_bytes()).hexdigest()=='5a553c147f220f389a2e61056c1df81e6f00d008e21ba0a4aa4ec26e2c116074'
witness=r'''
int main(void){
 init_native();fresh();CHECK(!commit(0,N));CHECK(MD_CHURN_GET(held)==N&&!maps);
 memset(bytes(),0x9b,N);memset(bytes()+N,0x5d,P);
 CHECK(decommit(0,N)==bytes());CHECK(zero_bytes(bytes(),N));
 /* Compatibility decommit is still writable. Recommit must supply zeros even
  * if that RW storage was touched in between; no protection fault is used. */
 memset(bytes(),0xa7,N);
 CHECK(MD_CHURN_GET(held)==N);CHECK(!commit(0,N));CHECK(zero_bytes(bytes(),N));
 for(size_t i=0;i<P;i++)CHECK(bytes()[N+i]==0x5d);
#ifdef BASELINE
 CHECK(maps==1&&MD_CHURN_GET(held)==0&&MD_CHURN_GET(tracking_denied)==1);
 puts("BASELINE0c: real successful anonymous-zero decommit then actual commit caller installs a file pager, dropping a still-valid existing charge");finish();return 0;
#else
 CHECK(!maps&&query_calls==2&&MD_CHURN_GET(held)==N&&MD_CHURN_GET(retained_reuses)==1);
 CHECK(MD_CHURN_GET(bypasses)==1&&MD_CHURN_GET(peak)==N);
 puts("PASS actual producer + commit caller: fresh recommit retains charged anonymous zeros, no file mapping, fresh budget query, no extra commitment; neighboring live sentinel unchanged");
 for(unsigned i=0;i<16;i++){
  memset(bytes(),0xc0+i,N);CHECK(decommit(0,N)==bytes());CHECK(!commit(0,N));CHECK(zero_bytes(bytes(),N));
 }
 CHECK(!maps&&MD_CHURN_GET(held)==N&&MD_CHURN_GET(retained_reuses)==17);
 CHECK(!md_churn_retained_zero(owner,lease,view.ios_evidence_id,reservation,N));
 puts("PASS 16 normal reuse cycles: full data verification; single-use zero receipt, cap unchanged, no payload initialization scan in producer; recommit re-establishes anonymous zeros");
 fresh();CHECK(!commit(0,N));memset(bytes(),0x3b,N);
 memset(guest,0,N/page_size);CHECK(!commit(0,N));CHECK(maps==1&&!MD_CHURN_GET(retained_reuses));CHECK(zero_bytes(bytes(),N));
 puts("PASS metadata freshness alone is insufficient: no successful zero replacement, no retained reuse");
 fresh();CHECK(!commit(0,N));CHECK(decommit(0,N)==bytes());
 memset(bytes(),0x72,N);native_refuse=1;errno=0;CHECK(decommit(0,N)==MAP_FAILED&&errno==EEXIST);native_refuse=0;
 CHECK(!md_churn_retained_zero(owner,lease,view.ios_evidence_id,reservation,N));
 CHECK(!commit(0,N));CHECK(maps==1&&!MD_CHURN_GET(retained_reuses));CHECK(zero_bytes(bytes(),N));
 puts("PASS ordinary producer refusal invalidates older receipt; normal file fallback remains authoritative (no fault triggered)");
 fresh();CHECK(!commit(0,N));CHECK(decommit(0,N)==bytes());memset(bytes(),0x66,N);
 native_refuse=1;map_result=IOS_SW_MAPFAIL;CHECK(!commit(0,N));
 CHECK(MD_CHURN_GET(held)==N&&!MD_CHURN_GET(retained_reuses)&&MD_CHURN_GET(retained_map_failures)==1);
 CHECK(bytes()[0]==0x66&&bytes()[N-1]==0x66);native_refuse=0;map_result=IOS_SW_BACKED;
 CHECK(decommit(0,N)==bytes());CHECK(!commit(0,N));CHECK(zero_bytes(bytes(),N));
 CHECK(MD_CHURN_GET(retained_reuses)==1&&MD_CHURN_GET(held)==N);
 puts("PASS actual commit-side anonymous producer refusal and failed optional file fallback preserve charge/results; only later successful zero replacement records reuse");
 for(unsigned invalid=0;invalid<3;invalid++){
  fresh();CHECK(!commit(0,N));CHECK(decommit(0,N)==bytes());
  if(invalid==0)++lease;else if(invalid==1)++view.ios_evidence_id;else {owner=2;view.ios_evidence_owner=2;}
  CHECK(!commit(0,N));CHECK(maps==1&&!MD_CHURN_GET(retained_reuses));owner=1;
 }
 puts("PASS owner/lease/view-generation changes cannot inherit a zero receipt or old commitment");
 fresh();CHECK(!commit(0,4u<<20));memset(bytes(),0x67,4u<<20);
 CHECK(decommit(P,MD_CHURN_MIN)==bytes()+P);CHECK(!commit(P,MD_CHURN_MIN));
 CHECK(!maps&&MD_CHURN_GET(held)==(4u<<20));
 for(size_t i=0;i<P;i++)CHECK(bytes()[i]==0x67);
 CHECK(zero_bytes(bytes()+P,MD_CHURN_MIN));CHECK(bytes()[P+MD_CHURN_MIN]==0x67);
 /* A genuinely successful partial file replacement refunds only removed pages. */
 CHECK(ios_swap_map(bytes()+P,MD_CHURN_MIN,3)==IOS_SW_BACKED);
 CHECK(MD_CHURN_GET(held)==(4u<<20)-MD_CHURN_MIN);
 CHECK(!md_churn_retained_zero(owner,lease,view.ios_evidence_id,reservation,4u<<20));
 puts("PASS host-aligned partial zero/recommit preserves live neighbors; native file replacement refunds exact charged pages");
 fresh();for(unsigned i=0;i<8;i++){
  /* Installed-era charged whole-view commitments remain authoritative. New
   * direct lane distribution is tested separately through the normal caller. */
  struct md_churn_view *v=md_churn_begin(owner,lease,view.ios_evidence_id,reservation+i*(4u<<20),4u<<20,++now,0);
  CHECK(v);md_churn_classes[v->class_index].young=64;uint64_t a,f;extern int madeira_private_commit_budget(uint64_t*,uint64_t*);CHECK(madeira_private_commit_budget(&a,&f));CHECK(md_churn_admit(v,a,f));
  for(size_t page=i*(4u<<20)/page_size;page<(i+1)*(4u<<20)/page_size;page++)guest[page]=3|VPROT_COMMITTED;
 }
 CHECK(MD_CHURN_GET(held)==MD_CHURN_CAP);CHECK(decommit(0,N)==bytes());CHECK(!commit(0,N));
 CHECK(MD_CHURN_GET(held)==MD_CHURN_CAP&&MD_CHURN_GET(peak)==MD_CHURN_CAP&&MD_CHURN_GET(bypasses)==8);
 CHECK(MD_CHURN_GET(retained_reuses)==1&&query_calls==9&&!maps);
 CHECK(!commit(40u<<20,N));CHECK(maps==1&&MD_CHURN_GET(cap_denied)==1&&MD_CHURN_GET(held)==MD_CHURN_CAP);
 puts("PASS retained reuse at full 32MiB cap is not new admission; new commitment still refused by cap and uses ordinary backing");
 for(unsigned pressure=0;pressure<3;pressure++){
  fresh();CHECK(!commit(0,N));CHECK(decommit(0,N)==bytes());
  if(pressure==0)native_available=2*native_floor+2*N-1;
  else if(pressure==1)budget_valid=0;
  else {native_available=2*native_floor+2*N-1;map_result=IOS_SW_MAPFAIL;}
  CHECK(!commit(0,N));CHECK(!MD_CHURN_GET(retained_reuses)&&maps==1&&query_calls==2);
  CHECK(MD_CHURN_GET(held)==(pressure==2?N:0));
  if(pressure!=1)CHECK(MD_CHURN_GET(retained_pressure_denied)==1);
  native_available=UINT64_C(1024)<<20;
 }
 puts("PASS same conservative headroom boundary and unknown sample reject reuse; failed optional native map retains actual commitment");
 fresh();CHECK(!commit(0,N));CHECK(decommit(0,N)==bytes());protection_result=-2;
 CHECK(commit(0,N)==-2);CHECK(query_calls==1&&!MD_CHURN_GET(retained_reuses)&&!maps);protection_result=0;
 CHECK(!commit(0,N));CHECK(MD_CHURN_GET(retained_reuses)==1);
 puts("PASS failed normal protection does not consume readiness, query a budget, map backing or fabricate commit success");
 fresh();CHECK(!commit(0,N));CHECK(decommit(0,N)==bytes());
 guest[0]=3|VPROT_COMMITTED;memset(bytes(),0x4c,P);CHECK(!commit(0,N));
 for(size_t i=0;i<P;i++)CHECK(bytes()[i]==0x4c);
 CHECK(MD_CHURN_GET(held)==N&&!maps&&MD_CHURN_GET(retained_bytes)==N-P);
 puts("PASS mixed recommit excludes the whole previously committed host page and preserves every sentinel byte");
 fresh();const size_t o=128u<<20;
 memset(bytes()+o-P,0x49,P);memset(bytes()+o+(4u<<20),0x6c,P);
 CHECK(!commit(o,4u<<20));CHECK(MD_CHURN_GET(stream_held)==(1u<<20)&&maps==1&&mapped_bytes==(3u<<20));
#ifdef __APPLE__
 CHECK(external_pager(bytes()+o)==0&&external_pager(bytes()+o+(1u<<20))==1);
 puts("PASS Darwin actual region metadata: newly selected interior prefix has no external pager; file-backed remainder remains external; no footprint attribution");
#endif
 CHECK(zero_bytes(bytes()+o,4u<<20));
 memset(bytes()+o,0x71,1u<<20);CHECK(decommit(o,1u<<20)==bytes()+o);memset(bytes()+o,0x82,1u<<20);
 CHECK(!commit(o,1u<<20)&&zero_bytes(bytes()+o,1u<<20)&&maps==1&&MD_CHURN_GET(stream_held)==(1u<<20));
 for(size_t i=0;i<P;i++)CHECK(bytes()[o-P+i]==0x49&&bytes()[o+(4u<<20)+i]==0x6c);
 CHECK(decommit(o,4u<<20)==bytes()+o);memset(bytes()+o,0x83,4u<<20);
 CHECK(!commit(o,4u<<20)&&zero_bytes(bytes()+o,4u<<20)&&MD_CHURN_GET(stream_held)==(1u<<20));
 CHECK(MD_CHURN_GET(retained_reuses)==2); /* full request retains its shorter charged prefix */
 puts("PASS actual owned mappings: interior stream prefix stays anonymous, untouched remainder takes real file backing; fresh recommit zeros and neighboring live sentinels preserved");
 fresh();native_refuse=1;map_result=IOS_SW_MAPFAIL;
 CHECK(!commit(o,N)&&!MD_CHURN_GET(held)&&!MD_CHURN_GET(active)&&MD_CHURN_GET(admission_map_failures)==1);
 /* The original guest commit succeeded; neither optional producer succeeded.
  * A later successful fresh producer must not reuse its old payload as zeros. */
 memset(bytes()+o,0x91,N);native_refuse=0;CHECK(decommit(o,N)==bytes()+o);memset(bytes()+o,0xa2,N);
 map_result=IOS_SW_BACKED;CHECK(!commit(o,N));CHECK(zero_bytes(bytes()+o,N));CHECK(MD_CHURN_GET(stream_held)==(1u<<20));
 puts("PASS fresh admission zero producer precedes charge: refusal plus optional file failure leaves no charged/tracked receipt; later retry establishes real zeros");
 finish();return 0;
#endif
}
'''
provider='''#include <stdint.h>
extern uint64_t native_available,native_floor,query_calls;extern int budget_valid;
int madeira_private_commit_budget(uint64_t*a,uint64_t*f){++query_calls;*a=native_available;*f=native_floor;return budget_valid;}
'''
with tempfile.TemporaryDirectory(prefix='madeira-retained-zero-') as tmp:
    p=Path(tmp);(p/'provider.c').write_text(provider)
    for label in ('baseline','candidate'):
        prefix=common
        body=base_commit.read_text() if label=='baseline' else function('static int __attribute__((noinline)) ios_churn_recommit_zero(')+function('static int __attribute__((noinline)) ios_churn_interior_commit(')+function('static void ios_swap_commit(')
        if label=='baseline':prefix=prefix.replace('#include "cs2_churn_backing.h"','#include "'+str(base_header)+'"')
        code=prefix+darwin+body+ns['mixed']+ns['caller']+(function('static void *__attribute__((noinline)) ios_churn_decommit_zero(') if label!='baseline' else '')+setup+witness
        path=p/(label+'.c');path.write_text(code.replace('host_page_size','fixture_host_page_size'))
        for sanitized in (False,True):
            cc=os.getenv('CC','cc');binary=p/(label+('-san' if sanitized else ''))
            cmd=[cc,'-std=c11','-O1' if sanitized else '-O2','-g','-Wall','-Wextra','-Werror','-Wno-unused-function','-Wno-unused-variable','-I'+str(root/'build/ntdll-unix')]
            if label=='baseline':cmd+=['-DBASELINE=1']
            if sanitized:cmd+=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
            subprocess.run(cmd+optional_private_link()+[str(path),str(p/'provider.c'),'-o',str(binary)],check=True)
            subprocess.run([str(binary)],check=True,timeout=30)
            print('PASS',label,'ASan/UBSan' if sanitized else 'normal','owned writable mmap fixture',flush=True)
# Integration checks supplement real executed producer/caller tests above.
decommit=function('static NTSTATUS decommit_pages_evidence_impl(')
assert decommit.index('md_churn_zero_invalidate(')<decommit.index('md_churn_private_rearm_range(')<decommit.index('ios_churn_decommit_zero(')<decommit.index('set_page_vprot_bits( base, size, 0, VPROT_COMMITTED )')
helper=function('static void *__attribute__((noinline)) ios_churn_decommit_zero(')
recommit=function('static int __attribute__((noinline)) ios_churn_recommit_zero(')
assert recommit.index('md_churn_reuse_zero(')<recommit.index('anon_mmap_fixed(')<recommit.index('md_churn_zero_reused(')
assert helper.index('anon_mmap_fixed(')<helper.index('result == base')<helper.index('md_churn_zero_replaced(')
assert ns['caller'].index('set_protection(')<ns['caller'].index('ios_swap_fresh_apply(')
print('PASS actual decommit/commit integration: pre-operation invalidation, success-only identity-bound zero receipt and pre-mutation freshness plan; no guest payload read in new policy')
