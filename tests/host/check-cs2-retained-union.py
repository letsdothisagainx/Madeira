#!/usr/bin/env python3
"""Actual fresh-plan/commit/anonymous producer with adjacent charged lifetimes.
Owned RW mappings and real sparse-file fallback; metadata/TLS/budget adapters
come from the retained-zero harness. No protected access or fault experiment.
"""
from private_receipt_link import optional_private_link
from pathlib import Path
import hashlib,os,subprocess,tempfile
root=Path(__file__).resolve().parents[2]
base=root/'tests/host/check-cs2-retained-recommit.py'
n={'__file__':str(base)}
exec(compile(base.read_text().split("with tempfile.TemporaryDirectory(prefix='madeira-retained-zero-')")[0],str(base),'exec'),n)
frozen=root/'tests/fixtures/cs2-retained-union-9435b860.h'
assert hashlib.sha256(frozen.read_bytes()).hexdigest()=='16485cbd109757aed99d0d4be793d10b579c97e9f752034a5ad58b09b0c51262'
common=n['common']+n['function']('static int __attribute__((noinline)) ios_churn_recommit_zero(')+'\n#ifdef MD_CHURN_BULK_MIN\n'+n['function']('static int __attribute__((noinline)) ios_churn_interior_commit(')+'\n#endif\n'+n['function']('static void ios_swap_commit(')+n['ns']['mixed']+n['ns']['caller']+n['function']('static void *__attribute__((noinline)) ios_churn_decommit_zero(')+n['setup']
# Unlike metadata-only callers, real mmap must receive the production native
# protection translation, not the guest COMMITTED bit in an adapter value.
common=common.replace('static int get_unix_prot(unsigned p){last_flags=p;return p;}',
                      'typedef unsigned char BYTE;\n'+n['function']('static int get_unix_prot('))
# Mach declares a host_page_size() function. Wine's shim handles that name in
# production; rename only the extracted harness variable before including Mach.
common=common.replace('host_page_size','fixture_host_page_size')
witness=r'''
#ifdef __APPLE__
#include <mach/mach.h>
#include <mach/mach_vm.h>
static int external(void *base){
 mach_vm_address_t a=(uintptr_t)base;mach_vm_size_t size=0;natural_t depth=0;
 for(unsigned tries=0;tries<16;tries++){
  vm_region_submap_info_data_64_t info;mach_msg_type_number_t count=VM_REGION_SUBMAP_INFO_COUNT_64;
  assert(mach_vm_region_recurse(mach_task_self(),&a,&size,&depth,(vm_region_recurse_info_t)&info,&count)==KERN_SUCCESS);
  if(info.is_submap){++depth;continue;}
  assert(a<=(uintptr_t)base&&size>(uintptr_t)base-a);return info.external_pager;
 }
 assert(0);return -1;
}
#endif
#define O (16u<<20)
#define M (1u<<20)
static int pair(void){CHECK(!commit(O,M));CHECK(!commit(O+M,M));CHECK(!maps&&MD_CHURN_GET(held)==2*M);return 0;}
int main(void){
 init_native();fresh();CHECK(!pair());
 memset(bytes()+O,0x91,2*M);memset(bytes()+O-P,0x5a,P);memset(bytes()+O+2*M,0xa5,P);
 CHECK(decommit(O,2*M)==bytes()+O);memset(bytes()+O,0x77,2*M);
 CHECK(!commit(O,2*M));CHECK(zero_bytes(bytes()+O,2*M));
 for(unsigned i=0;i<P;i++){CHECK(bytes()[O-P+i]==0x5a);CHECK(bytes()[O+2*M+i]==0xa5);}
#ifdef FROZEN_UNION
 CHECK(maps==1&&!MD_CHURN_GET(held)&&!MD_CHURN_GET(retained_reuses));
#ifdef __APPLE__
 CHECK(external(bytes()+O)==1);
#endif
 puts("BASELINE9435 actual caller: two adjacent charged 1MiB records, combined fresh-zero decommit/recommit => unnecessary 2MiB MAP_SHARED file transition; zero contents/neighbors preserved");
 finish();return 0;
#else
 CHECK(!maps&&query_calls==3&&MD_CHURN_GET(held)==2*M&&MD_CHURN_GET(peak)==2*M);
 CHECK(MD_CHURN_GET(retained_union_reuses)==1&&MD_CHURN_GET(retained_union_bytes)==2*M);
 CHECK(md_churn_charged_range(reservation+O,2*M,view.ios_evidence_id));
 CHECK(!md_churn_retained_zero(owner,lease,view.ios_evidence_id,reservation+O,2*M));
#ifdef __APPLE__
 CHECK(external(bytes()+O)==0);
 puts("PASS Darwin actual mapping query: combined recommit remains anonymous; baseline establishes an external file pager; no physical saving or phone performance inferred");
#endif
 puts("PASS actual plan/caller/producer: complete same-lifetime union re-establishes zeros, consumes both receipts once, preserves charge/neighbors and avoids file pager installation");
 for(unsigned cycle=0;cycle<32;cycle++){
  memset(bytes()+O,0xc0+cycle,2*M);CHECK(decommit(O,2*M)==bytes()+O);CHECK(!commit(O,2*M));CHECK(zero_bytes(bytes()+O,2*M));
 }
 CHECK(!maps&&MD_CHURN_GET(retained_union_reuses)==33&&MD_CHURN_GET(held)==2*M);
 puts("PASS 32 normal union cycles: exact data, single-use receipts, no file remap, no additional anonymous admission");
 fresh();CHECK(!pair());CHECK(decommit(O,2*M)==bytes()+O);protection_result=-2;
 CHECK(commit(O,2*M)==-2&&query_calls==2&&!maps&&!MD_CHURN_GET(retained_reuses));protection_result=0;
 CHECK(!commit(O,2*M)&&MD_CHURN_GET(retained_union_reuses)==1);
 for(unsigned invalid=0;invalid<5;invalid++){
  fresh();CHECK(!pair());CHECK(decommit(O,2*M)==bytes()+O);
  if(invalid==0)md_churn_views[1].lease++;
  if(invalid==1)md_churn_views[1].owner++;
  if(invalid==2)md_churn_views[1].generation++;
  if(invalid==3)md_churn_views[1].zero_ready[0]&=~UINT64_C(1);
  if(invalid==4){md_churn_views[1].pages[0]&=~UINT64_C(1);__atomic_sub_fetch(&md_churn_stats.held,P,__ATOMIC_RELAXED);}
  CHECK(!md_churn_retained_zero(owner,lease,view.ios_evidence_id,reservation+O,2*M));
  CHECK(!commit(O,2*M));CHECK(maps==1&&!MD_CHURN_GET(retained_union_reuses)&&!MD_CHURN_GET(held));
 }
 puts("PASS incomplete readiness/live coverage and foreign owner/lease/generation cannot authorize union; failed normal protection has no backing/budget side effect");
 fresh();CHECK(!pair());CHECK(decommit(O,2*M)==bytes()+O);
 md_churn_views[2]=md_churn_views[0];
 CHECK(!md_churn_retained_zero(owner,lease,view.ios_evidence_id,reservation+O,2*M));
 CHECK(!md_churn_charged_range(reservation+O,2*M,view.ios_evidence_id));memset(&md_churn_views[2],0,sizeof(md_churn_views[2]));
 CHECK(!md_churn_retained_zero(owner,lease,view.ios_evidence_id,UINTPTR_MAX-P,2*M));
 CHECK(!md_churn_charged_range(reservation+O,MD_CHURN_CAP+P,view.ios_evidence_id));
 CHECK(!md_churn_charged_range(UINTPTR_MAX-1,2,view.ios_evidence_id));
 CHECK(!commit(O,2*M)&&MD_CHURN_GET(retained_union_reuses)==1);
 puts("PASS duplicate live ownership, overflow and bounded-coverage exhaustion fail closed without consuming valid receipts");
 fresh();CHECK(!pair());CHECK(decommit(O,2*M)==bytes()+O);memset(bytes()+O,0x67,2*M);
 native_refuse=1;map_result=IOS_SW_MAPFAIL;CHECK(!commit(O,2*M));CHECK(!MD_CHURN_GET(retained_reuses)&&MD_CHURN_GET(held)==2*M&&MD_CHURN_GET(retained_map_failures)==1);
 CHECK(bytes()[O]==0x67&&bytes()[O+2*M-1]==0x67);native_refuse=0;map_result=IOS_SW_BACKED;
 CHECK(decommit(O,2*M)==bytes()+O);CHECK(!commit(O,2*M)&&zero_bytes(bytes()+O,2*M));
 puts("PASS actual native-producer refusal plus optional file failure retains charge, status and contents; a later successful zero producer permits retry");
 for(unsigned invalid=0;invalid<2;invalid++){
  fresh();CHECK(!pair());CHECK(decommit(O,2*M)==bytes()+O);
  if(invalid)budget_valid=0;else native_available=2*native_floor+4*M-1;
  CHECK(!commit(O,2*M)&&maps==1&&!MD_CHURN_GET(retained_union_reuses)&&!MD_CHURN_GET(held));
 }
 fresh();CHECK(!pair());CHECK(decommit(O,2*M)==bytes()+O);memset(bytes()+O,0x39,P);guest[O/page_size]=3|VPROT_COMMITTED;
 CHECK(!commit(O,2*M));for(unsigned i=0;i<P;i++)CHECK(bytes()[O+i]==0x39);
 CHECK(zero_bytes(bytes()+O+P,2*M-P)&&!maps&&MD_CHURN_GET(held)==2*M&&MD_CHURN_GET(retained_union_reuses)==1);
 CHECK(ios_swap_map(bytes()+O+M-P,2*P,3)==IOS_SW_BACKED);
 CHECK(MD_CHURN_GET(held)==2*M-2*P&&!md_churn_charged_range(reservation+O,2*M,view.ios_evidence_id));
 puts("PASS fresh conservative pressure gate, mixed pre-existing host page preservation, partial successful replacement and exact refund across record boundary");
 fresh();CHECK(!commit(0,2*M));CHECK(!commit(2*M,2*M));
 /* Existing charged commitments from the installed whole-view policy remain
  * valid across the new direct-admission distribution. Seed their production
  * learning/admission functions; new-lane cap is exercised in its own caller replay. */
 for(unsigned i=1;i<8;i++){
  struct md_churn_view *v=md_churn_begin(owner,lease,view.ios_evidence_id,reservation+i*4*M,4*M,++now,0);
  CHECK(v);md_churn_classes[v->class_index].young=64;CHECK(md_churn_admit(v,native_available,native_floor));
  for(size_t page=i*4*M/page_size;page<(i+1)*4*M/page_size;page++)guest[page]=3|VPROT_COMMITTED;
 }
 CHECK(MD_CHURN_GET(held)==MD_CHURN_CAP);CHECK(decommit(0,4*M)==bytes());CHECK(!commit(0,4*M));
 CHECK(!maps&&MD_CHURN_GET(retained_union_reuses)==1&&MD_CHURN_GET(held)==MD_CHURN_CAP&&MD_CHURN_GET(peak)==MD_CHURN_CAP);
 CHECK(!commit(40*M,M)&&maps==1&&MD_CHURN_GET(cap_denied)==1&&MD_CHURN_GET(held)==MD_CHURN_CAP);
 puts("PASS full 32MiB aggregate cap unchanged: combined reuse retains existing charge; fresh capacity still takes normal file path");
 finish();return 0;
#endif
}
'''
with tempfile.TemporaryDirectory(prefix='madeira-retained-union-') as tmp:
 p=Path(tmp);(p/'provider.c').write_text(n['provider'])
 for label in ('baseline','candidate'):
  code=common+witness
  if label=='baseline':
   code=code.replace('#include "cs2_churn_backing.h"','#include "'+str(frozen)+'"')
   code=code.replace(n['function']('static void ios_swap_commit(').replace('host_page_size','fixture_host_page_size'),(root/'tests/fixtures/cs2-allowance-cd40f520.c').read_text().replace('host_page_size','fixture_host_page_size'))
  src=p/(label+'.c');src.write_text(code)
  for san in (False,True):
   binary=p/(label+('-san' if san else ''));cmd=[os.getenv('CC','cc'),*optional_private_link(),'-std=c11','-g','-O1' if san else '-O2','-Wall','-Wextra','-Werror','-Wno-unused-function','-Wno-unused-variable','-I'+str(root/'build/ntdll-unix')]
   if label=='baseline':cmd+=['-DFROZEN_UNION=1']
   if san:cmd+=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
   subprocess.run(cmd+[str(src),str(p/'provider.c'),'-o',str(binary)],check=True)
   subprocess.run([str(binary)],check=True,timeout=40)
   print('PASS',label,'ASan/UBSan' if san else 'normal','production-extracted union recommit',flush=True)
