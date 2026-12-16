#!/usr/bin/env python3
"""Actual shared native CPU/GPU receipts; task headroom is explicitly modeled.
CPU ledger writes are serialized as production virtual_mutex writes. Graphics
uses the actual concurrent admission/condition/event code. No pages are probed.
"""
from pathlib import Path
import sys
r=Path(__file__).resolve().parents[2];src=r/'tests/host/check-dxmt-resource-budget.py';n={'__file__':str(src)}
old=sys.argv;sys.argv=[str(src)]
try:exec(compile(src.read_text().split('abi=')[0],str(src),'exec'),n)
finally:sys.argv=old
n['code']=n['code'][:n['code'].index('int main()')]+r'''
static md_private_commit_range cpu(uintptr_t base,uint64_t bytes,uint64_t gen=1){return {(uintptr_t)caller,base,1,gen,bytes,0};}
static void drop(md_private_commit_range r){madeira_private_commit_retire(r.token,r.owner,r.lease,r.generation,r.base,r.bytes);}
static bool reserve(md_private_commit_range *r,unsigned n){errno=EDOM;int ok=madeira_private_commit_acquire(r,n,md_private_commit_debt());assert(errno==EDOM);return ok;}
int main(){
 sample(835*MiB);std::vector<md_private_commit_range> retained;
 for(unsigned batch=0;batch<2;batch++){
  md_private_commit_range rows[40];unsigned count=batch?20:40;
  for(unsigned i=0;i<count;i++)rows[i]=cpu(0x100000000ull+(batch*40+i)*4*MiB,4*MiB);
  assert(reserve(rows,count));madeira_private_commit_finish(rows,count,1);
  for(unsigned i=0;i<count;i++)retained.push_back(rows[i]);
 }
 assert(md_private_commit_debt()==240*MiB);
 for(uint64_t headroom:{835,768,695,683}){
  sample(headroom*MiB);auto r=cpu(0x200000000ull+headroom*4*MiB,4*MiB,headroom);
  assert(reserve(&r,1));assert(md_private_commit_debt()==244*MiB);
  madeira_private_commit_finish(&r,1,0);assert(md_private_commit_debt()==240*MiB);
 }
 // Real production GPU handoff state remains reserved until its genuine
 // completion adapter advances; CPU admission never waits for that producer.
 sample(683*MiB);auto fenced=acquire(64*MiB);assert(fenced.ptr);
 assert(handoff(fenced.ptr,0x51,UINT64_MAX).ret==1);
 assert(handoff(fenced.ptr,0x51,10).ret==1);
 auto delayed=cpu(0x700000000ull,4*MiB);assert(!reserve(&delayed,1));
 events[0].value=10;auto poll=acquire(1);assert(poll.ptr&&release(poll.ptr));
 assert(md_resource_growth_held==0&&reserve(&delayed,1));madeira_private_commit_finish(&delayed,1,0);
 assert(md_private_commit_debt()==240*MiB);
 auto snapshot=dxmt::resourceGrowthBudgetSnapshot();assert(snapshot.valid&&snapshot.available==443*MiB&&snapshot.pending==0&&snapshot.floor==192*MiB);
 // All anonymous bytes may be touched arbitrarily late. Never use residency
 // to refund a receipt; take the worst-case future touch before GPU admission.
 sample(683*MiB);auto g=acquire(64*MiB);assert(g.ptr&&md_resource_growth_held==64*MiB);
 assert(available-md_private_commit_debt()-md_resource_growth_held>=192*MiB);
 sample(443*MiB);assert(available-md_resource_growth_held>=192*MiB);
 auto denied=acquire(16*MiB,1);assert(denied.ret==3&&detail(denied,3)==5&&!denied.ptr);
 assert(release(g.ptr));sample(683*MiB);
 auto huge=acquire(252*MiB);assert(huge.ret==3&&detail(huge,3)==5&&!md_resource_growth_held);
 g=acquire(100*MiB);assert(g.ptr);
 auto r=cpu(0x300000000ull,4*MiB);assert(!reserve(&r,1)&&!r.token);assert(release(g.ptr));
 auto begin=std::chrono::steady_clock::now();pthread_mutex_lock(&md_resource_growth_mutex);
 assert(!reserve(&r,1));pthread_mutex_unlock(&md_resource_growth_mutex);
 assert(std::chrono::steady_clock::now()-begin<std::chrono::milliseconds(100));
 assert(reserve(&r,1));madeira_private_commit_finish(&r,1,1);uint64_t token=r.token;
 madeira_private_commit_retire(token,r.owner,r.lease+1,r.generation,r.base,r.bytes);assert(md_private_commit_debt()==244*MiB);
 madeira_private_commit_retire(token,r.owner,r.lease,r.generation,r.base,16384);assert(md_private_commit_debt()==244*MiB-16384);
 madeira_private_commit_retire(token,r.owner,r.lease,r.generation,r.base,16384);assert(md_private_commit_debt()==244*MiB-16384);
 drop(r);assert(md_private_commit_debt()==240*MiB);
 auto successor=cpu(r.base,4*MiB,2);assert(reserve(&successor,1));madeira_private_commit_finish(&successor,1,1);
 drop(r);assert(md_private_commit_debt()==244*MiB);drop(successor);
 for(auto old:retained){drop(old);}
 assert(!md_private_commit_debt());retained.clear();
 r=cpu(0x300000000ull,4*MiB);assert(reserve(&r,1));
 madeira_private_commit_native_removed(r.base,r.bytes);assert(!md_private_commit_debt());
 madeira_private_commit_finish(&r,1,1);assert(!md_private_commit_debt());
 // Token slots recycle; stale tokens, foreign generations and duplicate
 // native retirements cannot refund a new lifetime at the same address.
 for(unsigned generation=0;generation<700;generation++){
  r=cpu(0x300000000ull,4*MiB,generation+1);assert(reserve(&r,1));madeira_private_commit_finish(&r,1,1);
  assert(md_private_commit_debt()==4*MiB);drop(r);drop(r);assert(!md_private_commit_debt());
 }
 r=cpu(0x300000001ull,4*MiB);assert(!reserve(&r,1));r=cpu(0x300000000ull,4*MiB);r.lease=2;assert(!reserve(&r,1));
 r=cpu(0x300000000ull,4*MiB);fail_query=true;assert(!reserve(&r,1));fail_query=false;
 assert(!madeira_private_commit_acquire(&r,1,1));assert(!md_private_commit_debt());
 sample(2048*MiB);
 for(unsigned i=0;i<512;i++){r=cpu(0x400000000ull+i*MiB,256*1024,i+1);assert(reserve(&r,1));madeira_private_commit_finish(&r,1,1);retained.push_back(r);}
 r=cpu(0x600000000ull,256*1024);assert(!reserve(&r,1)&&!r.token);
 for(auto old:retained){drop(old);}
 retained.clear();assert(!md_private_commit_debt());
 // VM serializes CPU metadata. Independent GPU creators contend on the actual
 // common mutex while CPU acquires try-lock and rolls back normally on busy.
 std::vector<std::thread> workers;std::atomic<bool> go{false};
 for(unsigned i=0;i<4;i++)workers.emplace_back([&]{while(!go.load())std::this_thread::yield();for(unsigned k=0;k<200;k++){auto a=acquire(MiB);assert(a.ptr);assert(release(a.ptr));}});
 go=true;
 for(unsigned i=0;i<400;i++){r=cpu(0x300000000ull,4*MiB,1000+i);if(reserve(&r,1)){madeira_private_commit_finish(&r,1,1);assert(md_private_commit_debt()==4*MiB);drop(r);}}
 for(auto&t:workers){t.join();}
 assert(!md_private_commit_debt()&&!md_resource_growth_held);
 puts("PASS actual CPU/GPU producer: 835/768/695/683MiB, delayed full touching, graphics reservations, nonblocking contention, bounded metadata, transaction rollback, partial/duplicate/stale retirement, 700 address lifetimes, concurrent creators; measured headroom modeled, not physical memory saving");
}
'''
# Reuse only the existing explicit Mach/task-info adapters and compile driver;
# the native producer, CPU ledger, GPU admission and lifetime code are unchanged.
driver=src.read_text()[src.read_text().index('abi='):].replace("'-Werror','-pthread'","'-Werror','-Wno-unused-function','-Wno-unused-variable','-pthread'")
exec(compile(driver,str(src),'exec'),n)
