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
n['code']=n['code'][:n['code'].index('int main()')]
# This one-shot query adapter models a CPU materialization completing AFTER the
# graphics controller drained ready debt but BEFORE that stale OS query returns.
# It is absent from the production producer and never changes its lock ordering.
n['code']=n['code'].replace('#include <atomic>', '#include <atomic>\n#include <sys/mman.h>\n#include <unistd.h>')
n['code']=n['code'].replace('static std::atomic<bool> fail_query{false};',
 'static std::atomic<bool> fail_query{false};static void (*query_completed_hook)()=nullptr;')
n['code']=n['code'].replace('errno=42;return available.load();',
 'errno=42;auto snapshot=available.load();if(query_completed_hook){auto h=query_completed_hook;query_completed_hook=nullptr;h();}return snapshot;')
# Exercise the same op41 -> PE permit -> op45 -> native evidence route as
# the texture producer. Only the final metadata collector is a fixture.
n['code']=n['code'].replace('if(args->op==40) md_memory_pressure_query(args);',
 'if(args->op==44 || args->op==45) md_resource_evidence(args); else if(args->op==40) md_memory_pressure_query(args);')
# Freeze the prior native implementation by removing only the new bounded
# verified-ready resample. All admission math, locking, identity and failure
# behavior are the actual production function, not a parallel budget model.
native=(r/'build/dxmt-ios/memory_pressure_native.h').read_text()
frozen=n['function'](native,'static void __attribute__((noinline,unused)) md_resource_growth_acquire(')
begin=frozen.index('  /* A CPU producer can finish materialization')
end=frozen.index('  /* Private debt covers only',begin)
frozen=frozen[:begin]+frozen[end:]
frozen=frozen.replace(', private_resample=0','').replace('md_resource_growth_acquire(','frozen_resource_growth_acquire(',1)
n['code']+=frozen
n['code']+=r'''
static uint64_t metadata[20];
extern "C" uint64_t madeira_evidence_resource(unsigned op,uint64_t id,uint64_t start,const uint64_t *words,uint64_t *stamp){
 if(op==44){*stamp=42;return 7;}
 assert(op==45&&id==7&&start==42);memcpy(metadata,words,sizeof(metadata));return id;
}
static void record_refusal(const dxmt::ResourceGrowthPermit &p,uint64_t debt,uint64_t raw,uint64_t held,uint64_t reason) {
 assert(p.denied()&&p.nativeStatus()==3);
 dxmt::ResourceRequestEvidence record;
 record.stage(2);record.budget(p,0);
 const int32_t oom=int32_t(0x8007000eu);
 assert(record.result(oom)==oom);
 assert(metadata[0]==2&&metadata[9]==p.requestedBytes()&&metadata[11]==raw&&metadata[13]==held);
 assert(metadata[14]==192*MiB&&metadata[15]==((UINT64_C(3)<<32)|reason));
 assert(uint32_t(metadata[16])==uint32_t(oom)&&(metadata[16]>>32)==debt+1);
}
static md_private_commit_range cpu(uintptr_t base,uint64_t bytes,uint64_t gen=1){return {(uintptr_t)caller,base,1,gen,bytes,0};}
static void drop(md_private_commit_range r){madeira_private_commit_retire(r.token,r.owner,r.lease,r.generation,r.base,r.bytes);}
static bool reserve(md_private_commit_range *r,unsigned n){errno=EDOM;int ok=madeira_private_commit_acquire(r,n,madeira_private_commit_reserved());assert(errno==EDOM);return ok;}
static md_private_commit_range completing;
static void completed_after_charge(){
 madeira_private_commit_materialized(completing.token,completing.owner,completing.lease,completing.generation,completing.base,completing.bytes);
}
static md_private_commit_range completing_again;
static unsigned completion_query_hooks;
static void second_completed_after_charge(){
 ++completion_query_hooks;
 madeira_private_commit_materialized(completing_again.token,completing_again.owner,completing_again.lease,completing_again.generation,completing_again.base,completing_again.bytes);
}
static void first_completed_after_charge(){
 ++completion_query_hooks;completed_after_charge();query_completed_hook=second_completed_after_charge;
}
static void completed_during_query(){
 madeira_private_commit_materialized(completing.token,completing.owner,completing.lease,completing.generation,completing.base,completing.bytes);
 sample(296*MiB);
}
static void materialized(md_private_commit_range r){
 madeira_private_commit_materialized(r.token,r.owner,r.lease,r.generation,r.base,r.bytes);
}
static void rearm(md_private_commit_range r){
 madeira_private_commit_rearm(r.token,r.owner,r.lease,r.generation,r.base,r.bytes);
}
static void settle(){uint64_t h=0,f=0;assert(madeira_private_commit_budget(&h,&f));assert(f==192*MiB);}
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
 // Without the materialization handshake, all bytes may be touched arbitrarily
 // late. Protect that worst-case future growth before GPU admission.
 sample(683*MiB);auto g=acquire(64*MiB);assert(g.ptr&&md_resource_growth_held==64*MiB);
 assert(available-md_private_commit_debt()-md_resource_growth_held>=192*MiB);
 sample(443*MiB);assert(available-md_resource_growth_held>=192*MiB);
 auto denied=acquire(16*MiB,1);assert(denied.ret==3&&detail(denied,3)==5&&!denied.ptr);
 dxmt::ResourceGrowthPermit refusal(0);
 refusal=dxmt::ResourceGrowthPermit(16*MiB,true);
 assert(release(g.ptr));sample(683*MiB);
 // Emitting after availability and graphics credits change must preserve the
 // actual refusal's input values, even after a move into the final permit.
 record_refusal(refusal,240*MiB,443*MiB,64*MiB,5);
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
 auto short_lived=cpu(0x500000000ull,4*MiB);
 assert(reserve(&short_lived,1));madeira_private_commit_finish(&short_lived,1,1);
 sample(193*MiB);refusal=dxmt::ResourceGrowthPermit(1,true);
 drop(short_lived);assert(!md_private_commit_debt());
 record_refusal(refusal,4*MiB,193*MiB,0,5);
 sample(192*MiB);refusal=dxmt::ResourceGrowthPermit(1,true);
 record_refusal(refusal,0,192*MiB,0,1);
 sample(683*MiB);
 puts("PASS final op41 refusal through PE permit and op45, exact debt, measured zero, held credits and HRESULT preserved");
 r=cpu(0x300000000ull,4*MiB);assert(reserve(&r,1));
 madeira_private_commit_native_removed(r.base,r.bytes);assert(!md_private_commit_debt());
 madeira_private_commit_finish(&r,1,1);assert(!md_private_commit_debt());
 // A genuine owned anonymous mapping is populated with one zero byte per
 // host-page-sized unit. The native producer receives only its copied identity.
 // This tests actual writes/zero preservation separately from modeled OS H.
 void *allocation=mmap(nullptr,4*MiB+16384,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);
 assert(allocation!=MAP_FAILED);uintptr_t aligned=((uintptr_t)allocation+16383)&~uintptr_t(16383);
 r=cpu(aligned,4*MiB,733);sample(700*MiB);assert(reserve(&r,1));
 materialized(r);assert(md_private_commit_debt()==4*MiB); // pending acknowledgements rejected
 madeira_private_commit_finish(&r,1,1);
 auto wrong=r;wrong.lease++;materialized(wrong);assert(!md_private_commit_ready);
 for(unsigned p=0;p<r.bytes;p+=16384)*reinterpret_cast<volatile unsigned char*>(r.base+p)=0;
 std::atomic_thread_fence(std::memory_order_seq_cst);
 sample(696*MiB);materialized(r);materialized(r);assert(madeira_private_commit_reserved()==4*MiB);
 assert(md_private_commit_debt()==4*MiB&&md_private_commit_ready==4*MiB);
 settle();assert(!md_private_commit_debt()&&!md_private_commit_ready&&madeira_private_commit_reserved()==4*MiB);
 for(unsigned p=0;p<r.bytes;p++)assert(!reinterpret_cast<unsigned char*>(r.base)[p]);
 // Fully charged CPU pages must not be charged again against later graphics
 // admission. The unchanged floor still rejects any actual physical shortfall.
 sample(192*MiB+65536);auto exact_cpu=acquire(65536);assert(exact_cpu.ptr&&release(exact_cpu.ptr));
 assert(acquire(65537).ret==3);
 sample(700*MiB);rearm(wrong);assert(!md_private_commit_debt());
 rearm(r);rearm(r);assert(md_private_commit_debt()==4*MiB);settle();assert(md_private_commit_debt()==4*MiB);
 // A failed reset/remap is conservative: rearming alone is never evidence of
 // materialization, and another identity cannot settle that reservation.
 materialized(wrong);settle();assert(md_private_commit_debt()==4*MiB);
 materialized(r);rearm(r); // rearm before a queued prior transfer is drained
 assert(md_private_commit_debt()==8*MiB);settle();assert(md_private_commit_debt()==4*MiB);
 materialized(r);drop(r);assert(!madeira_private_commit_reserved()&&md_private_commit_debt()==4*MiB);
 settle();assert(!md_private_commit_debt());assert(!munmap(allocation,4*MiB+16384));
 // Ready debt cannot be deducted from a stale headroom query. The first
 // admission retains it; the next query transfers it BEFORE measuring again.
 sample(700*MiB);completing=cpu(0x900000000ull,4*MiB,735);assert(reserve(&completing,1));
 madeira_private_commit_finish(&completing,1,1);sample(300*MiB);query_completed_hook=completed_during_query;
 auto stale=acquire(104*MiB);assert(stale.ptr&&md_private_commit_debt()==4*MiB&&release(stale.ptr));
 assert(!query_completed_hook&&available==296*MiB);
 auto fresh=acquire(104*MiB);assert(fresh.ptr&&!md_private_commit_debt()&&release(fresh.ptr));
 assert(acquire(104*MiB+1).ret==3);drop(completing);assert(!madeira_private_commit_reserved());sample(683*MiB);
 // The frozen pre-resample producer spuriously refuses when the OS query
 // ALREADY reflects dirty CPU backing, but its verified completion is queued
 // during the query. The candidate remeasures once and admits the same bytes.
 for(unsigned baseline=0;baseline<2;baseline++) {
  sample(700*MiB);completing=cpu(0xc00000000ull,4*MiB,738+baseline);assert(reserve(&completing,1));
  madeira_private_commit_finish(&completing,1,1);sample(296*MiB);query_completed_hook=completed_after_charge;
  unsigned before=queries;madeira_ctl_args result={41,0,104*MiB,0,{0}};
  if(!baseline)frozen_resource_growth_acquire(&result);else md_resource_growth_acquire(&result);
  if(!baseline)assert(result.ret==3&&detail(result,3)==5&&queries==before+1);
  else assert(result.ptr&&queries==before+2&&release(result.ptr));
  assert(!query_completed_hook);drop(completing);settle();assert(!md_private_commit_debt());
 }
 // No verified completion means no resample. Persistently unavailable budget
 // remains a truthful refusal instead of a generic sleep/poll loop.
 sample(700*MiB);completing=cpu(0xc00000000ull,4*MiB,740);assert(reserve(&completing,1));
 madeira_private_commit_finish(&completing,1,1);sample(296*MiB);
 unsigned without_ready=queries;auto still_pending=acquire(104*MiB);
 assert(still_pending.ret==3&&detail(still_pending,3)==5&&queries==without_ready+1);
 drop(completing);assert(!md_private_commit_debt());
 // A second acknowledgement arriving in the retry cannot create another
 // unrestricted pass. It remains conservatively reserved for the next API.
 sample(700*MiB);completing=cpu(0xc00000000ull,4*MiB,741);completing_again=cpu(0xc01000000ull,4*MiB,742);
 assert(reserve(&completing,1));madeira_private_commit_finish(&completing,1,1);
 assert(reserve(&completing_again,1));madeira_private_commit_finish(&completing_again,1,1);
 sample(296*MiB);completion_query_hooks=0;query_completed_hook=first_completed_after_charge;
 unsigned limited_before=queries;auto limited=acquire(104*MiB);
 assert(limited.ret==3&&detail(limited,3)==5&&completion_query_hooks==2&&queries==limited_before+2);
 assert(md_private_commit_ready==4*MiB);auto next_api=acquire(104*MiB);assert(next_api.ptr&&release(next_api.ptr));
 drop(completing);drop(completing_again);assert(!madeira_private_commit_reserved()&&!md_private_commit_debt());sample(683*MiB);
 puts("PASS frozen native budget refused post-charge completion race; candidate remeasures once and admits without changing floor/deadline; no-ready and repeated-ready cases remain bounded");
 // Retiring a materialized range before ready credit is drained cannot
 // transfer identity to a successor at the same address, even with stale calls.
 sample(700*MiB);auto old_materialized=cpu(0xb00000000ull,4*MiB,736);
 assert(reserve(&old_materialized,1));madeira_private_commit_finish(&old_materialized,1,1);
 materialized(old_materialized);drop(old_materialized);
 assert(!madeira_private_commit_reserved()&&md_private_commit_debt()==4*MiB);
 auto new_materialized=cpu(old_materialized.base,4*MiB,737);assert(reserve(&new_materialized,1));
 madeira_private_commit_finish(&new_materialized,1,1);materialized(old_materialized);rearm(old_materialized);
 assert(madeira_private_commit_reserved()==4*MiB&&md_private_commit_debt()==4*MiB);
 drop(new_materialized);assert(!madeira_private_commit_reserved()&&!md_private_commit_debt());
 // Concurrent materialization/reset producers are serialized by the VM gate;
 // readers never inspect their rows, and observe conservative atomic debt.
 std::atomic<bool> finish_readers{false};std::thread reader([&]{
  while(!finish_readers.load()){auto a=acquire(MiB);assert(a.ptr);assert(release(a.ptr));}
 });
 for(unsigned epoch=0;epoch<300;epoch++){
  r=cpu(0xa00000000ull,4*MiB,epoch+1);
  while(!reserve(&r,1)){std::this_thread::yield();}
  madeira_private_commit_finish(&r,1,1);
  materialized(r);rearm(r);materialized(r);drop(r);
 }
 finish_readers=true;reader.join();settle();assert(!md_private_commit_debt()&&!madeira_private_commit_reserved());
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
 puts("PASS actual CPU/GPU producer: 835/768/695/683MiB, delayed full touching, graphics reservations, nonblocking contention, bounded metadata, fresh owned mapping materialization, conservative failed reset, pre-query transfer ordering, graphics no-double-charge, transaction rollback, partial/duplicate/stale retirement, 700 address lifetimes, concurrent creators; measured headroom modeled, not physical memory saving");
}
'''
# Reuse only the existing explicit Mach/task-info adapters and compile driver;
# the native producer, CPU ledger, GPU admission and lifetime code are unchanged.
driver=src.read_text()[src.read_text().index('abi='):].replace("'-Werror','-pthread'","'-Werror','-Wno-unused-function','-Wno-unused-variable','-pthread'")
# The production observer is independently linked. This metadata-only host
# adapter preserves that translation-unit boundary; the hint never participates
# in admission or alters a measurement. Darwin cannot leave it undefined.
driver=driver.replace(' extra_sources=[]', ''' extra_sources=[]
 observer=p/'private-observer.cpp'
 observer.write_text('#include <stdint.h>\\nextern "C" void madeira_pressure_boundary_request(void*,unsigned long long,uint64_t,uint64_t,uint64_t,uint64_t) {}\\n')
 extra_sources=[str(observer)]''')
exec(compile(driver,str(src),'exec'),n)
