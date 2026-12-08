#!/usr/bin/env python3
"""Execute production texture recovery + DynamicBuffer registry/retirement.

Only native headroom and queue/Metal completion are adapters. Real intrusive
ownership destruction feeds a modeled headroom reading, never a claim of
physical iPhone savings. The frozen 8c9521ab helper reproduces the omitted sweep
without faults, OOM injection or changing guest contents.
"""
from pathlib import Path
import hashlib
import importlib.util
import os
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result

H = load('epoch_dynamic_fixture', 'tests/host/check-dxmt-dynamic-memory.py')
D = load('epoch_dynamic_stage', 'tools/build/stage-dxmt-dynamic-memory.py')
A = load('epoch_admission_stage', 'tools/build/stage-dxmt-texture-admission.py')
header = D.stage_file(D.FILES[0], (ROOT / 'dxmt' / D.FILES[0]).read_text())
source = D.stage_file(D.FILES[1], (ROOT / 'dxmt' / D.FILES[1]).read_text())
source = H.trim_visit_instrumentation(source)
baseline = (ROOT / 'tests/host/fixtures/dxmt-texture-reclaim-8c9521ab.cpp').read_text()
assert hashlib.sha256(baseline.encode()).hexdigest() == 'b3cff73d4cecf21d72bdc764b9bff476f7f3480d66183ff77d6d963fb429ff56'
prepare = H.function_body(A.ADMISSION_HELPER, 'template <typename Forecast>\nstatic bool\nPrepareTextureGrowth(')
current = H.function_body(A.ADMISSION_HELPER, 'static void\nReclaimTextureGrowth(')
prelude = H.prelude(True).replace(
    'MemoryPressureSnapshot memoryPressureSnapshot(bool=false) {return g_pressure; }',
    'MemoryPressureSnapshot memoryPressureSnapshot(bool=false);')
adapters = r'''
namespace dxmt {
constexpr uint64_t MiB=uint64_t{1}<<20, floor_bytes=201326592;
uint64_t headroom_plus_backing=0;
bool unknown_measurement=false;
std::atomic<uint64_t> native_sample_clock{1};
MemoryPressureSnapshot memoryPressureSnapshot(bool) {
  auto p=g_pressure;
  p.available=headroom_plus_backing>backing.bytes ? headroom_plus_backing-backing.bytes : 0;
  p.footprint=(uint64_t{6}<<30)-p.available;p.limit=p.footprint+p.available;p.reserve=768*MiB;
  p.sampled_ns=native_sample_clock.fetch_add(1,std::memory_order_relaxed);p.valid=!unknown_measurement;
  return p;
}
struct Initializer {
  unsigned waits=0;
  uint64_t trimMemoryPressure(bool){return 0;}
  uint64_t flushToWait(){return 0;}
  bool waitForMemoryPressure(uint64_t,uint64_t timeout){++waits;require(timeout==50,"wait bound changed");return false;}
};
struct CommandQueue {
  uint64_t domain=0,coherent=10;std::atomic<bool> drained{false};
  Initializer initializer;
  uint64_t memoryDomain()const{return domain;}
  uint64_t CoherentSeqId()const{return coherent;}
  uint64_t trimCompletedTransientMemory(){return 0;}
  bool allocationRecoveryDrain(uint64_t status){return status==3&&!drained.exchange(true);}
  CommandQueue&queue(){return *this;}
};
struct MTLD3D11Device {CommandQueue q;CommandQueue&GetDXMTDevice(){return q;}};
// The native admission adapter preserves the real reserve and unknown/error
// behavior. Native owner/lease, competing credits and completion lanes also run
// unchanged in check-dxmt-resource-budget.py and check-dxmt-growth-events.py.
struct ResourceGrowthPermit {
  uint64_t bytes=0;bool refused=false,known=false;
  ResourceGrowthPermit(uint64_t n,bool=false):bytes(n){
    const auto p=memoryPressureSnapshot(true);
    known=p.valid;refused=n&&p.valid&&(p.available<=floor_bytes||n>p.available-floor_bytes);
  }
  bool denied()const{return refused;}
  bool needsReclaim()const{return bytes!=0&&known;}
  uint64_t nativeStatus()const{return refused?3:2;}
};
'''
main = r'''
}
int main(){
 using namespace dxmt;
 constexpr uint64_t request=1463632, available=201460016;
 require(request-(available-floor_bytes)==1330208,"Run-specific headroom arithmetic changed");
 static uint64_t next_domain=0xab00;
 for(unsigned scenario=0;scenario<5;++scenario){
  MTLD3D11Device device;auto&q=device.q;q.domain=++next_domain;
  Buffer b(2*MiB);Rc<DynamicBuffer>d=new DynamicBuffer(&b,{},q.domain);
  auto returned=b.allocate({},nullptr);returned->data[0]=0x71;
  headroom_plus_backing=available+backing.bytes;
  auto forecast=[] {return request;};
  ResourceGrowthPermit first(request);
  require(!PrepareTextureGrowth(&device,first,request,forecast),"no releasable backing invented admission");
  require(q.drained,"first denial did not preserve one-time warm drain");
  Rc<BufferAllocation>external;
  if(scenario==2)external=returned;
  if(scenario==3){
   // A foreign domain's equal completion number grants no retirement right.
   Rc<DynamicBuffer>foreign=new DynamicBuffer(&b,{},++next_domain);
   foreign->recycle(10,std::move(returned));
   ResourceGrowthPermit p(request);
   require(!PrepareTextureGrowth(&device,p,request,forecast),"foreign queue was reclaimed");
   foreign=nullptr;d=nullptr;continue;
  }
  const uint64_t retirement=scenario==1?11:10;
  d->recycle(retirement,std::move(returned));
  if(scenario==4)unknown_measurement=true;
  const uint64_t epoch=DynamicBuffer::CompletedRetirementEpoch();
  ResourceGrowthPermit second(request);
  bool admitted=PrepareTextureGrowth(&device,second,request,forecast);
  if(scenario==0){
#ifdef BASELINE_RECLAIM
   require(!admitted&&d->fifo.size()==1,"frozen baseline no longer reproduces omitted retirement");
   std::cout<<"BASELINE: completed 2MiB retained at same frontier; texture still refused with 1,330,208-byte deficit\n";
#else
   require(admitted&&d->fifo.empty(),"new completed backing stayed hidden behind texture TLS stamp");
   require(backing.bytes==2*MiB,"wrong backing released or accounting changed");
   auto visits=registry_node_visits.load();
   for(unsigned n=0;n<100;++n){ResourceGrowthPermit p(request);require(PrepareTextureGrowth(&device,p,request,forecast),"repeat recovery changed result");}
   require(registry_node_visits==visits,"unchanged epoch repeated full scans");
   std::cout<<"PASS: production PrepareTextureGrowth reclaims new same-frontier retirement, refreshes modeled headroom, admits request; 100 duplicate sweeps suppressed\n";
#endif
  }else if(scenario==1){
   require(!admitted&&d->fifo.size()==1,"pending GPU use was released");
   require(d->fifo.front().allocation->data[0]==0x71,"pending contents changed");
  }else if(scenario==2){
   require(!admitted&&external->data[0]==0x71,"detachment was confused with physical/native destruction");
#ifndef BASELINE_RECLAIM
   require(d->fifo.empty(),"completed externally retained cache was not detached");
#endif
  }else{
   require(d->fifo.size()==1,"unknown pressure invented reclamation");
   unknown_measurement=false;
  }
  require(DynamicBuffer::CompletedRetirementEpoch()==epoch,"sweep manufactured retirement");
  d=nullptr;external=nullptr;
 }
 require(backing.bytes==0,"teardown leaked owned backing");
 std::cout<<"PASS: pending/foreign/current/external ownership, unknown pressure, unchanged floor and bounded wait semantics\n";
}
'''
with tempfile.TemporaryDirectory(prefix='madeira-texture-epoch-') as directory:
    directory = Path(directory)
    for name, helper in [('baseline', baseline), ('candidate', current)]:
        text = prelude + H.census_types() + H.COUNTERS + H.dynamic_header(header) + H.dynamic_methods(source)
        text += adapters + helper + '\n' + prepare + main
        cpp, binary = directory / (name+'.cpp'), directory / name
        cpp.write_text(text)
        subprocess.run([*shlex.split(os.environ.get('CXX','c++')), '-std=c++20','-O1','-g','-pthread',
                        '-fsanitize=address,undefined','-fno-omit-frame-pointer',
                        *(['-DBASELINE_RECLAIM'] if name=='baseline' else []),
                        '-I',str(ROOT/'dxmt/src/util'),str(cpp),'-o',str(binary)],check=True)
        result=subprocess.run([str(binary)],text=True,capture_output=True,timeout=30)
        assert result.returncode==0,result.stdout+result.stderr
        print(result.stdout.strip())


BUSY_MAIN = r'''
}
struct HeldInstance {
 dxmt::Rc<dxmt::DynamicBuffer> owner;
 std::promise<void> locked,release;
 std::thread thread;
 bool finished=false;
 explicit HeldInstance(dxmt::DynamicBuffer*p):owner(p){
  auto ready=locked.get_future();auto stop=release.get_future();
  thread=std::thread([this,stop=std::move(stop)]()mutable{
   std::unique_lock<std::mutex> lock(owner->mutex_);locked.set_value();stop.wait();
  });ready.wait();
 }
 void finish(){if(finished)return;release.set_value();thread.join();owner=nullptr;finished=true;}
 ~HeldInstance(){finish();}
};
int main(int argc,char**argv){
 using namespace dxmt;
 require(argc==2,"scenario missing");const unsigned scenario=std::strtoul(argv[1],nullptr,10);
 constexpr uint64_t request=1463632,available=201460016;
 constexpr uint64_t domain=0xbc01;
 MTLD3D11Device device;auto&q=device.q;q.domain=domain;
 auto attempt=[&]{ResourceGrowthPermit p(request);return PrepareTextureGrowth(&device,p,request,[&]{return request;});};
 if(scenario==0){
  Buffer b(2*MiB);b.current()->data[0]=0x4a;Rc<DynamicBuffer>d=new DynamicBuffer(&b,{},domain);
  auto entry=b.allocate({},nullptr);entry->data[0]=0x71;d->recycle(10,std::move(entry));
  headroom_plus_backing=available+backing.bytes;
  const auto epoch=DynamicBuffer::CompletedRetirementEpoch();
  HeldInstance held(d.ptr());
  require(!attempt(),"busy backing invented an admission");
  require(registry_node_visits==2,"first call must include both busy reclamation attempts");
  held.finish();
#ifdef BASELINE_BUSY
  for(unsigned i=0;i<101;++i)require(!attempt(),"frozen baseline unexpectedly revisited busy owner");
  require(registry_node_visits==2&&d->fifo.size()==1&&backing.bytes==4*MiB,"baseline did not retain completed FIFO after unlock");
  DynamicBuffer::TrimCompletedForQueue(domain,10,true);
  require(backing.bytes==2*MiB&&d->fifo.empty()&&attempt(),"safe direct-sweep positive control did not recover");
  std::cout<<"BASELINE22276: 2 busy visits, unlock + 101 texture attempts cause zero visits; unchanged direct trim releases 2MiB and admits (modeled headroom)\n";
#else
  require(!dynamicRegistryState().completed_sweeps[0].complete || dynamicRegistryState().incomplete_count==1,"busy pass marked complete");
  release_probe=+[]{
   require(dynamicRegistryState().mutex.try_lock(),"retry destructor held registry lock");dynamicRegistryState().mutex.unlock();
  };
  require(attempt(),"unlocked completed backing was skipped by texture suppression");
  require(release_probe==nullptr&&registry_node_visits==2&&incomplete_probe_visits==1,"retry did not use bounded owner-only path");
  require(d->fifo.empty()&&backing.bytes==2*MiB&&dynamicRegistryState().incomplete_count==0,"incomplete state or actual backing was retained");
  const auto scans=registry_node_visits.load(),probes=incomplete_probe_visits.load();
  for(unsigned i=0;i<100;++i)require(attempt(),"completed duplicate changed admission");
  require(registry_node_visits==scans&&incomplete_probe_visits==probes,"completed unchanged pass repeated scans/probes");
  std::cout<<"PASS production texture path: busy then unlock at unchanged keys recovers actual owned 2MiB; 100 completed duplicate calls suppress all owner walks\n";
#endif
  require(b.current()->data[0]==0x4a&&DynamicBuffer::CompletedRetirementEpoch()==epoch,"current backing changed or contention manufactured retirement");
 }
#ifndef BASELINE_BUSY
 else if(scenario==1){
  Buffer b(2*MiB);Rc<DynamicBuffer>d=new DynamicBuffer(&b,{},domain);
  auto entry=b.allocate({},nullptr);d->recycle(10,std::move(entry));headroom_plus_backing=available+backing.bytes;
  HeldInstance held(d.ptr());
  for(unsigned i=0;i<101;++i)require(!attempt(),"persistently busy backing was released");
  require(registry_node_visits==2&&incomplete_probe_visits==200,"persistent contention performed full scans or exceeded one pending owner per attempt");
  require(backing.bytes==4*MiB&&dynamicRegistryState().incomplete_count==1,"persistent busy state lost");
  held.finish();require(attempt(),"persistent busy entry was not recoverable after unlock");
  std::cout<<"PASS 101 persistently busy texture calls: only initial 2 full visits, 200 one-owner nonblocking probes, no self-loop/deadlock; unlock recovers\n";
 }else if(scenario==2){
  Buffer b(2*MiB),small(MiB/2);Rc<DynamicBuffer>d=new DynamicBuffer(&b,{},domain),other=new DynamicBuffer(&small,{},domain);
  d->recycle(10,b.allocate({},nullptr));other->recycle(10,small.allocate({},nullptr));headroom_plus_backing=available+backing.bytes;
  HeldInstance held(d.ptr());require(!attempt(),"small initial release must not cover request");
  require(other->fifo.empty()&&backing.bytes==4*MiB+MiB/2,"mixed sweep lost useful initial release or busy backing");
  const auto full=registry_node_visits.load();held.finish();require(attempt(),"mixed progress suppressed final busy owner");
  require(registry_node_visits==full&&d->fifo.empty()&&dynamicRegistryState().incomplete_count==0,"mixed retry repeated registry scan");
  std::cout<<"PASS mixed useful releases and remaining busy owner retain incomplete outcome through texture path\n";
 }else if(scenario==3||scenario==4){
  Buffer b(2*MiB);b.current()->data[0]=0x33;Rc<DynamicBuffer>d=new DynamicBuffer(&b,{},domain);
  auto entry=b.allocate({},nullptr);entry->data[0]=0x57;Rc<BufferAllocation>external;
  if(scenario==4)external=entry;
  d->recycle(scenario==3?11:10,std::move(entry));headroom_plus_backing=available+backing.bytes;
  HeldInstance held(d.ptr());require(!attempt(),"busy protected backing was released");held.finish();
  require(!attempt(),"pending/external ownership was mistaken for released physical backing");
  require(backing.bytes==4*MiB&&b.current()->data[0]==0x33,"protected/current contents changed");
  if(scenario==3){
   require(d->fifo.size()==1&&d->fifo.front().allocation->data[0]==0x57,"pending GPU backing lost");
   q.coherent=11;require(attempt(),"genuine later completion did not reclaim");
  }else{
   require(d->fifo.empty()&&external->data[0]==0x57,"external native owner not retained after cache detachment");
   external=nullptr;require(attempt(),"fresh headroom after real last owner was not admitted");
  }
  std::cout<<"PASS pending GPU/external/native/current ownership and truthful failure, then genuine completion/last-owner recovery\n";
 }else if(scenario==5){
  Buffer b(2*MiB);Rc<DynamicBuffer>d=new DynamicBuffer(&b,{},domain+1);
  d->recycle(10,b.allocate({},nullptr));headroom_plus_backing=available+backing.bytes;
  HeldInstance held(d.ptr());DynamicBuffer::TrimCompletedForQueue(domain+1,10,true);held.finish();
  require(!attempt()&&d->fifo.size()==1,"foreign queue completion authorized release");
  require(DynamicBuffer::RetryIncompleteForQueue(domain+1,10,true)==2*MiB,"own queue could not recover its pending owner");
  require(attempt(),"genuine measured headroom not admitted after foreign lifetime correctly retired");
  std::cout<<"PASS queue identity protected through bounded incomplete retry\n";
 }else if(scenario==6){
  Buffer b(2*MiB);Rc<DynamicBuffer>d=new DynamicBuffer(&b,{},domain);d->recycle(10,b.allocate({},nullptr));headroom_plus_backing=available+backing.bytes;
  HeldInstance held(d.ptr());require(!attempt(),"busy precondition");held.finish();
  std::atomic<bool>go{false};std::atomic<unsigned>successes{0};std::vector<std::thread>workers;
  for(unsigned t=0;t<8;++t)workers.emplace_back([&]{while(!go.load(std::memory_order_acquire))std::this_thread::yield();for(unsigned i=0;i<50;++i)if(attempt())++successes;});
  go.store(true,std::memory_order_release);for(auto&t:workers)t.join();
  require(successes>0&&attempt()&&backing.bytes==2*MiB&&backing.destroyed==1&&dynamicRegistryState().incomplete_count==0,"concurrent retry lost state/double-released or invented headroom");
  std::cout<<"PASS 8 concurrent texture requesters: one actual backing destruction, balanced retry state, valid admission\n";
 }else if(scenario==7){
  Buffer b(2*MiB);Rc<DynamicBuffer>d=new DynamicBuffer(&b,{},domain);d->recycle(10,b.allocate({},nullptr));headroom_plus_backing=available+backing.bytes;
  HeldInstance held(d.ptr());require(!attempt(),"busy precondition");held.finish();
  std::atomic<bool>go{false};std::thread requester([&]{while(!go.load(std::memory_order_acquire))std::this_thread::yield();for(unsigned i=0;i<1000;++i)(void)attempt();});
  go.store(true,std::memory_order_release);d=nullptr;requester.join();
  require(backing.bytes==2*MiB&&dynamicRegistryState().incomplete_count==0&&dynamicRegistryState().incomplete_head==nullptr&&dynamicRegistryState().incomplete_cursor==nullptr,"destroyed owner left stale retry identity");
  Rc<DynamicBuffer>successor=new DynamicBuffer(&b,{},domain+1);require(!successor->incomplete_pending_,"new owner inherited stale recovery state");
  std::cout<<"PASS concurrent texture recovery and owner destruction: unregister clears non-owning retry state before delete; successor clean\n";
 }else if(scenario==8){
  Buffer b(4096);Rc<DynamicBuffer>d=new DynamicBuffer(&b,{},domain);
  for(unsigned i=0;i<150;++i)d->recycle(10,b.allocate({},nullptr));headroom_plus_backing=available+backing.bytes;
  HeldInstance held(d.ptr());require(!attempt(),"busy precondition");held.finish();
  require(!attempt(),"150 small returns cannot cover destination shortfall");
  require(d->fifo.size()==22&&dynamicRegistryState().incomplete_count==1&&incomplete_census_visits==0,"retry exceeded 64 references per call or lost continuation");
  require(!attempt()&&d->fifo.empty()&&dynamicRegistryState().incomplete_count==0,"bounded continuation did not finish, or insufficient headroom invented success");
  require(backing.bytes==4096&&backing.destroyed==150&&incomplete_census_visits==0,"bounded continuation exceeded census bound or ownership balance");
  const auto &census=g_dyn_stats[d->census_id_];
  require(census.depth==0&&census.eligible_n==0&&census.eligible_bytes==0&&census.inelig_n==0&&census.inelig_bytes==0,"bounded census pop accounting leaked entries/bytes");
  std::cout<<"PASS 64-reference retry batches, recoverable partial owner, exact destruction and truthful insufficient-headroom failure\n";
 }else if(scenario==9){
  constexpr unsigned n=40;std::vector<std::unique_ptr<Buffer>>buffers;std::vector<Rc<DynamicBuffer>>owners;std::vector<std::unique_ptr<HeldInstance>>held;
  for(unsigned i=0;i<n;++i){
   buffers.push_back(std::make_unique<Buffer>(2*MiB));owners.emplace_back(new DynamicBuffer(buffers.back().get(),{},domain+i+1));
   owners.back()->recycle(10,buffers.back()->allocate({},nullptr));held.push_back(std::make_unique<HeldInstance>(owners.back().ptr()));
   DynamicBuffer::TrimCompletedForQueue(domain+i+1,10,true);
  }
  q.domain=domain+n;headroom_plus_backing=available+backing.bytes;require(!attempt(),"all-busy round-robin precondition");
  held.back()->finish();const auto full=registry_node_visits.load();const auto probes=incomplete_probe_visits.load();
  bool admitted=false;for(unsigned i=0;i<4&&!admitted;++i)admitted=attempt();
  require(admitted&&registry_node_visits==full&&incomplete_probe_visits-probes<=128,"bounded cursor failed to reach unlocked owner through foreign/busy nodes");
  require(backing.destroyed==1,"round-robin released foreign owner");
  for(auto&h:held)h->finish();owners.clear();buffers.clear();
  require(dynamicRegistryState().incomplete_count==0,"round-robin pending registry leaked");
  std::cout<<"PASS 40 incomplete owners: bounded 16-total-probe cursor crosses foreign nodes fairly, never full-rescans, destruction unlinks remaining owners\n";
 }
#endif
 require(backing.bytes==0,"scenario teardown leaked backing");
}
'''

# Frozen complete producer/caller sources from the tested22276c4e build.
# Unlike a direct-trim busy-lock test, these include both suppression layers.
busy_frozen = {}
for suffix, expected in {
    'hpp': '1facd9e50b0b99b18256aa52e9f1e376c780de81c266d49af75bdfa931af5b94',
    'cpp': '3d8806788a9537ba481d7f7e73df4196e5e9086561c67ba9791ccdcd7850ecbb',
    'inc': '9c405c29216563d7b2f007ad376853b78ac85e16ad3ad4bdf25dfec2654e892d',
}.items():
    data=(ROOT/('tests/host/fixtures/dxmt-incomplete-22276c4e.'+suffix)).read_bytes()
    assert hashlib.sha256(data).hexdigest()==expected,'frozen22276 production source changed'
    busy_frozen[suffix]=data.decode()
with tempfile.TemporaryDirectory(prefix='madeira-texture-busy-') as directory:
    directory=Path(directory)
    for name,h,c,helper,scenarios in [
        ('busy-baseline',busy_frozen['hpp'],busy_frozen['cpp'],
         H.function_body(busy_frozen['inc'],'static void\nReclaimTextureGrowth('),[0]),
        ('busy-candidate',header,D.stage_file(D.FILES[1],(ROOT/'dxmt'/D.FILES[1]).read_text()),current,range(10)),
    ]:
        c=H.trim_visit_instrumentation(c)
        if name=='busy-candidate':
            assert c.count('      ++probes;')==1
            c=c.replace('      ++probes;','      ++probes; incomplete_probe_visits.fetch_add(1,std::memory_order_relaxed);')
            c=c.replace('  for (const auto &entry : fifo) {','  for (const auto &entry : fifo) { incomplete_census_visits.fetch_add(1,std::memory_order_relaxed);',1)
        counters=H.COUNTERS+'namespace dxmt { std::atomic<uint64_t> incomplete_probe_visits{0}, incomplete_census_visits{0}; }\n'
        text='#include <future>\n'+prelude+H.census_types()+counters+H.dynamic_header(h)+H.dynamic_methods(c)
        text+=adapters+helper+'\n'+prepare+BUSY_MAIN
        cpp,binary=directory/(name+'.cpp'),directory/name;cpp.write_text(text)
        subprocess.run([*shlex.split(os.environ.get('CXX','c++')),'-std=c++20','-O1','-g','-pthread',
            '-fsanitize=address,undefined','-fno-omit-frame-pointer',
            *(['-DBASELINE_BUSY'] if name=='busy-baseline' else []),
            '-I',str(ROOT/'dxmt/src/util'),str(cpp),'-o',str(binary)],check=True)
        for scenario in scenarios:
            result=subprocess.run([str(binary),str(scenario)],text=True,capture_output=True,timeout=30)
            assert result.returncode==0,(name,scenario,result.stdout+result.stderr)
            print(result.stdout.strip(),flush=True)
