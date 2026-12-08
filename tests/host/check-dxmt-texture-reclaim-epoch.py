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
MemoryPressureSnapshot memoryPressureSnapshot(bool) {
  auto p=g_pressure;
  p.available=headroom_plus_backing>backing.bytes ? headroom_plus_backing-backing.bytes : 0;
  p.footprint=(uint64_t{6}<<30)-p.available;p.limit=p.footprint+p.available;p.reserve=768*MiB;
  p.sampled_ns=++g_pressure.sampled_ns;p.valid=!unknown_measurement;
  return p;
}
struct Initializer {
  unsigned waits=0;
  uint64_t trimMemoryPressure(bool){return 0;}
  uint64_t flushToWait(){return 0;}
  bool waitForMemoryPressure(uint64_t,uint64_t timeout){++waits;require(timeout==50,"wait bound changed");return false;}
};
struct CommandQueue {
  uint64_t domain=0,coherent=10;bool drained=false;
  Initializer initializer;
  uint64_t memoryDomain()const{return domain;}
  uint64_t CoherentSeqId()const{return coherent;}
  uint64_t trimCompletedTransientMemory(){return 0;}
  bool allocationRecoveryDrain(uint64_t status){bool first=status==3&&!drained;drained=true;return first;}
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
