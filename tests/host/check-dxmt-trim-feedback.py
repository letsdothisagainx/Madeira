#!/usr/bin/env python3
"""Execute the actual staged trim with owned buffers and measured-sample fixtures.

Import only declaration/extraction helpers from the legacy test. Never run its
main, protected-image experiments, negative UAF case, or generated instructions.
The controlled native samples are not measurements of iPhone physical savings.
"""
from pathlib import Path
import hashlib
import importlib.util
import os
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fixture = load('dynamic_owned_helpers', ROOT / 'tests/host/check-dxmt-dynamic-memory.py')
stage = load('dynamic_feedback_stage', ROOT / 'tools/build/stage-dxmt-dynamic-memory.py')
header = stage.STAGES['src/dxmt/dxmt_dynamic.hpp']((fixture.SOURCE / 'dxmt_dynamic.hpp').read_text())
implementation = stage.STAGES['src/dxmt/dxmt_dynamic.cpp']((fixture.SOURCE / 'dxmt_dynamic.cpp').read_text())
signature = 'uint64_t\nDynamicBuffer::TrimCompletedForQueue('
baseline = (ROOT / 'tests/host/fixtures/dxmt-trim-c2045452.cpp').read_text().split('\n', 1)[1]
assert hashlib.sha256(baseline.encode()).hexdigest() == 'c7dc0c57c39529c1ae7b09f549f05d7782c41269c0bcb57bf8fdd068aac3875b'
old_implementation = implementation.replace(fixture.function_body(implementation, signature), baseline.rstrip(), 1)
prelude = fixture.prelude().replace(
    'MemoryPressureSnapshot memoryPressureSnapshot(bool=false) {return g_pressure; }',
    'MemoryPressureSnapshot memoryPressureSnapshot(bool=false);')
assert 'MemoryPressureSnapshot memoryPressureSnapshot(bool=false);' in prelude

MAIN = r'''
namespace dxmt {
constexpr uint64_t MiB=uint64_t{1}<<20, domain=0x9911;
enum class Sample {Recovery, Persistent, Invalid, Upcoming};
static Sample sample_mode;
static bool sampling=false;
static uint64_t refreshes=0, destroyed_start=0, first_destroyed=0, tick=100;
static std::vector<DynamicBuffer*> observed;
static bool release_observed=false;
static void check_unlocked() {
  // Query/release checks run from a second ordinary thread, so try_lock never
  // relies on recursive/self-lock behavior of std::mutex.
  bool unlocked=true;
  std::thread observer([&] {
    auto &registry=dynamicRegistryState();
    if (registry.mutex.try_lock()) registry.mutex.unlock(); else unlocked=false;
    for (auto *dynamic:observed) {
      if (dynamic->mutex_.try_lock()) dynamic->mutex_.unlock(); else unlocked=false;
    }
  }); observer.join();
  require(unlocked,"native release/query ran under a registry or instance lock");
}
MemoryPressureSnapshot memoryPressureSnapshot(bool refresh) {
  if (refresh && sampling) {
    check_unlocked();
    const auto destroyed=backing.destroyed.load()-destroyed_start;
    if (!refreshes) first_destroyed=destroyed;
    ++refreshes;
    g_pressure.valid=sample_mode!=Sample::Invalid;
    g_pressure.available=256*MiB;
    if (sample_mode==Sample::Recovery && destroyed>=64) g_pressure.available=320*MiB;
    if (sample_mode==Sample::Upcoming && destroyed>=64)
      g_pressure.available=(destroyed>=128?384:320)*MiB;
    g_pressure.footprint=g_pressure.limit-g_pressure.available;
    g_pressure.sampled_ns=++tick;
  }
  return g_pressure;
}
struct Owned {
  Buffer buffer{4096}, foreign_buffer{4096}, pending_buffer{4096};
  Rc<DynamicBuffer> dynamic,foreign,pending;
  std::vector<std::unique_ptr<Buffer>> extra_buffers;
  std::vector<Rc<DynamicBuffer>> extra;
  std::vector<Rc<BufferAllocation>> gpu;
  explicit Owned(bool keep_gpu=false,bool incomplete=false,bool split=false) {
    auto &registry=dynamicRegistryState();
    require(registry.head==nullptr && registry.warm_cache_credit==0,"previous fixture leaked registry ownership");
    registry.pressure_controller=MemoryPressureController{};
    registry.pressure_decision={};registry.latest_pressure={};registry.completed_sweeps={};
    g_pressure.valid=true;g_pressure.enabled=false;g_pressure.reserve=256*MiB;
    g_pressure.available=512*MiB;g_pressure.sampled_ns=++tick;
    g_pressure.limit=6ull<<30;g_pressure.footprint=g_pressure.limit-g_pressure.available;
    pending=new DynamicBuffer(&pending_buffer,{},domain);
    foreign=new DynamicBuffer(&foreign_buffer,{},domain+1);
    foreign->recycle(10,foreign_buffer.allocate({},nullptr));
    dynamic=new DynamicBuffer(&buffer,{},domain);
    dynamic->immediateName()->data[0]=0xab;
    auto *target=dynamic.ptr();auto *target_buffer=&buffer;
    for (unsigned i=0;i<193;++i) {
      if (split && i && !(i%64)) {
        extra_buffers.push_back(std::make_unique<Buffer>(4096));target_buffer=extra_buffers.back().get();
        extra.emplace_back(new DynamicBuffer(target_buffer,{},domain));target=extra.back().ptr();
        target->immediateName()->data[0]=0xab;
      }
      auto entry=target_buffer->allocate({},nullptr);entry->data[0]=0x5a;
      if (keep_gpu) gpu.push_back(entry);
      target->recycle(incomplete?20:10,std::move(entry));
    }
    observed={dynamic.ptr(),foreign.ptr(),pending.ptr()};
    for (auto &owner:extra) observed.push_back(owner.ptr());
    refreshes=0;first_destroyed=0;destroyed_start=backing.destroyed;
    sampling=true;sample_mode=Sample::Recovery;
    g_pressure.available=256*MiB;g_pressure.sampled_ns=++tick;
    release_observed=false;
    release_probe=+[]{check_unlocked();release_observed=true;};
  }
  ~Owned() {
    sampling=false;release_probe=nullptr;observed.clear();gpu.clear();
    extra.clear();extra_buffers.clear();dynamic=nullptr;foreign=nullptr;pending=nullptr;
  }
  size_t entries() {size_t result=dynamic->fifo.size();for(auto &owner:extra) result+=owner->fifo.size();return result;}
  void boundaries() {
    require(dynamic->immediateName()->data[0]==0xab,"current resource contents changed");
    require(foreign->fifo.size()==1,"another queue domain was evicted");
    require(dynamicRegistryState().warm_cache_credit<=32*MiB,"existing global warm-credit bound changed");
  }
};
}
int main() {
 using namespace dxmt;
 {
  // Each owner's FIFO stays within the existing 64-entry local cap. The test
  // must not rely on disabling allocate()'s independent required cleanup.
  Owned o(false,false,true);
  auto retired=DynamicBuffer::TrimCompletedForQueue(domain,10,false);
#ifdef BASELINE
  require(retired==193*4096 && o.entries()==0 && first_destroyed==193,
          "baseline no longer demonstrates stale-sample full eviction");
#else
  require(retired==64*4096 && o.entries()==129 && first_destroyed==64 && refreshes==1,
          "fresh measured recovery did not stop after actual first-batch destruction");
  for (auto &stamp:dynamicRegistryState().completed_sweeps)
    require(stamp.domain!=domain || !stamp.valid,"partial sweep incorrectly suppresses later pressure");
#endif
  require(release_observed,"actual native destruction was not observed");o.boundaries();
  sampling=false;g_pressure.available=512*MiB;g_pressure.enabled=false;g_pressure.sampled_ns=++tick;
  const auto allocations=backing.allocated.load();
  for (unsigned i=0;i<129;++i) {
    auto *owner=o.dynamic.ptr();
#ifndef BASELINE
    for (auto &candidate:o.extra) if (!candidate->fifo.empty()) {owner=candidate.ptr();break;}
#endif
    bool minted=false;auto reused=owner->allocate(10,&minted);
#ifndef BASELINE
    require(!minted && reused->data[0]==0x5a,"preserved useful backing was not reused");
#endif
  }
#ifdef BASELINE
  require(backing.allocated==allocations+129,"baseline did not remint its unnecessarily evicted backing");
  std::cout<<"BASELINE actual c2045452 trim: evicted 193 entries before refreshing; next 129 requests remint backing\n";
#else
  require(backing.allocated==allocations,"recovered useful entries caused redundant allocation");
  std::cout<<"PASS actual staged trim: first 64 destroyed before refresh; 129 useful entries survive and reuse without minting\n";
#endif
 }
#ifndef BASELINE
 {
  Owned o;sample_mode=Sample::Persistent;
  require(DynamicBuffer::TrimCompletedForQueue(domain,10,false)==193*4096 && refreshes==4 && o.dynamic->fifo.empty(),
          "persistent pressure did not finish all bounded batches");o.boundaries();
 }
 {
  Owned o;sample_mode=Sample::Invalid;
  require(DynamicBuffer::TrimCompletedForQueue(domain,10,false)==193*4096 && refreshes==4,
          "unknown post-release measurement invented recovery");o.boundaries();
 }
 {
  Owned o;g_pressure.valid=false;
  require(DynamicBuffer::TrimCompletedForQueue(domain,10,false)==0 && refreshes==0 && o.dynamic->fifo.size()==193,
          "an initially unknown measurement invented a reclaim decision");o.boundaries();
 }
 {
  Owned o;
  require(DynamicBuffer::TrimCompletedForQueue(domain,10,true)==193*4096 && refreshes==4,
          "explicit forced drain stopped after ordinary recovery");o.boundaries();
 }
 {
  Owned o;g_pressure.available=0;g_pressure.sampled_ns=++tick;
  require(DynamicBuffer::TrimCompletedForQueue(domain,10,false)==64*4096 && refreshes==1 && o.dynamic->fifo.size()==129,
          "controller-latched emergency was mistaken for an explicit forced drain");o.boundaries();
 }
 {
  Owned o;g_pressure.available=512*MiB;g_pressure.sampled_ns=++tick;
  require(DynamicBuffer::TrimCompletedForQueue(domain,10,true)==193*4096 && refreshes==4,
          "initial healthy pressure disabled explicit forced cleanup");o.boundaries();
 }
 {
  Owned o(false,true);
  require(DynamicBuffer::TrimCompletedForQueue(domain,10,true)==0 && refreshes==0 && o.dynamic->fifo.size()==193,
          "GPU-incomplete resources were reclaimed");o.boundaries();
 }
 {
  Owned o(true);sample_mode=Sample::Recovery;
  require(DynamicBuffer::TrimCompletedForQueue(domain,10,false)==193*4096 && refreshes==4 && first_destroyed==0,
          "detached Rc bytes were credited as physical recovery while another owner retained storage");
  for (auto &resource:o.gpu) require(resource->data[0]==0x5a,"live GPU-owned data changed");o.boundaries();
 }
 {
  Owned o;sample_mode=Sample::Upcoming;
  require(DynamicBuffer::TrimCompletedForQueue(domain,10,false,nullptr,64*MiB)==128*4096 && refreshes==2 && o.dynamic->fifo.size()==65,
          "recovery ignored upcoming allocation demand");o.boundaries();
 }
 {
  Owned o;
  require(DynamicBuffer::TrimCompletedForQueue(domain,10,false,o.pending.ptr())==64*4096,"first same-frontier sweep failed");
  sample_mode=Sample::Persistent;g_pressure.available=256*MiB;g_pressure.sampled_ns=++tick;
  require(DynamicBuffer::TrimCompletedForQueue(domain,10,false,o.pending.ptr())==129*4096 && o.dynamic->fifo.empty(),
          "early-stop suppression hid renewed pressure at the same frontier");o.boundaries();
 }
 require(backing.bytes==0 && dynamicRegistryState().head==nullptr && dynamicRegistryState().sweeps==nullptr,
         "ordinary fixture teardown leaked resources or registered sweep storage");
 std::cout<<"PASS persistent/unknown pressure, forced drain, upcoming demand, GPU completion/Rc ownership, queue isolation, unchanged credit bound and later same-frontier pressure; no phone physical-memory claim\n";
#endif
}
'''

with tempfile.TemporaryDirectory(prefix='dxmt-trim-feedback-') as directory:
    directory = Path(directory)
    for name, source, defines in [('baseline', old_implementation, '#define BASELINE\n'),
                                  ('candidate', implementation, '')]:
        cpp = directory / (name + '.cpp')
        cpp.write_text(prelude + fixture.census_types() + fixture.COUNTERS + fixture.dynamic_header(header)
                       + fixture.dynamic_methods(source) + defines + MAIN)
        executable = directory / name
        subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++20', '-O1', '-g', '-pthread',
                        '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                        '-I' + str(ROOT / 'dxmt/src/util'), str(cpp), '-o', str(executable)], check=True)
        subprocess.run([str(executable)], check=True, timeout=40)
    # Positive, ordinary owned-buffer cases only. The legacy module's main and
    # its protected/UAF negative controls are deliberately never invoked.
    for name, main in [('ordered-pressure', fixture.MID_BATCH_PRESSURE_MAIN),
                       ('cursor-lifetime', fixture.LINEAR_SWEEP_MAIN),
                       ('coalesced-sweeps', fixture.COALESCED_SWEEP_MAIN),
                       ('reuse-first', fixture.SELF_TRIM_MAIN)]:
        result = fixture.compile_and_run(directory, name, header,
                                        fixture.trim_visit_instrumentation(implementation), main)
        assert result.returncode == 0, result.stdout + result.stderr
        print(result.stdout.strip())
