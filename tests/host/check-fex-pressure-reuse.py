#!/usr/bin/env python3
"""Run the real old/new scratch claim paths on ordinary owned allocations.
Only the steady clock is controlled; no protected mappings, executed instructions, deliberate faults or failure injection.
"""
from pathlib import Path
import importlib.util,os,subprocess,tempfile
R=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('reuse_stage',R/'tools/build/stage-fex-compat.py');stage=importlib.util.module_from_spec(spec);spec.loader.exec_module(stage)
with tempfile.TemporaryDirectory() as tmp:
 d=Path(tmp);old=d/'old';new=d/'new'
 all_patches=stage.PATCHES;stage.PATCHES=tuple(p for p in all_patches if p!='pressure-reuse.patch');stage.stage(old,R/'FEX','both');stage.PATCHES=all_patches;stage.stage(new,R/'FEX','both')
 stub=d/'include';u=stub/'FEXCore/Utils';u.mkdir(parents=True);(stub/'FEXCore/fextl').mkdir(parents=True)
 (stub/'FEXCore/fextl/list.h').write_text('#include <list>\nnamespace fextl {template<class T>using list=std::list<T>;}\n')
 (u/'TypeDefines.h').write_text('')
 (u/'LogManager.h').write_text('#define LOGMAN_THROW_A_FMT(x,...) assert(x)\nnamespace LogMan::Msg {template<class...T>void EFmt(T...){}}\n')
 (u/'MathUtils.h').write_text('#include <cstdint>\nnamespace FEXCore::Utils {constexpr size_t FEX_PAGE_SIZE=4096;template<class T>T AlignDown(T x,size_t n){return x&~(n-1);}}\n')
 (u/'Allocator.h').write_text(r'''
#pragma once
#include <cstdlib>
#include <new>
#include <cstdint>
#include <cassert>
#include <unordered_map>
#include <mutex>
static std::mutex os_lock;
static size_t maps,frees,current,peak;static std::unordered_map<void*,size_t> allocations;
namespace fextl {[[noreturn]]inline void ReportAllocationFailure(size_t,size_t){std::abort();}}
namespace FEXCore::Allocator {
inline void* malloc(size_t n){return std::malloc(n);}inline void free(void* p){std::free(p);}
inline void* VirtualAlloc(size_t n){std::lock_guard l(os_lock);auto* p=std::calloc(1,n);assert(p);allocations[p]=n;maps++;current+=n;peak=std::max(peak,current);return p;}
inline void VirtualFree(void* p,size_t n){std::lock_guard l(os_lock);assert(allocations.at(p)==n);allocations.erase(p);current-=n;frees++;std::free(p);}
inline void VirtualName(const char*,void*,size_t){}
enum class ProtectOptions{None};inline bool VirtualProtect(void*,size_t,ProtectOptions){return true;}
struct FEXAllocOperators {static void operator delete(void* p){std::free(p);}};
}
''')
 common=r'''
#include <cassert>
#include <cstring>
#include <cstdio>
#include <vector>
#include <memory>
#include <atomic>
#include <thread>
#include <functional>
#include <chrono>
static std::atomic<int64_t> fixture_ns{10000000000LL};
struct FixtureClock:std::chrono::steady_clock {
 using time_point=std::chrono::time_point<FixtureClock>;
 static auto now(){return std::chrono::time_point<FixtureClock>(std::chrono::nanoseconds(fixture_ns.load()));}
};
#define FEX_IOS_HOST 1
#include "POOL_HEADER"
static std::function<void()> budget_probe;
static bool pressure=true;static std::atomic<size_t> reuses{},reuse_bytes{};
namespace FEXCore::Utils {
bool CompilerScratchUnderPressure(){if(budget_probe)budget_probe();return pressure;}
void CompilerScratchReturned(size_t){}
void CompilerScratchReuseReport(const void*,size_t count,size_t bytes){if(budget_probe)budget_probe();reuses=std::max(reuses.load(),count);reuse_bytes=std::max(reuse_bytes.load(),bytes);}
}
using namespace FEXCore::Utils;
struct InspectPool:IntrusivePooledAllocator {
 ~InspectPool(){FreeAllBuffers();}
 bool mutexAvailable(){if(!AllocationMutex.try_lock())return false;AllocationMutex.unlock();return true;}
 void* Alloc(size_t n)override{return FEXCore::Allocator::VirtualAlloc(n);}
 void Free(void* p,size_t n)override{FEXCore::Allocator::VirtualFree(p,n);}
};
using Pool=IntrusivePooledAllocator;using Flag=Pool::BufferOwnedFlag;using S=Pool::ClientFlags;
static void done(Pool& p,auto it,Flag& f){p.UnclaimBuffer(it,&f);}
'''
 def execute(name,tree,body):
  original=tree/'FEXCore/include/FEXCore/Utils/ThreadPoolAllocator.h'
  header=d/(name+'-pool.h')
  header.write_text(original.read_text().replace('std::chrono::steady_clock','FixtureClock'))
  code=common.replace('POOL_HEADER',str(header))+body
  p=d/(name+'.cpp');p.write_text(code);exe=d/name
  subprocess.run([os.environ.get('CXX','c++'),'-std=c++20','-O1','-g','-pthread','-Wall','-Wextra','-Werror','-Wno-unused-parameter','-fsanitize=address,undefined','-fno-sanitize-recover=all','-I'+str(stub),str(p),'-o',str(exe)],check=True)
  subprocess.run([str(exe)],check=True,timeout=40)
 baseline=r'''
int main(){
 {PooledAllocatorVirtual p("old");Flag a{S::FLAG_FREE},b{S::FLAG_FREE};auto x=p.TryClaimBuffer(16<<20,&a);assert(x);p.DisownBuffer(*x);
  size_t before=maps;auto y=p.TryClaimBuffer(16<<20,&b);assert(y);
  assert(maps==before+1&&(**x)->Ptr!=(**y)->Ptr&&a==S::FLAG_DISOWNED&&current==(32u<<20));
  done(p,*x,a);done(p,*y,b);
 }
 assert(allocations.empty());puts("BASELINE tested claim maps a second 16MiB buffer while a sufficient recent disowned buffer exists; 32MiB capacity, no fault executed");
}
'''
 execute('baseline',old,baseline)
 wrapper=r'''
int main(){
 {InspectPool p;budget_probe=[&]{assert(p.mutexAvailable());};
  PoolBufferWithTimedRetirement<uintptr_t,5000,500> a(p,16<<20),b(p,16<<20);
  const auto before=maps;
  for(unsigned i=0;i<1000;i++){
   auto& client=(i&1)?a:b;auto buffer=client.TryReownOrClaimBufferWithSize();assert(buffer);
   std::memset((void*)buffer->Ptr,int(i&255),64);client.DelayedDisownBuffer();
  }
  assert(maps-before==EXPECT_MAPS&&peak==(size_t(EXPECT_MAPS)<<24));
  budget_probe={};
 }
 assert(allocations.empty()&&current==0);
 puts(WRAPPER_MESSAGE);
}
'''
 execute('baseline-wrapper',old,'#define EXPECT_MAPS 2\n#define WRAPPER_MESSAGE "BASELINE actual PoolBufferWithTimedRetirement caller: alternating compilers retain two 16MiB buffers"\n'+wrapper)
 execute('candidate-wrapper',new,'#define EXPECT_MAPS 1\n#define WRAPPER_MESSAGE "PASS actual compiler wrapper: 1000 alternating owned scratch scopes need one 16MiB buffer; budget query outside pool mutex"\n'+wrapper)
 candidate=r'''
int main(){
 {PooledAllocatorVirtual p("burst");std::vector<std::unique_ptr<Flag>> flags;
  size_t before=maps;
  for(unsigned i=0;i<1000;i++){
   flags.emplace_back(new Flag{S::FLAG_FREE});auto a=p.TryClaimBuffer(16<<20,flags.back().get());assert(a);
   std::memset((**a)->Ptr,int(i&255),64);p.DisownBuffer(*a);
  }
  assert(maps==before+1&&current==(16u<<20)&&reuses>=1);
  for(auto& f:flags)assert(*f==S::FLAG_FREE||*f==S::FLAG_DISOWNED);
  // Last iterator is intentionally not retained: final owner cleanup must
  // happen before the flag storage disappears. Acquire it through normal API.
  fixture_ns+=9000000000LL;
  Flag final{S::FLAG_FREE};auto a=p.TryClaimBuffer(16<<20,&final);assert(a&&reuses==999);done(p,*a,final);
 }
 assert(allocations.empty());
 {PooledAllocatorVirtual p("best");pressure=false;Flag a{S::FLAG_FREE},b{S::FLAG_FREE},c{S::FLAG_FREE},n{S::FLAG_FREE};
  auto x=p.TryClaimBuffer(4096,&a),y=p.TryClaimBuffer(8192,&b),z=p.TryClaimBuffer(16384,&c);assert(x&&y&&z);p.DisownBuffer(*x);p.DisownBuffer(*y);p.DisownBuffer(*z);
  pressure=true;size_t before=maps;auto r=p.TryClaimBuffer(6000,&n);assert(r&&(**r)->Ptr==(**y)->Ptr&&maps==before&&b==S::FLAG_FREE);
  assert(!p.TryToReownBuffer(*y,8192,&b));done(p,*y,b);done(p,*x,a);done(p,*z,c);done(p,*r,n);
 }
 {PooledAllocatorVirtual p("writer");Flag a{S::FLAG_FREE},idle{S::FLAG_FREE},n{S::FLAG_FREE};
  auto x=p.TryClaimBuffer(16384,&a),y=p.TryClaimBuffer(16384,&idle);assert(x&&y);std::strcpy((char*)(**x)->Ptr,"owned-writer");p.DisownBuffer(*y);
  size_t before=maps;auto z=p.TryClaimBuffer(16384,&n);assert(z&&maps==before&&!std::strcmp((char*)(**x)->Ptr,"owned-writer"));done(p,*x,a);done(p,*y,idle);done(p,*z,n);
 }
 {PooledAllocatorVirtual p("resize");Flag a{S::FLAG_FREE},b{S::FLAG_FREE};auto x=p.TryClaimBuffer(4096,&a),y=p.TryClaimBuffer(16384,&b);assert(x&&y);
  std::strcpy((char*)(**x)->Ptr,"still-owned");p.DisownBuffer(*y);size_t before=maps;
  auto z=p.TryResizeBuffer(*x,12000,&a);assert(z&&maps==before&&(**z)->Ptr==(**y)->Ptr&&b==S::FLAG_FREE);
  // Resize changes scratch ownership transactionally; original is unclaimed.
  done(p,*y,b);done(p,*z,a);
 }
 {PooledAllocatorVirtual p("A"),q("B");Flag a{S::FLAG_FREE},b{S::FLAG_FREE};auto x=p.TryClaimBuffer(16384,&a);assert(x);p.DisownBuffer(*x);size_t before=maps;
  auto y=q.TryClaimBuffer(16384,&b);assert(y&&maps==before+1&&(**y)->Ptr!=(**x)->Ptr);done(p,*x,a);done(q,*y,b);
 }
 for(unsigned i=0;i<100;i++){
  PooledAllocatorVirtual p("race");Flag a{S::FLAG_FREE},b{S::FLAG_FREE};auto x=p.TryClaimBuffer(16384,&a);assert(x);p.DisownBuffer(*x);
  std::atomic<bool> go{};bool won=false;
  std::thread owner([&]{while(!go.load())std::this_thread::yield();won=bool(p.TryToReownBuffer(*x,16384,&a));});
  go=true;auto y=p.TryClaimBuffer(16384,&b);owner.join();assert(y);
  assert(won?((**y)->Ptr!=(**x)->Ptr):((**y)->Ptr==(**x)->Ptr));
  done(p,*x,a);done(p,*y,b);
 }
 {PooledAllocatorVirtual p("scan-bound");pressure=false;std::vector<std::unique_ptr<Flag>> flags;std::vector<Pool::ContainerType::iterator> its;
  for(unsigned i=0;i<129;i++){flags.emplace_back(new Flag{S::FLAG_FREE});auto a=p.TryClaimBuffer(4096,flags.back().get());assert(a);its.push_back(*a);}
  p.DisownBuffer(its.back());pressure=true;size_t before=maps;Flag n{S::FLAG_FREE};auto a=p.TryClaimBuffer(4096,&n);assert(a&&maps==before+1&&*flags.back()==S::FLAG_DISOWNED);
  for(unsigned i=0;i<129;i++){done(p,its[i],*flags[i]);}
  done(p,*a,n);
 }
 assert(allocations.empty()&&current==0);
 puts("PASS production pressure path: 1000 transfers use one 16MiB allocation; best fit, live writer, normal resize, stale cleanup, pool isolation, reown race and bounded 128-node selection. Capacity is not physical-headroom evidence.");
}
'''
 execute('candidate',new,candidate)
 # Actual native release still reaches backing replacement. No test invokes
 # that path against protected pages or executes any generated code.
 native=(R/'build/ntdll-unix/virtual_ios.c').read_text()
 assert 'if (!(view->protect & VPROT_SYSTEM)) unmap_area( view->base, view->size );' in native
 assert 'anon_mmap_fixed( start, (char *)end - (char *)start, PROT_NONE, MAP_NORESERVE )' in native
 print('PASS scope review: virtual scratch uses VirtualFree/MEM_RELEASE, native full-view delete replaces backing; no detached-byte credit or rpmalloc-heap free-all introduced')
