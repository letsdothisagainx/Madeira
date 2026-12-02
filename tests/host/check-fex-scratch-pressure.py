#!/usr/bin/env python3
"""Compile production budget/decoder paths with owned metadata and deterministic clocks."""
from pathlib import Path
import importlib.util, os, subprocess, tempfile
R=Path(__file__).resolve().parents[2]
def module(path):
 s=importlib.util.spec_from_file_location('scratch_stage',path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def compile_run(d,name,code):
 p=d/(name+'.cpp');p.write_text(code)
 subprocess.run([os.environ.get('CXX','c++'),'-std=c++20','-Wall','-Wextra','-Werror','-Wno-unused-parameter','-fsanitize=address,undefined','-pthread',str(p),'-o',str(d/name)],check=True)
 subprocess.run([str(d/name)],check=True)
with tempfile.TemporaryDirectory() as tmp:
 d=Path(tmp);stage=d/'staged'
 subprocess.run(['python3',str(R/'tools/build/stage-fex-compat.py'),'stage',str(stage),'--backend','both'],check=True)
 alloc=(stage/'FEXCore/Source/Utils/Allocator.cpp').read_text()
 # Actual read-only native dispatch with ABI, size/version and busy contracts.
 producer=module(R/'tools/build/stage-fex-scratch-budget.py')
 native=producer.stage('NTSTATUS WINAPI NtQuerySystemInformation(unsigned class_, void* info, unsigned size, unsigned* ret_size)\n{\n    switch (class)\n    {\n    default:return -99;\n    }\n}')
 # The real source parameter is named class (C); compile that helper in C++ by
 # isolating it. Dispatch installation is checked against the real Wine source.
 helper=native[:native.index('NTSTATUS WINAPI NtQuerySystemInformation(')]
 helper=helper.replace('__attribute__((weak_import))','')
 compile_run(d,'native',r'''
#include <cstdint>
#include <cassert>
#include <cstring>
using UINT64=uint64_t;using ULONG=unsigned;using NTSTATUS=int;
#define C_ASSERT(x) static_assert(x)
#define STATUS_SUCCESS 0
#define STATUS_INFO_LENGTH_MISMATCH -1
#define STATUS_INVALID_PARAMETER -2
#define STATUS_NOT_SUPPORTED -3
static bool valid;static unsigned calls;
int madeira_private_commit_budget(UINT64* available,UINT64* floor){calls++;*available=450ull<<20;*floor=192ull<<20;return valid;}
'''+helper.replace('!madeira_private_commit_budget || ','')+r'''
int main(){struct Row{unsigned size,version;uint64_t available,floor;} row{24,1,0,0};
 assert(ios_fex_scratch_budget_v1(nullptr,24)==-1);
 assert(ios_fex_scratch_budget_v1(&row,23)==-1);
 row.version=2;assert(ios_fex_scratch_budget_v1(&row,24)==-2&&calls==0);
 row.version=1;assert(ios_fex_scratch_budget_v1(&row,24)==-3);
 valid=true;assert(ios_fex_scratch_budget_v1(&row,24)==0&&row.available==(450ull<<20)&&row.floor==(192ull<<20));
}
''')
 src=(R/'wine/dlls/ntdll/unix/system.c').read_text()
 staged_native=producer.stage(src)
 assert staged_native.count('ios_fex_scratch_budget_v1(info,size)')==1
 assert 'if ((unsigned)class==0xf010)' in staged_native
 build=(R/'build/ntdll-unix/build.sh').read_text()
 assert build.index('stage-fex-scratch-budget.py') < build.index('compile_one "$OBJ_DIR/system_ios.c" "system"')
 # Actual PE client: global 100 ms query bound, unknown expires, hysteresis,
 # current real floor and no capacity release counted as physical savings.
 client=alloc[alloc.index('extern "C" { uint64_t MadeiraScratchPressureABIV1'):alloc.rindex('#endif')]
 client=client.replace('using Clock = std::chrono::steady_clock;','using Clock = FakeClock;')
 compile_run(d,'client',r'''
#include <cstdint>
#include <cstddef>
#include <atomic>
#include <chrono>
#include <algorithm>
#include <cassert>
static int64_t now=1;static uint64_t available=1024ull<<20,floor_value=192ull<<20;static unsigned calls;static bool valid=true;
struct FakeClock{static auto now(){return std::chrono::time_point<FakeClock,std::chrono::nanoseconds>(std::chrono::nanoseconds(::now));}};
enum class SYSTEM_INFORMATION_CLASS:unsigned{};
int NtQuerySystemInformation(SYSTEM_INFORMATION_CLASS cls,void* ptr,unsigned len,void*){
 assert((unsigned)cls==0xf010&&len==24);calls++;
 struct Row{uint32_t size,version;uint64_t available,floor;};auto& r=*(Row*)ptr;assert(r.size==24&&r.version==1);
 r.available=available;r.floor=floor_value;return valid?0:-1;
}
namespace LogMan::Msg{template<class...T>void EFmt(T...){}}
'''+client+r'''
int main(){using namespace FEXCore::Utils;
 assert(!CompilerScratchUnderPressure());for(int i=0;i<10000;i++)assert(!CompilerScratchUnderPressure());assert(calls==1);
 now+=100000000;available=512ull<<20;assert(CompilerScratchUnderPressure());
 now+=100000000;available=639ull<<20;assert(CompilerScratchUnderPressure());
 CompilerScratchReturned(16<<20);now+=100000000;available=640ull<<20;assert(!CompilerScratchUnderPressure());
 now+=100000000;available=500ull<<20;assert(CompilerScratchUnderPressure());
 valid=false;now+=600000000;assert(!CompilerScratchUnderPressure());
 valid=true;now+=100000000;available=800ull<<20;floor_value=450ull<<20;assert(CompilerScratchUnderPressure());
}
''')
 # Actual decoder entry prefix with only the platform/metadata substituted.
 front=(stage/'FEXCore/Source/Interface/Core/Frontend.cpp').read_text()
 prep=front[front.index('bool Decoder::TryPrepareBuffer() {'):front.index('bool Decoder::CheckRangeExecutable(')]
 prep=prep.replace('bool Decoder::TryPrepareBuffer()', 'bool prepare()')
 assert 'TryPrepareBuffer();' in (stage/'FEXCore/Source/Interface/Core/Frontend.h').read_text()
 prefix=front[front.index('  BlockInfo.TotalInstructionCount = 0;',front.index('void Decoder::DecodeInstructionsAtEntry')):front.index('  // Decode operating mode',front.index('void Decoder::DecodeInstructionsAtEntry'))]
 assert 'DecodedSize >= MaxInst || DecodedSize >= DefaultDecodedBufferSize || TotalInstructions >= MaxInst' in front
 compile_run(d,'decoder',r'''
#include <algorithm>
#include <cstdint>
#include <cassert>
#include <vector>
#include <cstddef>
#include <optional>
namespace FEXCore::X86Tables{struct DecodedInst{char data[128];};}
struct DecoderFixture {
 struct {int TotalInstructionCount;std::vector<int> Blocks;} BlockInfo;
 std::vector<int> VisitedBlocks;uint64_t DecodedSize,MaxCondBranchForward,MaxCondBranchBackwards;
 struct ConfigValue{struct {uint64_t MaxInstPerBlock=1024;} Config;} ctx;ConfigValue* CTX=&ctx;
 struct {struct Info{void* Ptr;};size_t bytes=0;bool fail=false;
 std::optional<Info> TryReownOrClaimBufferWithSize(size_t n){if(fail)return {};bytes=std::max(bytes,n);return Info{nullptr};}
 void* ReownOrClaimBuffer(size_t n){return TryReownOrClaimBufferWithSize(n)->Ptr;}} PoolObject;
 void* DecodedBuffer;static constexpr uint64_t DefaultDecodedBufferSize=65536;
'''+prep+r'''
 size_t begin(uint64_t MaxInst){
'''+prefix+r'''
 return PoolObject.bytes;}
};
int main(){DecoderFixture d;using FEXCore::X86Tables::DecodedInst;
 d.PoolObject.fail=true;assert(!d.prepare()&&d.PoolObject.bytes==0);d.PoolObject.fail=false;
 assert(d.prepare()&&d.PoolObject.bytes==1024*sizeof(DecodedInst));
 assert(d.begin(0)==1024*sizeof(DecodedInst));

 for(uint64_t n:{0ull,1ull,16ull,1024ull,65536ull,999999ull}){
  DecoderFixture selected;auto bytes=selected.begin(n);auto effective=n?n:1024;auto limit=std::max<uint64_t>(1,std::min<uint64_t>(effective,65536));
  assert(bytes==sizeof(DecodedInst)*limit);
 }
 DecoderFixture small,big;assert(small.begin(1024)*64==big.begin(65536)); // Reserve only enforced bound, never truncate decoding.
}
''')
 print('PASS actual scratch budget dispatch/client: fixed-width ABI, busy/unknown, 100ms query bound, hysteresis, real floor; actual first-dispatch preparer and decoder entry share the resolved instruction bound before publishing pointers')
