#!/usr/bin/env python3
"""Run the old and staged WOW64 syscall wrappers across nested callback returns.

The scheduler, register emitter and Windows calls are adapters. No translated
instructions are executed. A shared_ptr models retiring a code buffer, and a
weak_ptr observes whether a direct continuation would still own its code.
"""
import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
MODULE = 'Source/Windows/WOW64/Module.cpp'
EMITTER = 'FEXCore/Source/Interface/Core/JIT/BranchOps.cpp'
SPEC = importlib.util.spec_from_file_location('stage', ROOT / 'tools/build/stage-fex-compat.py')
stage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(stage)


def cut(source, start, end):
    a = source.index(start)
    return source[a:source.index(end, a)]


def fixture(directory, updated):
    patches = stage.PATCHES
    try:
        if not updated:
            stage.PATCHES = tuple(p for p in patches if p != 'wow-callback-return.patch')
        stage.stage(directory, ROOT / 'FEX', 'wow64')
    finally:
        stage.PATCHES = patches
    mod = (directory / MODULE).read_text()
    emitter = (directory / EMITTER).read_text()
    if not updated:
        assert hashlib.sha256(mod.encode()).hexdigest() == '094208008762b7ab7faca385134bde433a3a8dde60e7043745544723a0d26a9c'
        assert hashlib.sha256(emitter.encode()).hexdigest() == '5d2986788b70b3fde27b9354722ec69dce99f9e7d6cd0da54866142b519e3918'
    else:
        init = cut(mod, 'NTSTATUS WINAPI MadeiraBTCpuThreadInit(', 'void BTCpuThreadInit(')
        assert init.index('Pointers.SyscallHandlerFunc = reinterpret_cast<uint64_t>(&IosWowSyscallEntry)') < init.index('if (IosWowSweepEnabled())')
        assert 'constexpr auto TMP1 = ARMEmitter::XReg::x0;' in (ROOT / 'FEX/FEXCore/Source/Interface/Core/ArchHelpers/Arm64Emitter.h').read_text()
    # Compile the actual prologue generation with an arithmetic emitter that
    # records its stores. The dynamic saves and syscall arguments follow it.
    prologue = cut(emitter, '// X2: Pointer to SyscallArguments', 'PushDynamicRegs(TMP1);')
    parking = cut(mod, 'static void IosWowPark(', '\n#endif')
    simulate = cut(mod, 'extern "C" void BTCpuSimulateImpl(CONTEXT* entry_context) {', '\n}') + '\n}'
    source = (PRELUDE + cut(mod, 'struct FrontendThreadData {', 'class WowSyscallHandler;')
              + ADAPTER + prologue + '\n}\n' + parking.replace('__asm volatile("yield");', 'assert(false);')
              + '\n' + simulate + '\n' + cut(mod, 'struct IosSyscallResume {', '// Same arguments as SyscallHandler::HandleSyscall')
              + TEST)
    cpp = directory / 'callback.cpp'
    cpp.write_text(source)
    compiler = os.environ.get('CXX', 'c++')
    flags = ['-std=c++20', '-O1', '-g', '-DFEX_IOS_HOST', '-DUPDATED=' + str(int(updated)),
             '-I', str(ROOT / 'build/fex-compat'), '-fsanitize=address,undefined', '-fno-omit-frame-pointer']
    if sys.platform.startswith('linux'):
        flags.append('-no-pie')
    binary = directory / 'callback'
    subprocess.run([compiler, *flags, str(cpp), '-o', str(binary)], check=True)
    subprocess.run([str(binary)], check=True)


PRELUDE = r"""
#include "native_diagnostics.h"
#include <cassert>
#include <cstdio>
#include <memory>
#include <functional>
namespace LogMan::Msg { template<typename... T> void EFmt(const char*, T...) {} }
namespace FEXCore::Core {
struct CpuStateFrame {
  uint64_t ReturningStackLocation{}, InSyscallInfo{};
  struct { uint64_t DispatcherLoopTopFillSRA{0x1234000}; } Pointers;
  struct { uint64_t rip{}, callret_sp{123}; } State;
};
}
using Frame = FEXCore::Core::CpuStateFrame;
namespace FEXCore::HLE {
struct SyscallArguments {};
enum class SyscallOSABI { OS_GENERIC };
struct SyscallHandler {
  std::function<void()> f;
  void HandleSyscall(Frame* frame, SyscallArguments*) {
    f();
    frame->State.rip = 0x401004;
  }
  auto GetOSABI() { return SyscallOSABI::OS_GENERIC; }
};
}
"""

ADAPTER = r"""
using Handler = FEXCore::HLE::SyscallHandler;
struct CONTEXT {};
static Frame frame;
static FrontendThreadData td;
static uint64_t IosCodeBufferSweepGate;
struct Thread { Frame* CurrentFrame{&frame}; } thread;
static auto GetFrontendThreadData(Thread*) { return &td; }
struct TLSAdapter {
  Thread* ThreadState() const { return &thread; }
  CONTEXT*& EntryContext() const { static CONTEXT* entry; return entry; }
  uint64_t& CachedCallRetSp() const { static uint64_t sp; return sp; }
};
static TLSAdapter GetTLS() { return {}; }
static void MadeiraPrepareFirstDispatch() {}
namespace Context { struct ScopedJITContextLock { ScopedJITContextLock(TLSAdapter) {} }; }
static std::shared_ptr<unsigned> code;
static Handler handler;
struct ContextAdapter {
  Handler* SyscallHandler{&handler};
  void ExecuteThread(Thread*) {
    assert(td.IosInSim);
    frame.ReturningStackLocation = 0x50000; // nested dispatcher overwrites state
    code = std::make_shared<unsigned>(*code + 1); // owner compiles into a new generation
  }
} ctx;
static auto* CTX = &ctx;
namespace ARMEmitter {
enum class Size { i64Bit };
enum class Reg { rsp, r0 };
using XReg = Reg;
enum class ExtendedType { LSL_64 };
static bool IsImmAddSub(uint32_t n) { return n < 4096; }
}
constexpr auto TMP1=ARMEmitter::Reg::r0;
static uint64_t reg, sp;
static Frame* STATE=&frame;
static void LoadConstant(ARMEmitter::Size, ARMEmitter::Reg, uint32_t n) { reg=n; }
static void add(ARMEmitter::Size, ARMEmitter::Reg rd, ARMEmitter::Reg rn, uint32_t n) {
  assert(rd==TMP1 && rn==ARMEmitter::Reg::rsp); reg=sp+n;
}
static void add(ARMEmitter::Size size, ARMEmitter::Reg rd, ARMEmitter::Reg rn, ARMEmitter::Reg rm, ARMEmitter::ExtendedType, int shift) {
  assert(rm==TMP1 && shift==0); add(size,rd,rn,reg);
}
static void str(ARMEmitter::Reg r, Frame* f, size_t off) {
  assert(r==TMP1 && off==offsetof(Frame,ReturningStackLocation)); f->ReturningStackLocation=reg;
}
static constexpr uint32_t MaxSpillSlotSize=32;
static void emit(uint32_t SpillSlots) {
"""

TEST = r"""
static CONTEXT callback;
static FEXCore::HLE::SyscallArguments args;
static unsigned lost, safe;
static void run(bool enabled, unsigned slots, bool moved, bool reenter, bool nested) {
  td = {};
  td.IosSweepRegistered=enabled;
  frame={};
  const uint64_t outer=0x90000;
  sp=outer-slots*MaxSpillSlotSize;
  const auto caller=sp-0x200;
  const bool stale=slots!=0;
  frame.ReturningStackLocation=stale ? 0x60000 : outer;
  frame.InSyscallInfo=0xffff;
  emit(slots);
  const bool arm=enabled && (!stale || UPDATED) && outer-caller<=0x2000;
  code=std::make_shared<unsigned>(1);
  std::weak_ptr<unsigned> continuation=code;
  Handler h{[&]{
    assert(td.IosSyscallDepth==1 && td.IosSyscallArmed==arm);
    IosWowPark(&td);
    assert(bool(td.IosInSim)!=arm);
    if (moved) { assert(arm); code=std::make_shared<unsigned>(2); td.IosMigrated=1; }
    if (reenter) {
      BTCpuSimulateImpl(&callback);
      if (nested) {
        sp=0x50000;
        emit(0);
        Handler inner{[&]{
          assert(td.IosSyscallDepth==2 && !td.IosSyscallArmed);
          IosWowPark(&td);
          assert(td.IosInSim);
          BTCpuSimulateImpl(&callback);
          frame.ReturningStackLocation=0x30000;
          IosWowUnpark(&td);
        }};
        auto n=IosWowSyscallC(&inner,&frame,&args,sp-0x200);
        assert(td.IosSyscallDepth==1 && bool(td.IosMigrated)==moved);
        if (UPDATED) assert(n.NewSP==sp && n.Target==0x1234000 && frame.ReturningStackLocation==sp);
        else assert(!n.NewSP);
      }
      // CallbackReturn may leave the deeper syscall without a C++ epilogue.
      td.IosSyscallDepth=3; td.IosSyscallArmed=false;
    }
    IosWowUnpark(&td);
  }};
  auto r=IosWowSyscallC(&h,&frame,&args,caller);
  assert(!td.IosSyscallDepth && !td.IosSyscallArmed && !td.IosMigrated && td.IosInSim);
  assert(frame.State.rip==0x401004);
  if (moved || (UPDATED && reenter)) {
    assert(continuation.expired() && r.NewSP==outer && r.Target==0x1234000);
    assert(frame.ReturningStackLocation==outer && frame.InSyscallInfo==0);
    if (!moved) ++safe;
  } else {
    assert(!r.NewSP && !r.Target && continuation.expired()==reenter);
    if (reenter) ++lost;
  }
}
int main() {
  for (bool enabled : {false,true}) for (unsigned slots : {0u, 6u, 300u}) {
    run(enabled,slots,false,false,false);
    run(enabled,slots,false,true,false);
    run(enabled,slots,false,true,true);
  }
  run(true,0,true,false,false);
  run(true,0,true,true,true);
  assert(lost==(UPDATED?0:12) && safe==(UPDATED?12:0));
  std::printf("%s self-rotation cases: %u expired direct continuations, %u dispatcher resumes\n",
              UPDATED?"candidate":"8ceb8610",lost,safe);
}
"""

with tempfile.TemporaryDirectory() as tmp:
    for changed in (False, True):
        fixture(Path(tmp) / ('new' if changed else 'installed'), changed)
