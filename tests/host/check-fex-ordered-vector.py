#!/usr/bin/env python3
"""Check ordered vector IR through the staged FEX AArch64 emitter.

The installed c1d2f679 overlay used the unmodified pinned MemoryOps.cpp.
Both sides compile the entire production LoadMemTSO and StoreMemTSO methods
and real CodeEmitter. Context flags, input IR, register assignment and the
no-offset address are fixtures. The emitted bytes are data, never executed.
"""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
MEMORY = Path("FEXCore/Source/Interface/Core/JIT/MemoryOps.cpp")
BASELINE = "b84d753ccfe61f02ff4925a161a557171d686db104cdeb63440e17fdc2fbe70d"


def methods(path):
    text = path.read_text()
    bodies = []
    for name in ("LoadMemTSO", "StoreMemTSO"):
        start = text.index(f"DEF_OP({name}) {{")
        bodies.append(text[start:text.index("\n}\n", start) + 3])
    return "\n".join(bodies)


DRIVER = r"""
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <CodeEmitter/Emitter.h>

namespace IR {
enum class RegClass {GPR, FPR};
enum class OpSize {i8Bit, i16Bit, i32Bit, i64Bit, i128Bit, i256Bit};
enum class MemOffsetType {SXTX};
struct Ref {
    unsigned reg;
    bool IsInvalid() const {return reg == 0;}
};
struct Operation {
    RegClass Class;
    Ref Addr{3}, Value{5}, Offset{0};
    unsigned OffsetScale = 1;
    MemOffsetType OffsetType = MemOffsetType::SXTX;
};
using IROp_StoreMemTSO = Operation;
using IROp_LoadMemTSO = Operation;
struct Header {
    OpSize Size;
    Operation op;
    template<typename T> const T* C() const {return &op;}
};
}

struct Context {
    bool vector, pair;
    struct {bool SupportsRCPC, SupportsTSOImm9;} HostFeatures;
    bool IsVectorAtomicTSOEnabled() const {return vector;}
    bool MadeiraPairOrderingEnabled() const {return pair;}
};
struct Fixture : ARMEmitter::Emitter {
    Context* CTX;
    Fixture(Context* ctx, uint32_t* words, size_t bytes)
        : Emitter(reinterpret_cast<uint8_t*>(words), bytes), CTX(ctx) {}
    ARMEmitter::Register GetReg(IR::Ref r) {return ARMEmitter::Register(r.reg);}
    ARMEmitter::Register GetZeroableReg(IR::Ref r) {return GetReg(r);}
    ARMEmitter::VRegister GetVReg(IR::Ref r) {return ARMEmitter::VRegister(r.reg);}
    bool IsInlineConstant(IR::Ref, uint64_t*) {return false;}
    ARMEmitter::ExtendedMemOperand GenerateMemOperand(IR::OpSize, ARMEmitter::Register base,
            IR::Ref offset, IR::MemOffsetType, unsigned scale) {
        assert(offset.IsInvalid() && scale == 1);
        return {base.X(), ARMEmitter::IndexType::OFFSET, 0};
    }
    // SVE256 is outside this fixture. Keep the original branch compiled.
    static constexpr bool HostSupportsSVE256 = false;
    static constexpr auto PRED_TMP_32B = ARMEmitter::PReg::p7;
    ARMEmitter::SVEMemOperand GenerateSVEMemOperand(IR::OpSize, ARMEmitter::Register base,
            IR::Ref, IR::MemOffsetType, unsigned) {
        assert(false);
        return {base.X(), int32_t{0}};
    }
};
#define DEF_OP(name) void name(const IR::Header* IROp, [[maybe_unused]] IR::Ref Node)
#define _WIN32 1
#define FEX_IOS_HOST 1
#define ARCHITECTURE_arm64ec 1
struct Installed : Fixture {
    using Fixture::Fixture;
    @BASELINE@
};
struct Candidate : Fixture {
    using Fixture::Fixture;
    @CANDIDATE@
};
#undef ARCHITECTURE_arm64ec
struct OtherFrontend : Fixture {
    using Fixture::Fixture;
    @CANDIDATE@
};

template<typename JIT>
static void expect(Context& ctx, bool load, IR::Header op, std::initializer_list<uint32_t> expected) {
    alignas(16) uint32_t words[4] {};
    JIT jit(&ctx, words, sizeof(words));
    if (load) jit.LoadMemTSO(&op, {5});
    else jit.StoreMemTSO(&op, {5});
    assert(jit.GetCursorOffset() == 4 * expected.size());
    assert(!memcmp(words, expected.begin(), 4 * expected.size()));
}

template<typename JIT>
static void check(Context& ctx, bool ordered) {
    constexpr uint32_t ishld = 0xd50339bf, ish = 0xd5033bbf, nop = 0xd503201f;
    for (bool quad : {false, true}) {
        IR::Header vector{quad ? IR::OpSize::i128Bit : IR::OpSize::i64Bit, {IR::RegClass::FPR}};
        // LDR/STR Q5 or D5, [X3]. The barrier must be on the correct side.
        const auto ldr = quad ? 0x3dc00065u : 0xfd400065u;
        const auto str = quad ? 0x3d800065u : 0xfd000065u;
        if (ordered) {
            expect<JIT>(ctx, true, vector, {ldr, ishld});
            expect<JIT>(ctx, false, vector, {ish, str});
        } else {
            expect<JIT>(ctx, true, vector, {ldr});
            expect<JIT>(ctx, false, vector, {str});
        }
    }
    // X5, [X3]. Preserve LDAR, LDAPR, LDAPUR, STLR, STLUR and their NOP slots.
    IR::Header scalar{IR::OpSize::i64Bit, {IR::RegClass::GPR}};
    const auto load = ctx.HostFeatures.SupportsTSOImm9 ? 0xd9400065u :
                      ctx.HostFeatures.SupportsRCPC ? 0xf8bfc065u : 0xc8dffc65u;
    const auto store = ctx.HostFeatures.SupportsTSOImm9 ? 0xd9000065u : 0xc89ffc65u;
    expect<JIT>(ctx, true, scalar, {load, nop});
    expect<JIT>(ctx, false, scalar, {nop, store});
}

int main() {
    for (bool vector : {false, true}) {
        for (bool pair : {false, true}) {
            for (unsigned features = 0; features < 3; ++features) {
                Context ctx{vector, pair, {features > 0, features == 2}};
                check<Installed>(ctx, vector);
                check<Candidate>(ctx, vector || pair);
                check<OtherFrontend>(ctx, vector);
            }
        }
    }
    puts("PASS forced 128/64-bit vector TSO, global vector off: c1d2f679 LDR/STR, "
         "ordered ARM64EC LDR + DMB ISHLD and DMB ISH + STR");
    puts("PASS unchanged global vector-on, policy-off, non-EC, scalar acquire/release and backpatch slots");
}
"""


def main():
    pinned = ROOT / "FEX" / MEMORY
    assert hashlib.sha256(pinned.read_bytes()).hexdigest() == BASELINE
    with tempfile.TemporaryDirectory(prefix="madeira-fex-ordered-") as tmp:
        work = Path(tmp)
        stage = work / "stage"
        subprocess.run(["python3", str(ROOT / "tools/build/stage-fex-compat.py"),
                        "stage", str(stage), "--backend", "arm64ec"], check=True)
        stubs = work / "include/FEXCore"
        (stubs / "fextl").mkdir(parents=True)
        (stubs / "Utils").mkdir()
        (stubs / "fextl/vector.h").write_text(
            "#pragma once\n#include <vector>\nnamespace fextl {using std::vector;}\n")
        (stubs / "Utils/LogManager.h").write_text(
            "#pragma once\n#include <cassert>\n#define LOGMAN_THROW_A_FMT(c,...) assert(c)\n"
            "#define LOGMAN_MSG_A_FMT(...) assert(false)\n")
        cpp, exe = work / "ordered.cpp", work / "ordered"
        cpp.write_text(DRIVER.replace("@BASELINE@", methods(pinned))
                       .replace("@CANDIDATE@", methods(stage / MEMORY)))
        includes = [work / "include", ROOT / "FEX/FEXCore/include",
                    ROOT / "FEX/CodeEmitter", ROOT / "FEX/FEXHeaderUtils"]
        subprocess.run([os.environ.get("CXX", "c++"), "-std=c++20", "-O2", "-Wall", "-Wextra",
                        "-Werror", "-Wno-unused-parameter", *["-I" + str(p) for p in includes],
                        str(cpp), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    main()
