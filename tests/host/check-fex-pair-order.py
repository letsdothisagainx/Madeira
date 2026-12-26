#!/usr/bin/env python3
"""Compare the shipped and staged FEX dispatch loops on owned decoded units.

Use the real X86Tables, metadata cursor, force selection, and opcode builder
memory routing. Stub the range container, configuration, decoded operands,
address materialization and final IR sink. The companion emitter fixture
checks the resulting ordered operations through the real ARM64 CodeEmitter.
"""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
CORE = Path('FEXCore/Source/Interface/Core')
OLD = '07d532d4bc2c4ccf7a7e55c09b6800cf58cb2df080b64320a9aac2cf92800c5e'


def section(s, start, stop):
    a = s.index(start)
    return s[a:s.index(stop, a)]


def dispatch(s):
    return (section(s, '    auto CodeBlocks =', '    /* perf-silenced GenerateIR Blocks log') +
            'for(const auto &Block:*CodeBlocks){\n' +
            section(s, '      bool BlockInForceTSOValidRange', '      // Set the block entry point') +
            '''uint64_t BlockInstructionsLength=0;
            for (uint64_t i=0; i<Block.NumInstructions; ++i) {
              auto InstAddress=Block.Entry+BlockInstructionsLength;
              auto DecodedInfo=&Block.DecodedInstructions[i];
              if (!DecodedInfo->TableInfo) continue;
            ''' +
            section(s, '          IR::ForceTSOMode ForceTSO =', '          std::invoke(Fn,') +
            '''Thread->OpDispatcher->observe();
               BlockInstructionsLength+=DecodedInfo->InstSize;
            ''' +
            section(s, '            // Walk InstForceTSOIt forward', '\n          }') + '\n}}')


DRIVER = r"""
#include <algorithm>
#include <cassert>
#include <compare>
#include <cstdio>
#include <set>
#include <thread>
#include <vector>
#define ERROR_AND_DIE_FMT(...) assert(false)
#include "X86Tables/X86Tables.h"
namespace FEXCore {
namespace fextl = std;
namespace Frontend {
struct Decoder {
@DECODE@
};
}
namespace X86State { constexpr uint8_t REG_RSP = 4; }
namespace Context {
struct Context {};
struct ContextImpl:Context {
    bool MadeiraPairOrdering=false, scalar=true;
    struct {bool SupportsTSOImm9=false;} HostFeatures;
    bool IsAtomicTSOEnabled() const {return scalar;}
    bool IsVectorAtomicTSOEnabled() const {return false;}
    @ENABLE@
    bool MadeiraPairOrderingEnabled() const;
};
}
namespace IR {
@ENUM@
@ACCESS@
enum class MemOffsetType {SXTX};
enum class RegClass {GPR,FPR};
enum class OpSize {i8Bit,i64Bit,i128Bit};
struct AddressMode {bool NonTSO=false; int Base=1, Index=0, IndexType=0, IndexScale=1;};
using Ref=int;
class OpDispatchBuilder {
public:
    Context::ContextImpl* CTX;
    ForceTSOMode ForceTSO{};
    std::vector<int> rows;
    struct {bool On=false;} IosXl;
    void CMPXCHGPairOp(X86Tables::DecodedOp) {}
    void Other(X86Tables::DecodedOp) {}
    @SET@
    @NON@
    @ENABLED@
    int Invalid(){return 0;}
    int IosXlate(int ea){return ea;}
    int GetGPROpSize(){return 8;}
    template<class... T> int LoadEffectiveAddress(T...){return 1;}
    template<class... T> AddressMode SelectAddressMode(OpDispatchBuilder*,AddressMode a,T...){return a;}
    template<class... T> int _LoadMemTSO(T...){return 1;}
    template<class... T> int _LoadMem(T...){return 0;}
    template<class... T> int _StoreMemTSO(T...){return 1;}
    template<class... T> int _StoreMem(T...){return 0;}
    @LOAD@
    @STORE@
    void observe() {
        AddressMode data{}, stack{IsNonTSOReg(MemoryAccessType::DEFAULT,X86State::REG_RSP)}, stream{true};
        assert(!_LoadMemAutoTSO(RegClass::FPR,OpSize::i128Bit,stack));
        assert(!_StoreMemAutoTSO(RegClass::GPR,OpSize::i64Bit,stream,1));
        rows.push_back(_LoadMemAutoTSO(RegClass::GPR,OpSize::i64Bit,data)
            + 2*_LoadMemAutoTSO(RegClass::FPR,OpSize::i128Bit,data)
            + 4*_StoreMemAutoTSO(RegClass::GPR,OpSize::i64Bit,data,1)
            + 8*_StoreMemAutoTSO(RegClass::FPR,OpSize::i128Bit,data,1));
    }
};
}
namespace Context {
@HELPERS@
using Unit=Frontend::Decoder::DecodedBlockInformation;
struct Runner: ContextImpl {
    struct {bool Contains(std::pair<uint64_t,uint64_t>){return true;}} ForceTSOValidRanges;
    std::set<uint64_t> ForceTSOInstructions;
    IR::OpDispatchBuilder builder{this};
    struct ThreadState {IR::OpDispatchBuilder* OpDispatcher;};
    ThreadState state{&builder};
    ThreadState* Thread=&state;
    void baseline(const Unit* BlockInfo){ @OLD@ }
    void candidate(const Unit* BlockInfo){ @NEW@ }
};
}
}
using namespace FEXCore;
using namespace X86Tables;
using namespace DecodeFlags;
using Rows=std::vector<int>;
void trial(){
    X86InstInfo pair{}, mov{};
    pair.OpcodeDispatcher.OpDispatch=&IR::OpDispatchBuilder::CMPXCHGPairOp;
    mov.OpcodeDispatcher.OpDispatch=&IR::OpDispatchBuilder::Other;
    DecodedInst read[2]{}, update[2]{};
    for(auto i:{read,read+1,update,update+1}){i->InstSize=4; i->TableInfo=&mov;}
    auto& op=update[1];
    op.TableInfo=&pair;
    op.Flags=FLAG_LOCK|FLAG_REX_WIDENING;
    Context::Unit unit{};
    unit.Is64BitMode=true;
    unit.Blocks={{100,8,2,read},{200,8,2,update}};
    Context::Runner r;
    // A mixed metadata range and a non-listed pointer read before the pair.
    r.ForceTSOInstructions={100,204};
    auto check=[&](Rows expected,bool old=false){
        r.builder.rows.clear();
        if (old) r.baseline(&unit); else r.candidate(&unit);
        assert(r.builder.rows==expected);
    };
    const Rows weak{15,0,0,15}, ordered{15,15,15,15};
    check(weak,true);
    check(weak); // no opt-in
    Context::MadeiraEnablePairOrdering(&r);
    check(ordered);
    r.builder.IosXl.On=true;
    check(ordered);
    r.builder.IosXl.On=false;
    for (auto flags:{FLAG_LOCK,FLAG_REX_WIDENING,0u}){op.Flags=flags;check(weak);}
    op.Flags=FLAG_LOCK|FLAG_REX_WIDENING;
    op.TableInfo=&mov; check(weak); op.TableInfo=&pair;
    unit.Is64BitMode=false; check(weak); unit.Is64BitMode=true;
    r.scalar=false; check(weak); r.scalar=true;
    r.ForceTSOInstructions.clear();
    check(ordered); // lower_bound is end
    op.Flags=0;
    check({5,5,5,5}); // ordinary vector traffic remains unordered
    read[0].Flags=FLAG_FORCE_TSO;
    check({15,5,5,5});
    op.Flags=FLAG_LOCK|FLAG_REX_WIDENING;
    unit.Blocks[1].NumInstructions=1;
    check({15,5,5}); // the pair outside the unit does not count
    unit.Blocks[1].NumInstructions=2;
    check(ordered);
    op.TableInfo=nullptr;
    check({15,5,5});
    unit.Blocks.clear();check({});
}
int main(){
    std::thread peer([]{for(int i=0;i<100;i++) trial();});
    for(int i=0;i<100;i++) trial();
    peer.join();
    puts("PASS mixed volatile metadata, c1d2f679 disables shared pointer ordering, candidate orders both predecessor and pair blocks");
    puts("PASS unrelated contexts, scalar default, stack/stream exclusions, mode/dispatch guards, empty metadata, concurrent units");
}
"""

with tempfile.TemporaryDirectory(prefix='pair-order-') as td:
    tmp = Path(td)
    stage = tmp/'staged'
    subprocess.run(['python3', ROOT/'tools/build/stage-fex-compat.py', 'stage', stage, '--backend', 'arm64ec'], check=True)
    new = (stage/CORE/'Core.cpp').read_text()
    front = (stage/CORE/'Frontend.h').read_text()
    ctx = (stage/CORE.parent/'Context/Context.h').read_text()
    mod = (stage/'Source/Windows/ARM64EC/Module.cpp').read_text()
    assert mod.index('if (MadeiraCS2TSO && CTX)') < mod.index('MadeiraEnablePairOrdering(CTX.get())') < mod.index('CTX->InitCore()')
    assert new.index('SetForceTSO(IR::ForceTSOMode::NoOverride)') < new.index('Handler->second.Handler(GuestRIP')
    # Reverse only the new patch. Require byte identity with the old staged dispatcher.
    subprocess.run(['git', '-C', stage, '--work-tree='+str(stage), 'apply', '-R',
                    ROOT/'build/fex-compat/cs2-pair-order.patch'], check=True)
    frozen = (stage/CORE/'Core.cpp').read_bytes()
    assert hashlib.sha256(frozen).hexdigest() == OLD
    op = (ROOT/'FEX'/CORE/'OpcodeDispatcher.h').read_text()
    def method(sig):
        return section(op, sig, '\n  }')+'\n  }'
    substitutions = {
        'DECODE': section(front, '  enum class DecodedBlockStatus', '  Decoder('),
        'ENUM': section(op, 'enum class ForceTSOMode', '\n};')+'\n};',
        'ACCESS': section(op, 'enum class MemoryAccessType', '\n};')+'\n};',
        'SET': method('void SetForceTSO('),
        'ENABLED': method('bool IsTSOEnabled('),
        'NON': method('static bool IsNonTSOReg('),
        'LOAD': method('Ref _LoadMemAutoTSO(RegClass Class, OpSize Size, const AddressMode&'),
        'STORE': method('Ref _StoreMemAutoTSO(RegClass Class, OpSize Size, const AddressMode&'),
        'ENABLE': section(ctx, 'void EnableMadeiraPairOrdering()', '  bool MadeiraPairOrderingEnabled()'),
        'HELPERS': section(new, 'extern "C" __attribute__((noinline)) void MadeiraEnablePairOrdering', '\n#endif'),
        'NEW': dispatch(new), 'OLD': dispatch(frozen.decode())
    }
    for key,value in substitutions.items():
        DRIVER = DRIVER.replace('@'+key+'@', value)
    stub = tmp/'FEXCore/Utils'
    stub.mkdir(parents=True)
    (stub/'EnumUtils.h').write_text('#define FEX_DEFINE_ENUM_FMT_PASSTHROUGH(...)\n')
    (stub/'LogManager.h').write_text('#define LOGMAN_MSG_A_FMT(...) assert(false)\n#define LOGMAN_THROW_A_FMT(a,...) assert(a)\n')
    (tmp/'check.cpp').write_text(DRIVER)
    subprocess.run([os.environ.get('CXX','c++'),'-O2','-std=c++20','-pthread','-D_GLIBCXX_ASSERTIONS',
                    '-DFEX_IOS_HOST=1','-DARCHITECTURE_arm64ec=1','-I',tmp,'-I',ROOT/'FEX'/CORE,
                    tmp/'check.cpp','-o',tmp/'check'], check=True)
    subprocess.run([tmp/'check'],check=True)
