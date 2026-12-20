#!/usr/bin/env python3
"""Verify the packaged WOW64 callback continuation. No guest code is executed."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
LOOKUP = runpy.run_path(str(ROOT / "tools/check-fex-lookup-package.py"))
BASE = "Payload/Madeira.app/"
MODULE = "Source/Windows/WOW64/Module.cpp"
BRANCH = "FEXCore/Source/Interface/Core/JIT/BranchOps.cpp"
PATCH = "build/fex-compat/wow-callback-return.patch"
INPUTS = (PATCH, "tools/check-fex-lookup-package.py", "tools/check-fex-wow-return-package.py",
          "tools/build/stage-fex-compat.py", "tools/build/build-fex-pe-compat.sh")
ENTRY = b"IosWowSyscallEntry"
HANDLER = b"IosWowSyscallC"
DISPATCH = b"MadeiraWowDispatchReturn"
INIT = b"MadeiraBTCpuThreadInit"
SIMULATE = b"BTCpuSimulateImpl"
EMITTER = b"_ZN7FEXCore3CPU12Arm64JITCore10Op_SyscallEPKNS_2IR11IROp_HeaderEPNS2_11OrderedNodeE"
FUNCTIONS = (ENTRY, HANDLER, DISPATCH, INIT, SIMULATE, EMITTER)
# CpuStateFrame layout of the pinned WOW64 backend.
RETURN_SP, IN_SYSCALL, HANDLER_PTR = 0x5C0, 0x5C8, 0x630


def sha(data):
    return hashlib.sha256(data).hexdigest()


def words(code):
    return struct.unpack(f"<{len(code) // 4}I", code)


def signed(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def check_binding(rva, code, entry):
    """The thread initializer must install the specific inspected native entry."""
    addresses = {}
    for at, w in enumerate(words(code)):
        rd, rn = w & 31, (w >> 5) & 31
        if w & 0x1F000000 == 0x10000000:  # ADR or ADRP
            imm = signed(((w >> 3) & 0x1FFFFC) | ((w >> 29) & 3), 21)
            pc = rva + 4 * at
            addresses[rd] = (pc & ~4095) + 4096 * imm if w >> 31 else pc + imm
        elif w & 0xFFC00000 == 0x91000000 and rn in addresses:
            addresses[rd] = addresses[rn] + ((w >> 10) & 4095)
        elif w & 0xFFFFFC00 == 0xF9000000 | ((HANDLER_PTR // 8) << 10):
            if addresses.get(rd) == entry:
                return rva + 4 * at
        elif w & 0xFC000000 == 0x94000000:
            addresses.clear()
    raise AssertionError("missing WOW64 syscall entry binding in thread initializer")


def check_stub(rva, code, handler):
    # IosWowSyscallEntry is handwritten assembly. Only the BL relocation varies.
    w = words(code)
    assert w[:2] == (0x910003E3, 0xA9BF7BFD), "missing caller stack capture"
    assert w[2] >> 26 == 0x25 and rva + 8 + 4 * signed(w[2] & 0x3FFFFFF, 26) == handler
    assert w[3:10] == (0xA8C17BFD, 0xB5000040, 0xD65F03C0, 0x9100001F,
                       0xAA0103F0, 0xD2800001, 0xD61F0200), "stale dispatcher resume stub"


def check_handler(rva, code, dispatch):
    """Require a reachable route through the native callback to the return helper."""
    w = words(code)
    work = [(0, False)]
    seen = set()
    calls = set()
    while work:
        at, after_handler = work.pop()
        if (at, after_handler) in seen or not 0 <= at < len(w):
            continue
        seen.add((at, after_handler))
        op = w[at]
        if op & 0xFFFFFC1F in (0xD65F0000, 0xD61F0000):  # RET, BR
            continue
        if op & 0x7C000000 == 0x14000000:  # B / BL
            dest = at + signed(op & 0x3FFFFFF, 26)
            if after_handler and rva + 4 * dest == dispatch:
                calls.add(rva + 4 * at)
            if not op >> 31:
                work.append((dest, after_handler))
                continue
        if op & 0xFF000010 == 0x54000000 or op & 0x7E000000 == 0x34000000:
            work.append((at + signed((op >> 5) & 0x7FFFF, 19), after_handler))
        elif op & 0x7E000000 == 0x36000000:
            work.append((at + signed((op >> 5) & 0x3FFF, 14), after_handler))
        work.append((at + 1, after_handler or op & 0xFFFFFC1F == 0xD63F0000))  # BLR
    assert calls, "compiled syscall handler cannot reach callback resume after HandleSyscall"
    return sorted(calls)


def check_dispatch(code):
    """Verify the two exact field stores and C ABI result, tracking register copies."""
    origins = {0: "frame", 1: "dispatcher-sp", 2: "resume", 31: "zero"}
    stores = {}
    for op in words(code):
        rd, rn = op & 31, (op >> 5) & 31
        if op & 0xFFE0FFE0 == 0xAA0003E0:  # MOV Xd,Xm
            origins[rd] = origins[(op >> 16) & 31]
        elif op & 0xFFC00000 == 0xF9000000:  # STR Xt,[Xn,#imm]
            assert origins[rn] == "frame"
            offset = ((op >> 10) & 4095) * 8
            assert offset not in stores
            stores[offset] = origins[rd]
        elif op == 0xD65F03C0:
            assert stores == {RETURN_SP: "dispatcher-sp", IN_SYSCALL: "zero"}
            assert (origins[0], origins[1]) == ("dispatcher-sp", "resume")
            return
        else:
            raise AssertionError(f"unrecognized continuation helper instruction {op:08x}")
    raise AssertionError("missing continuation helper return")


def inspect(data):
    pe = struct.unpack_from("<I", data, 60)[0]
    assert struct.unpack_from("<H", data, pe + 4)[0] == 0xAA64, "expected ARM64 xtajit.dll"
    functions = LOOKUP["pe_functions"](data, FUNCTIONS)
    assert set(functions) == set(FUNCTIONS), "old or incomplete WOW64 callback implementation"
    check_stub(*functions[ENTRY], functions[HANDLER][0])
    check_dispatch(functions[DISPATCH][1])
    callsites = check_handler(*functions[HANDLER], functions[DISPATCH][0])
    binding = check_binding(*functions[INIT], functions[ENTRY][0])
    # Reject the exact pre-fix Op_Syscall even if the frontend was rebuilt.
    assert sha(functions[EMITTER][1]) != "5ea9e473a3970a497601839bec1eb681ea8ab263f30d5bd199f82654fc0a3703"
    return {"imageSHA256": sha(data), "bytes": len(data), "bindingRVA": binding,
            "dispatchCalls": callsites, "functions": {
                name.decode(): {"rva": rva, "bytes": len(code), "codeSHA256": sha(code)}
                for name, (rva, code) in functions.items()}}


def check(ipa):
    def revision(ref):
        return subprocess.check_output(["git", "rev-parse", ref], cwd=ROOT, text=True).strip()

    with zipfile.ZipFile(ipa) as z:
        dll = BASE + LOOKUP["PATHS"]["wow64"]
        receipt = BASE + LOOKUP["MANIFEST"]
        assert z.namelist().count(dll) == z.namelist().count(receipt) == 1
        data = z.read(dll)
        module = inspect(data)
        manifest = json.loads(z.read(receipt))
    assert LOOKUP["inspect"](data) == manifest["modules"]["wow64"], "stale packaged WOW64 receipt"
    report = dict(schema="madeira-wow-callback-return-v1", sourceRevision=revision("HEAD"),
                  FEX=revision("HEAD:FEX"), module=module,
                  inputs={p: sha((ROOT / p).read_bytes()) for p in INPUTS})
    for field in ("sourceRevision", "FEX"):
        assert manifest["sources"][field] == report[field], f"wrong packaged {field}"
    for path, digest in report["inputs"].items():
        if path != 'tools/check-fex-wow-return-package.py':
            assert digest == manifest["sources"]["inputs"][path], f"mismatched build input {path}"
    if (ROOT / "FEX" / MODULE).exists():
        overlay = runpy.run_path(str(ROOT / "tools/build/stage-fex-compat.py"))
        assert Path(PATCH).name in overlay["PATCHES"]
        with tempfile.TemporaryDirectory() as tmp:
            staged = Path(tmp)
            overlay["stage"](staged, ROOT / "FEX", "wow64")
            report["original"] = {p: sha((ROOT / "FEX" / p).read_bytes()) for p in (MODULE, BRANCH)}
            report["staged"] = {p: sha((staged / p).read_bytes()) for p in (MODULE, BRANCH)}
            for kind in ("original", "staged"):
                for path, expected in report[kind].items():
                    assert manifest["sources"][kind][path] == expected, f"stale {kind} {path}"
            assert DISPATCH.decode() in (staged / MODULE).read_text()
            producer = (staged / BRANCH).read_text().split("DEF_OP(Syscall) {", 1)[1].split("DEF_OP(Thunk)", 1)[0]
            assert producer.index("ReturningStackLocation") < producer.index("PushDynamicRegs(")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ipa", required=True, type=Path)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    result = check(args.ipa)
    if args.report:
        args.report.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print("PASS packaged WOW64 callback dispatcher", json.dumps(result["module"], sort_keys=True))
