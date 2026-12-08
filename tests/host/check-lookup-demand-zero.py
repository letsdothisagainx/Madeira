#!/usr/bin/env python3
"""Execute staged LookupCache + Windows allocator + Wine fresh placement extracts.
Adapters supply config/container/OS bookkeeping, not lookup or initialization logic.
No guest/captured instructions or fault experiments. Measure before content checks.
"""
import argparse, importlib.util, json, os, platform, re, statistics, subprocess, tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('callret_extract',R/'tests/host/check-callret-demand-zero.py');extract=importlib.util.module_from_spec(spec);spec.loader.exec_module(extract)
function=extract.function

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--require-darwin',action='store_true');a=ap.parse_args()
    if a.require_darwin: assert platform.system()=='Darwin' and platform.machine()=='arm64'
    spec=importlib.util.spec_from_file_location('lookup_stage',R/'tools/build/stage-fex-compat.py');s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
    vm=(R/'build/ntdll-unix/virtual_ios.c').read_text();win=(R/'FEX/Source/Windows/Common/WinAPI/Alloc.cpp').read_text()
    with tempfile.TemporaryDirectory(prefix='madeira-lookup-') as tmp:
        d=Path(tmp);s.stage(d/'staged',R/'FEX','both')
        cpp='FEXCore/Source/Interface/Core/LookupCache.cpp';header='FEXCore/Source/Interface/Core/LookupCache.h';hooks=(d/'staged/FEXCore/include/FEXCore/Utils/AllocatorHooks.h').read_text()
        new=(d/'staged'/cpp).read_text();h=(d/'staged'/header).read_text()
        # Frozen baseline is the identical fully staged tree minus this one overlay.
        subprocess.run(['git','-C',str(d/'staged'),'--work-tree='+str(d/'staged'),'apply','-R',str(R/'build/fex-compat/lookup-demand-zero.patch')],check=True)
        old=(d/'staged'/cpp).read_text();assert h==(d/'staged'/header).read_text()
        assert old.count('ZeroScrub(')==2 and new.count('ZeroScrub(')==2
        assert 'if (!AllocationBase || AllocationBase == ~uintptr_t {}) return;' in new
        assert 'uintptr_t L1Pointer {};' in h
        assert 'Thread->LookupCache->GetL1Pointer()' in (d/'staged/FEXCore/Source/Interface/Core/Core.cpp').read_text()
        assert function(vm,'allocate_virtual_memory').index('if ((type & MEM_RESERVE) || !base)') < function(vm,'allocate_virtual_memory').index('map_view( &view')
        assert 'anon_mmap_fixed( ptr, size, unix_prot, 0 ) != ptr' in function(vm,'map_reserved_area_inner')
        assert 'MAP_PRIVATE | MAP_ANON | MAP_FIXED | flags' in function(vm,'anon_mmap_fixed')
        assert 'ios_swap_is_fexjit' in function(vm,'ios_swap_why')
        # Extract the real map_view reserved-placement arm + common create_view tail.
        # Unrelated fixed/placeholder/kernel-search routes are intentionally NOT modeled.
        mv=function(vm,'map_view');b=mv.index('        if ((ptr = map_reserved_area( start, end, host_size, top_down, unix_prot, align_mask )))')
        e=mv.index('\n        if (start > address_space_start',b)
        map_route='''static NTSTATUS map_view(struct file_view **view_ret, void *base, size_t size, unsigned alloc_type, unsigned vprot, ULONG_PTR limit_low, ULONG_PTR limit_high, size_t align_mask) {
 assert(!base && alloc_type==(MEM_RESERVE|MEM_COMMIT) && fex_arena_covers((void*)limit_low,(void*)limit_high));
 int top_down=alloc_type & MEM_TOP_DOWN,unix_prot=get_unix_prot(vprot);NTSTATUS status;void* ptr;
 void* start=(void*)limit_low;void* end=(void*)(limit_high+1);size_t host_size=ROUND_SIZE(0,size,host_page_mask);
'''+mv[b:e]+'''\n return STATUS_NO_MEMORY;\n'''+mv[mv.index('done:'):]
        # The real allocate_virtual_memory function chooses reserve vs commit and
        # invokes this exact placement arm. Its nonapplicable callbacks are adapters.
        helpers='\n'.join(function(vm,n) for n in ('anon_mmap_fixed','map_reserved_area_inner','ios_swap_is_fexjit','ios_swap_why'))
        helpers+='\n'+map_route+'\n'+function(vm,'allocate_virtual_memory')
        alloc0=function(hooks,'VirtualAlloc');alloc1='inline void* VirtualAlloc(size_t Size, bool Execute = false, bool Commit = true) { return VirtualAlloc(nullptr, Size, Execute, Commit); }'
        wstart=win.index('DLLEXPORT_FUNC(void*, VirtualAlloc2,');wend=win.index('\nDLLEXPORT_FUNC(WINBOOL, VirtualFree',wstart);winalloc=win[wstart:wend]
        includes=('FEXCore/Utils/Allocator.h','FEXCore/Utils/LogManager.h','FEXCore/HLE/SyscallHandler.h','Interface/Context/Context.h','FEXCore/Utils/SHMStats.h','FEXCore/Utils/WritePriorityMutex.h','FEXCore/fextl/map.h','FEXCore/fextl/memory_resource.h','FEXCore/fextl/robin_map.h','FEXCore/fextl/robin_set.h','FEXCore/fextl/vector.h')
        for n in includes:
            p=d/'include'/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_text('')
        hp=d/'include/Interface/Core/LookupCache.h';hp.parent.mkdir(parents=True);hp.write_text(h)
        fixture=(R/'tests/host/fixtures/lookup-demand-zero.cpp').read_text()
        results={}
        for label,source in [('baseline',old),('candidate',new)]:
            code=fixture.replace('/* PRODUCTION_VM */',helpers).replace('/* PRODUCTION_WINDOWS_ALLOC */',winalloc).replace('/* PRODUCTION_ALLOCATOR */',alloc0+'\n'+alloc1).replace('/* PRODUCTION_ZERO_SCRUB */',function(hooks,'ZeroScrub').replace('  const size_t Page','  ++scrub_calls;\n  const size_t Page',1)).replace('/* PRODUCTION_LOOKUP */',source)
            src=d/(label+'.cpp');src.write_text(code);exe=d/label
            command=[os.environ.get('CXX','c++'),'-std=c++20','-O2','-g','-pthread','-Wno-format','-Wno-pointer-arith','-fpermissive' if platform.system()!='Darwin' else '-Wno-c++11-narrowing','-I'+str(d/'include'),str(src),'-o',str(exe)]
            subprocess.run(command,check=True)
            results[label]=[]
            for _ in range(5):
                row=json.loads(subprocess.check_output([str(exe),label],text=True,timeout=35));results[label].append(row);print(json.dumps(row),flush=True)
            subprocess.run([str(exe),label,'contracts'],check=True,timeout=35)
            for backend in ('wow64','arm64ec'):
                sanitized=d/(label+'-'+backend)
                subprocess.run(command[:-1]+[str(sanitized),'-fsanitize=address,undefined','-fno-sanitize-recover=all']+(['-D_M_ARM64EC=1'] if backend=='arm64ec' else []),check=True)
                subprocess.run([str(sanitized),label,'contracts'],check=True,timeout=35)
        print('MEASURED_LOOKUP_SUMMARY '+json.dumps({k:{n:statistics.median(v[n] for v in rows) for n in ('deltaFootprint','deltaResident','deltaInternal','deltaCompressed','deltaFaults','deltaPageins','mappedResidentBytesBeforeVerification','initNS')} for k,rows in results.items()},sort_keys=True),flush=True)
        print('PASS actual staged constructor/cache methods, combined reserve/commit allocator, fresh anonymous placement; adapters/host results do not establish iPhone savings or playability')
if __name__=='__main__':main()
