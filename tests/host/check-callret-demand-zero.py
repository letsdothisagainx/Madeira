#!/usr/bin/env python3
"""Production CallRetStack header + real Wine anonymous-map/commit helpers.
Ordinary owned maps only: no guard access, injected faults, or captured code.
Darwin measurements precede the separate full content check.
"""
import argparse, importlib.util, json, os, platform, re, subprocess, tempfile, shutil
from pathlib import Path
R=Path(__file__).resolve().parents[2]
def function(text, name):
    m=re.search(r'(?m)^(?:static |inline |__attribute__[^\n]*\n)*(?:[\w:*<>]+\s+)+\*?'+re.escape(name)+r'\s*\([^;{]*\)\s*\{',text)
    if not m: raise AssertionError(name)
    start=m.start();at=text.index('{',m.start()); depth=1;i=at+1
    # Mask comments/strings for braces, without changing offsets.
    masked=re.sub(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"',lambda m:' '*len(m[0]),text,flags=re.S)
    while depth:depth+=(masked[i]=='{')-(masked[i]=='}');i+=1
    return text[start:i]
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--require-darwin',action='store_true');a=ap.parse_args()
    if a.require_darwin: assert platform.system()=='Darwin' and platform.machine()=='arm64'
    spec=importlib.util.spec_from_file_location('stage_callret',R/'tools/build/stage-fex-compat.py');stage=importlib.util.module_from_spec(spec);spec.loader.exec_module(stage)
    virtual=(R/'build/ntdll-unix/virtual_ios.c').read_text();alloc=(R/'FEX/FEXCore/include/FEXCore/Utils/AllocatorHooks.h').read_text()
    # Assert the actual caller remains a new reserve, never commit/adoption of a live view.
    assert 'Source/Windows/Common/CallRetStack.h' in stage.files_for('wow64') and 'Source/Windows/Common/CallRetStack.h' in stage.files_for('arm64ec')
    assert 'MAP_PRIVATE | MAP_ANON | MAP_FIXED | flags' in function(virtual,'anon_mmap_fixed')
    assert 'anon_mmap_fixed( ptr, size, unix_prot, 0 ) != ptr' in function(virtual,'map_reserved_area_inner')
    assert 'map_reserved_area(' in function(virtual,'map_view') and 'map_fixed_area(' in function(virtual,'map_view')
    assert 'ios_swap_is_fexjit' in function(virtual,'ios_swap_why')
    with tempfile.TemporaryDirectory(prefix='madeira-callret-') as tmp:
        d=Path(tmp);stage.stage(d/'staged',R/'FEX','both')
        for backend in ('wow64','arm64ec'):
            assert 'Source/Windows/Common/CallRetStack.h' in stage.files_for(backend)
        old=(R/'FEX/Source/Windows/Common/CallRetStack.h').read_text();new=(d/'staged/Source/Windows/Common/CallRetStack.h').read_text()
        assert function(old,'GetInfoThread')==function(new,'GetInfoThread') and function(old,'DestroyThread')==function(new,'DestroyThread')
        assert function(old,'HandleAccessViolation')==function(new,'HandleAccessViolation')
        assert 'FEXCore::Allocator::ZeroScrub(' not in function(new,'InitializeThread') and 'FEXCore::Allocator::ZeroScrub(' in function(old,'InitializeThread')
        assert 'MEM_RESERVE, PAGE_NOACCESS' in function(new,'InitializeThread')
        for n in ('FEXCore/Core/Context.h','FEXCore/Utils/Allocator.h','FEXCore/Utils/LogManager.h','FEXCore/Debug/InternalThreadState.h'):
            p=d/'include'/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_text('')
        # Execute the real staging transaction/restoration on an owned source tree.
        clone=d/'owned-source';clone.mkdir()
        for name in stage.files_for('both'):
            target=clone/name;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(R/'FEX'/name,target)
        subprocess.run(['git','init','-q',str(clone)],check=True)
        subprocess.run(['git','-C',str(clone),'add','.'],check=True)
        subprocess.run(['git','-C',str(clone),'-c','user.name=fixture','-c','user.email=fixture@example.invalid','commit','-qm','owned fixture'],check=True)
        state=d/'transaction';state.mkdir();stage.apply(state,clone,'both')
        assert (clone/'Source/Windows/Common/CallRetStack.h').read_text()==new
        assert 'Source/Windows/Common/CallRetStack.h' in json.loads((state/'manifest.json').read_text())['after']
        stage.restore(state);assert (clone/'Source/Windows/Common/CallRetStack.h').read_text()==old
        fixture=(R/'tests/host/fixtures/callret-demand-zero.cpp').read_text()
        state=(R/'FEX/FEXCore/include/FEXCore/Debug/InternalThreadState.h').read_text()
        assert 'CALLRET_STACK_SIZE {0x800000}' in state and 'CALLRET_DEFAULT_OFFSET {0x400000}' in state
        core=(R/'FEX/FEXCore/Source/Interface/Core/Core.cpp').read_text()
        reset=function(core,'ResetCallRetStack').split('  for (size_t i = 0;')[0]+'}\n'
        hooks=function(alloc,'VirtualDontNeed')
        # First occurrence is the Windows implementation, exactly as shipped.
        assert 'MEM_DECOMMIT' in hooks and 'MEM_COMMIT' in hooks
        helper='\n'.join(function(virtual,n) for n in ('anon_mmap_fixed','map_reserved_area_inner','ios_swap_is_fexjit','ios_swap_why','ios_commit_existing_view'))
        zeros=function(alloc,'ZeroScrub').replace('  const size_t Page', '  ++scrub_calls;\n  const size_t Page',1)
        measurements={}
        for label,header in [('baseline',old),('candidate',new)]:
            h=d/(label+'.h');h.write_text(header)
            code=fixture.replace('/* PRODUCTION_VM_HELPERS */',helper).replace('/* PRODUCTION_ZERO_SCRUB */',zeros).replace('/* PRODUCTION_RESET */',reset).replace('/* PRODUCTION_DONT_NEED */',hooks).replace('CALLRET_HEADER',str(h))
            src=d/(label+'.cpp');src.write_text(code);exe=d/label
            command=[os.environ.get('CXX','c++'),'-std=c++20','-O2','-g','-pthread','-Wno-format','-I'+str(d/'include'),str(src),'-o',str(exe)]
            subprocess.run(command,check=True)
            measurements[label]=[]
            for repeat in range(3):
                result=subprocess.check_output([str(exe),label],text=True,timeout=40)
                measurement=json.loads(result);measurements[label].append(measurement);print(result.strip(),flush=True)
                if a.require_darwin: assert measurement['hostPageBytes']==16384
            # Sanitizers are separate: their shadow mapping is not memory evidence.
            sanitized=d/(label+'-sanitized')
            subprocess.run(command[:-1]+[str(sanitized),'-fsanitize=address,undefined','-fno-sanitize-recover=all'],check=True)
            for elision in ('0','1'):
                env=dict(os.environ,MADEIRA_FEX_CALLRET_ELIDE=elision)
                subprocess.run([str(sanitized),label,'contracts'],env=env,check=True,timeout=40)
        import statistics
        print('MEASURED_CALLRET_SUMMARY '+json.dumps({label:{key:statistics.median(m[key] for m in samples) for key in ('deltaFootprint','deltaResident','deltaInternal','deltaCompressed','deltaFaults','deltaPageins','mappedResidentBytesBeforeVerification','initNS')} for label,samples in measurements.items()},sort_keys=True),flush=True)
        print('PASS production initializer, fixed anonymous mapping, FEX backing exclusion, commit, full-range reset and owned lifetime fixtures; host results are not iPhone gameplay acceptance')
if __name__=='__main__':main()
