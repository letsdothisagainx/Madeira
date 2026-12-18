#!/usr/bin/env python3
"""Read-only verification of the recovery call paths in an actual IPA.

No game/native code is executed. Require the real ARM64 function/stub symbols
and direct branch targets; a missing symbol is an unsupported inspection, not
an inferred pass from a revision string.
"""
import argparse
import bisect
import json
from pathlib import Path
import plistlib
import struct
import zipfile


def wow_cleanup_contract(data, symbols, functions):
    for marker in (b'[wow-window-reclaim-v1]', b'policy=common-child-retire-v1', b'scope=host-app physical-freed=unmeasured'):
        if marker not in data:
            raise ValueError('missing common child cleanup policy: ' + marker.decode())
    for expected in ('_ios_wow_reclaim_dead_windows', '_ios_child_boot_is_held',
                     '_ios_thread_process_window_retirement', '_ios_thread_mach_port_is_dead'):
        if not any(name == expected and kind & 0xe == 0xe and not kind & 0xe0 and section and address
                   for name, kind, section, address in symbols):
            raise ValueError('common child cleanup producer is not defined: ' + expected)
    if not any(target == '_ios_wow_reclaim_dead_windows'
               for _, target in functions.get('_wine_ios_child_main', [])):
        raise ValueError('compiled common child does not call retired-window cleanup')
    if not any(target == '_ios_child_boot_is_held'
               for _, target in functions.get('_ios_wow_reclaim_dead_windows', [])):
        raise ValueError('compiled cleanup does not check the actual boot gate')
    return {'wowCommonCleanupRequired': True, 'wowCleanupPolicy': 'common-child-retire-v1'}


def mach_retry_contract(data, symbols, functions):
    for marker in (b'policy=mach-retry-episode-v1 slots=512 verified-native-access',
                   b'[mach-retry-episode-v1]', b'verified-reset', b'repair-unresolved'):
        if marker not in data:
            raise ValueError('linked Mach retry episode implementation missing: '+marker.decode())
    producer='_ios_fault_retry_note'
    if not any(name==producer and kind & 0xe == 0xe and not kind & 0xe0 and section and address
               for name,kind,section,address in symbols):
        raise ValueError('Mach retry evidence producer is not defined')
    mach_callers=[name for name,calls in functions.items()
        if (name.startswith('_ios_mach_deliver_guest_exception') or name.startswith('_ios_mach_exception_thread'))
        and any(callee==producer for _,callee in calls)]
    posix_callers=[name for name,calls in functions.items()
        if name.startswith('_bus_handler') and any(callee==producer for _,callee in calls)]
    if not mach_callers or not posix_callers:
        detail={name:[callee for _,callee in calls if 'retry' in callee]
                for name,calls in functions.items() if name.startswith(('_ios_mach','_bus_handler'))}
        raise ValueError('Mach retry producer lacks compiled Mach/POSIX callers: '+json.dumps(detail,sort_keys=True))
    return dict(producer=producer,machCallers=mach_callers,posixCallers=posix_callers)


PRIVATE_BUDGET_POLICY = b'materialized-private-receipts-v1'


def retained_zero_contract(data, symbols, functions):
    for marker in (b'[swap-retained-zero-v1]', b'policy=retained-zero-v1', b'cs2-retained-zero-recommit-v1',
                   b'cs2-retained-zero-union-v1',b'coverage=live-zero-union-v1',b'cs2-reservation-fair-v1',b'[swap-distribution-v1]',
                   b'cs2-interior-borrow-v1',b'[swap-interior-v1]',b'growth=second-half',
                   b'cs2-headroom-private-v1',b'[swap-adaptive-v1]',PRIVATE_BUDGET_POLICY,
                   b'cs2-reservation-fair-suffix-v1',b'[swap-large-v1]',b'policy=reservation-fair-suffix-v1',b'cs2-growing-reservation-v1'):
        if marker not in data:
            raise ValueError('retained zero recommit policy missing: '+marker.decode())
    for producer in ('_ios_churn_decommit_zero','_ios_churn_recommit_zero','_md_churn_reuse_zero','_madeira_private_commit_budget','_md_churn_coverage','_md_churn_select','_md_churn_abort_direct'):
        if not any(name == producer and kind & 0xe == 0xe and not kind & 0xe0 and section and address
                   for name,kind,section,address in symbols):
            raise ValueError('retained zero producer is not linked: '+producer)
    decommit=[name for name,calls in functions.items() if name.startswith(('_decommit_pages','_NtFreeVirtualMemory'))
        and any(target == '_ios_churn_decommit_zero' for _,target in calls)]
    recommit=[name for name,calls in functions.items() if name.startswith(('_ios_swap_','_ios_commit_existing_view','_allocate_virtual_memory','_NtAllocateVirtualMemory'))
        and any(target == '_ios_churn_recommit_zero' for _,target in calls)]
    native=[target for _,target in functions.get('_ios_churn_decommit_zero',[]) if 'mmap' in target]
    reuse=functions.get('_ios_churn_recommit_zero',[])
    fresh=[target for _,target in reuse if 'mmap' in target]
    budget=any(target == '_md_churn_reuse_zero' for _,target in reuse)
    if not decommit or not recommit or not native or not fresh or not budget:
        raise ValueError('retained zero compiled producer/callers missing: '+json.dumps(dict(decommit=decommit,recommit=recommit,native=native)))
    # The wrapper may inline or remain a separate function. Follow actual
    # internal branches, bounded to this metadata implementation's call graph.
    def coverage_path(root):
        todo=[(root,[root])];seen=set()
        while todo:
            name,path=todo.pop(0)
            if name=='_md_churn_coverage':return path
            if name in seen or len(path)>8:continue
            seen.add(name)
            todo.extend((target,path+[target]) for _,target in functions.get(name,[])
                        if target.startswith('_md_churn_') and target not in seen)
        raise ValueError('compiled retained-zero root does not reach union coverage: '+root)
    paths=[coverage_path('_md_churn_reuse_zero'),coverage_path('_ios_churn_recommit_zero')]
    for name in ('_md_churn_select','_md_churn_abort_direct','_md_churn_coverage'):
        if name not in functions:raise ValueError('policy provider is not executable text: '+name)
    select=[name for name,calls in functions.items() if name=='_ios_swap_commit' and any(t=='_md_churn_select' for _,t in calls)]
    abort=[name for name,calls in functions.items() if name=='_ios_swap_commit' and any(t=='_md_churn_abort_direct' for _,t in calls)]
    admission_zero=[target for _,target in functions.get('_ios_swap_commit',[]) if 'mmap' in target]
    if not select or not abort or not admission_zero:raise ValueError('compiled distribution selector/zero producer/rollback is not reached by actual commit caller')
    interior='_ios_churn_interior_commit';planner='_md_churn_interior_plan'
    for provider in (interior,planner):
        if provider not in functions:raise ValueError('interior provider is not executable text: '+provider)
        if not any(name==provider and kind & 0xe==0xe and not kind & 0xe0 and section and address for name,kind,section,address in symbols):
            raise ValueError('interior provider is not defined: '+provider)
    if not any(t==interior for _,t in functions.get('_ios_swap_commit',[])):raise ValueError('actual commit does not reach interior producer')
    calls=functions[interior];targets=[t for _,t in calls]
    fresh_interior=[t for t in targets if 'mmap' in t]
    if planner not in targets or '_md_churn_abort_direct' not in targets or not fresh_interior:
        raise ValueError('interior producer lacks planner, native zero producer or rollback')
    adaptive='_ios_churn_adaptive_commit'
    for provider in (adaptive,'_md_churn_adaptive_size','_md_churn_adaptive_can_admit'):
        if provider not in functions or not any(name==provider and kind & 0xe==0xe and not kind & 0xe0 and section and address for name,kind,section,address in symbols):
            raise ValueError('adaptive provider is not compiled executable text: '+provider)
    if not any(t==adaptive for _,t in functions.get('_ios_swap_commit',[])):
        raise ValueError('actual fresh commit does not reach adaptive producer')
    def adaptive_path(target):
        todo=[(adaptive,[adaptive])];seen=set()
        while todo:
            name,path=todo.pop(0)
            if name==target:return path
            if name in seen or len(path)>8:continue
            seen.add(name)
            todo.extend((t,path+[t]) for _,t in functions.get(name,[]) if t not in seen and
                (t.startswith(('_md_churn_','_ios_churn_')) or t==target))
        raise ValueError('adaptive compiled path does not reach '+target)
    adaptive_paths=[adaptive_path(t) for t in ('_md_churn_adaptive_size','_md_churn_adaptive_can_admit','_madeira_private_commit_budget','_md_churn_abort_direct')]
    adaptive_zero=[t for _,t in functions[adaptive] if 'mmap' in t]
    if not adaptive_zero:raise ValueError('adaptive producer lacks compiled fresh anonymous mapping')
    reservation='_ios_churn_reservation_commit'
    providers=(reservation,'_md_churn_large_plan','_md_churn_large_ready_plan','_md_churn_adaptive_room','_md_churn_reservation_room')
    for provider in providers:
        if provider not in functions or not any(name==provider and kind & 0xe==0xe and not kind & 0xe0 and section and address for name,kind,section,address in symbols):
            raise ValueError('large reservation provider is not compiled executable text: '+provider)
    if not any(t==reservation for _,t in functions[adaptive]):
        raise ValueError('actual adaptive commit does not reach large reservation producer')
    if not any(t=='_md_churn_reservation_room' for _,t in functions['_md_churn_adaptive_room']):
        raise ValueError('compiled physical admission does not check lifetime-bound per-view quota')
    large_targets=[t for _,t in functions[reservation]]
    large_native=[t for t in large_targets if 'mmap' in t]
    for target in ('_md_churn_large_plan','_md_churn_large_ready_plan','_md_churn_adaptive_room','_md_churn_abort_direct','_ios_churn_recommit_zero'):
        if target not in large_targets:raise ValueError('large reservation producer lacks compiled dependency: '+target)
    if not large_native:raise ValueError('large reservation producer lacks native zero mapping')
    large_paths=[adaptive_path(t) for t in providers+('_madeira_private_commit_budget',)]
    if '_md_churn_growth_offer' not in large_targets or '_md_churn_growth_hint' not in large_targets:
        raise ValueError('missing growth decision in compiled large producer')
    return dict(growthPolicy='cs2-growing-reservation-v1',securedOrdinaryLimitBytes=50331648,
                securedReservationLimitBytes=83886080,securedSeedBytes=4194304,
                fallbackReservationViewCeilingBytes=25165824,reservationPolicy='reservation-fair-suffix-v1',reservationPaths=large_paths,reservationFreshProducer=large_native,
                ordinaryCeilingBytes=134217728,reservationCeilingBytes=134217728,reservationViewCeilingBytes=37748736,reservationRequestCeilingBytes=33554432,
                adaptivePolicy='headroom-private-v1',adaptivePaths=adaptive_paths,adaptiveFreshProducer=adaptive_zero,adaptiveCeilingBytes=268435456,legacyCeilingBytes=33554432,
                distribution='reservation-fair-v1',selectionCallers=select,abortCallers=abort,freshAdmissionProducer=admission_zero,
                interiorPolicy='interior-borrow-v1',interiorGrowth='second-half',interiorCallers=['_ios_swap_commit'],interiorPlanner=planner,interiorFreshProducer=fresh_interior,
                policy='retained-zero-v1',coverage='live-zero-union-v1',coveragePaths=paths,
                decommitCallers=decommit,recommitCallers=recommit,nativeProducer=native,recommitFreshProducer=fresh,recommitBudgetChecked=budget)


def inspect(data, require_pressure_boundary=False, require_recovery_scope=False, require_churn_backing=False,
            require_wow_common_cleanup=False, require_mixed_fresh=False, require_mach_retry=False, retry_report=None, require_retained_zero=False, retained_report=None):
    if struct.unpack_from('<II', data) != (0xfeedfacf, 0x100000c):
        raise ValueError('expected thin ARM64 Mach-O native image')
    sections, symtab, indirect = [], None, None
    at = 32
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        command, size = struct.unpack_from('<II', data, at)
        if size < 8 or at + size > len(data):
            raise ValueError('invalid load command bounds')
        if command == 0x19:
            count = struct.unpack_from('<I', data, at + 64)[0]
            if 72 + count * 80 > size:
                raise ValueError('invalid section table')
            for i in range(count):
                row = struct.unpack_from('<16s16sQQIIIIIIII', data, at + 72 + i * 80)
                sections.append(dict(name=row[0].split(b'\0')[0], addr=row[2], size=row[3],
                                     offset=row[4], flags=row[8], reserved1=row[9], reserved2=row[10]))
        elif command == 2:
            symtab = struct.unpack_from('<IIII', data, at + 8)
        elif command == 0xb:
            indirect = struct.unpack_from('<II', data, at + 56)
        at += size
    if not symtab:
        raise ValueError('native symbol table unavailable')
    offset, count, strings, string_size = symtab
    if offset + count * 16 > len(data) or strings + string_size > len(data):
        raise ValueError('invalid native symbols')
    symbols = []
    for i in range(count):
        index, kind, section, _, address = struct.unpack_from('<IBBHQ', data, offset + i * 16)
        if index >= string_size:
            raise ValueError('invalid symbol name')
        end = data.index(b'\0', strings + index, strings + string_size)
        name = data[strings + index:end].decode('utf-8', errors='replace')
        symbols.append((name, kind, section, address))
    if require_pressure_boundary:
        for marker in (b'[pressure-boundary-v1]', b'[pressure-owner-v1]'):
            if marker not in data:
                raise ValueError('missing compiled Run14 producer: ' + marker.decode())
        if not any(name == '_madeira_pressure_boundary_request' and
                   kind & 0xe == 0xe and not kind & 0xe0 and section and address
                   for name, kind, section, address in symbols):
            raise ValueError('Run14 native pressure request is not defined in the linked image')
    if require_churn_backing:
        if b'[swap-churn-budget-v1]' not in data or b'policy=cs2-fresh-private-v2' not in data:
            raise ValueError('bounded CS2 churn backing consumer missing from native image')
        if not any(name == '_madeira_private_commit_budget' and
                   kind & 0xe == 0xe and not kind & 0xe0 and section and address
                   for name, kind, section, address in symbols):
            raise ValueError('fresh private-commit budget provider is not defined in native image')
    if require_mixed_fresh:
        for marker in (b'[swap-fresh-coverage-v1]', b'policy=cs2-mixed-fresh-v1 plan-cap=64 host-page-limit=65536',
                       b'scope=cumulative-logical-bytes physical-freed=unmeasured'):
            if marker not in data:
                raise ValueError('mixed fresh coverage producer missing: ' + marker.decode())
        if not any(name == '_ios_swap_stats_line' and kind & 0xe == 0xe and not kind & 0xe0 and section and address
                   for name, kind, section, address in symbols):
            raise ValueError('mixed fresh census provider is not defined in native image')
    if require_recovery_scope:
        for marker in (b'[store-recovery-scope-v1]', b'advisory=unheld commit=fresh-held',
                       b'held-qos=user-interactive', b'write0-us=', b'write1-us=',
                       b'prepare-read-us=', b'suspend-us=', b'recovery-worker='):
            if marker not in data:
                raise ValueError('missing compiled recovery scope: ' + marker.decode())
        if not any(name == '_ios_store_split_crossing_timed' and
                   kind & 0xe == 0xe and not kind & 0xe0 and section and address
                   for name, kind, section, address in symbols):
            raise ValueError('timed checked-write producer is not defined in linked image')
    # N_BNSYM/N_ENSYM debug records can share a function address with an
    # empty name, and their type bits also contain N_SECT. Only real defined
    # section symbols may identify a call target; STAB metadata is not code.
    names = {address: name for name, kind, section, address in symbols
             if name and address and section and kind & 0xe == 0xe and not kind & 0xe0}
    if indirect:
        offset, count = indirect
        if offset + count * 4 > len(data):
            raise ValueError('invalid indirect symbols')
        for section in sections:
            stride = section['reserved2']
            if section['flags'] & 0xff != 8 or not stride:
                continue
            for i in range(section['size'] // stride):
                index = section['reserved1'] + i
                if index >= count:
                    raise ValueError('invalid stub index')
                symbol, = struct.unpack_from('<I', data, offset + index * 4)
                if symbol < len(symbols):
                    names[section['addr'] + i * stride] = symbols[symbol][0]
    boundaries = {}
    for name, kind, index, address in symbols:
        if name.startswith('_') and kind & 0xe == 0xe and not kind & 0xe0 and index:
            boundaries.setdefault(index, set()).add(address)
    boundaries = {index: sorted(addresses) for index, addresses in boundaries.items()}
    functions = {}
    for name, kind, index, address in symbols:
        selected = name.startswith('_ios_stuck_store_') or (require_wow_common_cleanup and
                   name in ('_wine_ios_child_main', '_ios_wow_reclaim_dead_windows')) or (require_mach_retry and
                   (name.startswith(('_ios_mach_deliver_guest_exception','_ios_mach_exception_thread','_bus_handler')) or name=='_ios_fault_retry_note')) or (require_retained_zero and name.startswith(('_ios_swap_', '_ios_commit_existing_view', '_allocate_virtual_memory', '_decommit_pages', '_NtAllocateVirtualMemory', '_NtFreeVirtualMemory', '_ios_churn_', '_md_churn_')))
        if not selected or kind & 0xe != 0xe or kind & 0xe0 or not index:
            continue
        section = sections[index - 1]
        if section['name'] != b'__text':
            continue
        following = bisect.bisect_right(boundaries[index], address)
        end = boundaries[index][following] if following < len(boundaries[index]) else section['addr'] + section['size']
        if not section['addr'] <= address < end <= section['addr'] + section['size']:
            raise ValueError('invalid function bounds')
        begin = section['offset'] + address - section['addr']
        calls = []
        for i in range(0, end - address - 3, 4):
            word, = struct.unpack_from('<I', data, begin + i)
            if word & 0xfc000000 != 0x94000000 and not (require_retained_zero and word & 0xfc000000 == 0x14000000):
                continue
            delta = word & 0x3ffffff
            if delta & 0x2000000:
                delta -= 0x4000000
            destination = address + i + delta * 4
            calls.append((address + i, names.get(destination, hex(destination))))
        functions[name] = calls
    if require_wow_common_cleanup:
        wow_cleanup_contract(data, symbols, functions)
    if require_mach_retry:
        report=mach_retry_contract(data,symbols,functions)
        if retry_report is not None: retry_report.update(report)
    if require_retained_zero:
        report=retained_zero_contract(data,symbols,functions)
        if retained_report is not None: retained_report.update(report)
    check = functions.get('_ios_stuck_store_check')
    hot = '_ios_stuck_store_hot_check'
    checkpoint = '_ios_stuck_store_discovery_checkpoint'
    if check is None:
        # Clang can inline the single-use discovery body into its recovery
        # owner. Require its actual scan -> hot service -> list release ->
        # fresh clock call path in that same owner, not just a build string.
        for name, calls in functions.items():
            if not name.startswith('_ios_stuck_store_recovery_'):
                continue
            for begin, target in calls:
                if target != '_task_threads':
                    continue
                serviced = [(pc, callee) for pc, callee in calls if pc > begin and
                    (callee == hot or callee == checkpoint and any(
                        nested == hot for _, nested in functions.get(checkpoint, [])))]
                released = [pc for pc, callee in calls if callee in ('_vm_deallocate', '_mach_vm_deallocate') and
                            any(begin < service < pc for service, _ in serviced)]
                if released and any(pc > released[-1] and callee in ('_clock_gettime', '_ios_stuck_clock_us')
                                    for pc, callee in calls):
                    return dict(interleavedDiscovery=True, discoveryFunction=name, discoveryInlined=True,
                        pressureBoundaryRequired=require_pressure_boundary, recoveryScopeRequired=require_recovery_scope,
                        postDiscoveryClockFunctions=[name],
                        discoveryCalls=[dict(pc=hex(pc), target=callee) for pc, callee in serviced])
        raise ValueError('inlined discovery call path not established: ' + json.dumps(functions))
    interleaved = any(target == hot or target == checkpoint and
                      any(callee == hot for _, callee in functions.get(checkpoint, [])) for _, target in check)
    if not interleaved:
        raise ValueError('compiled discovery does not service hot targets')
    deadline = []
    for name, calls in functions.items():
        if not name.startswith('_ios_stuck_store_recovery_'):
            continue
        for pc, target in calls:
            if target == '_ios_stuck_store_check' and any(
                following > pc and callee in ('_clock_gettime', '_ios_stuck_clock_us') for following, callee in calls):
                deadline.append(name)
    if not deadline:
        raise ValueError('post-discovery clock call not established in compiled recovery')
    return dict(interleavedDiscovery=True, discoveryFunction='_ios_stuck_store_check', discoveryInlined=False,
                pressureBoundaryRequired=require_pressure_boundary, recoveryScopeRequired=require_recovery_scope,
                postDiscoveryClockFunctions=sorted(deadline),
                discoveryCalls=[dict(pc=hex(pc), target=name) for pc, name in check
                                if name in (hot, checkpoint)])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ipa', type=Path, required=True)
    parser.add_argument('--revision', required=True)
    parser.add_argument('--require-pressure-boundary', action='store_true',
                        help='Require the linked Run14 producer markers and defined native callback')
    parser.add_argument('--require-recovery-scope', action='store_true',
                        help='Require linked advisory/held-scope producer and phase record')
    parser.add_argument('--require-cs2-tso-profile', action='store_true',
                        help='Require the rebuilt CS2-specific ARM64EC feature selector')
    parser.add_argument('--require-cs2-churn-backing', action='store_true',
                        help='Require linked bounded churn consumer and fresh native budget provider')
    parser.add_argument('--require-loader-cleanup',action='store_true')
    parser.add_argument('--require-wow-common-cleanup', action='store_true')
    parser.add_argument('--require-cs2-mixed-fresh', action='store_true')
    parser.add_argument('--require-mach-retry-episode', action='store_true')
    parser.add_argument('--require-retained-zero-recommit', action='store_true')
    args = parser.parse_args()
    with zipfile.ZipFile(args.ipa) as ipa:
        info = plistlib.loads(ipa.read('Payload/Madeira.app/Info.plist'))
        if info.get('MadeiraNativeBuildProvenance', {}).get('packageSourceRevision') != args.revision:
            raise ValueError('package source revision mismatch')
        native = ipa.read('Payload/Madeira.app/Madeira.debug.dylib')
        retained={}
        result = inspect(native, args.require_pressure_boundary,
                         args.require_recovery_scope, args.require_cs2_churn_backing, args.require_wow_common_cleanup,
                         args.require_cs2_mixed_fresh,args.require_mach_retry_episode,
                         require_retained_zero=args.require_retained_zero_recommit,retained_report=retained)
        if retained: result['retainedZeroRecommit']=retained
        if args.require_mach_retry_episode:
            result['machRetryEpisodePolicy']='mach-retry-episode-v1'
            result['machRetryCompiledCallers']=['Mach-delivery','POSIX-bus-repair']
        result['wowCommonCleanupRequired'] = args.require_wow_common_cleanup
        if args.require_wow_common_cleanup: result['wowCleanupPolicy'] = 'common-child-retire-v1'
        result['mixedFreshCoverageRequired'] = args.require_cs2_mixed_fresh
        if args.require_cs2_mixed_fresh: result['mixedFreshCoveragePolicy'] = 'cs2-mixed-fresh-v1'
        result['cs2ChurnBackingRequired'] = args.require_cs2_churn_backing
        if args.require_cs2_tso_profile:
            import hashlib
            cpu = ipa.read('Payload/Madeira.app/arm64ec-windows/xtajit64.dll')
            # This existing module may have an AMD64-header ARM64EC hybrid
            # container. Require its real hybrid metadata/exports, not one
            # header-machine assumption or an arbitrary AMD64 executable.
            import runpy
            contract = runpy.run_path(str(Path(__file__).with_name('check-io-abi-package.py')))
            contract['fex_cpu'](cpu, 'arm64ec')
            if b'[alias-registration-v1]' not in native:
                raise ValueError('checked alias registration consumer missing from native image')
            result.update(aliasRegistrationProtocol=1,aliasCapacity=672,foreignPrefillLimit=160)
            for marker in (b'[cs2-tso-profile-v1]', b'policy=stlr-fallback-v1',
                           b'code-cache=disabled context=fresh phase=before-create-context'):
                if marker not in cpu:
                    raise ValueError('CS2 feature selector missing from packaged FEX: ' + marker.decode())
            result.update(cs2TSOProfileRequired=True, arm64ecCPUSHA256=hashlib.sha256(cpu).hexdigest(),
                          featureSelection='runtime-record-required-on-device')
        if args.require_loader_cleanup:
            import runpy
            checker=runpy.run_path(str(Path(__file__).with_name('check-loader-cleanup-package.py')))['check']
            for arch in ('aarch64','arm64ec','i386'):checker(ipa.read('Payload/Madeira.app/'+arch+'-windows/ntdll.dll'))
            runpy.run_path(str(Path(__file__).with_name('check-loader-cleanup-package.py')))['verify_ipa'](args.ipa)
            if b'[loader-wait-v1]' not in native:raise ValueError('native loader observer missing')
            result['loaderCleanupProtocol']=1
            result['loaderCleanupArchitectures']=['aarch64','arm64ec','i386']
            result['loaderObservationBridgeProtocol']=1
        result.update(source=args.revision, bundleIdentifier=info['CFBundleIdentifier'],
                      nativeUUID=info['MadeiraNativeBuildProvenance']['nativeImageUUID'])
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
