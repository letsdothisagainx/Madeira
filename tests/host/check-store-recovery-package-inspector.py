#!/usr/bin/env python3
"""Read non-executable Mach-O fixtures; never execute ARM64 or inject faults."""
import importlib.util
from pathlib import Path
import struct

root = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('recovery_package', root / 'tools/check-store-recovery-package.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def image(interleaved=True, completion_clock=True, inlined=False, debug_alias=False):
    vm = 0x100000000
    names = ['_ios_stuck_store_recovery_main' if inlined else '_ios_stuck_store_check', '_ios_stuck_store_hot_check',
             '_ios_stuck_store_recovery_poll', '_clock_gettime', '_task_threads', '_vm_deallocate']
    strings = bytearray(b'\0')
    offsets = []
    for name in names:
        offsets.append(len(strings)); strings.extend(name.encode() + b'\0')
    section = lambda name, addr, size, offset, flags=0, r1=0, r2=0: struct.pack(
        '<16s16sQQIIIIIIII', name, b'__TEXT', addr, size, offset, 2, 0, 0, flags, r1, r2, 0)
    segment = struct.pack('<II16sQQQQIIII', 0x19, 232, b'__TEXT', vm, 0x200, 0, 0x400, 5, 5, 2, 0)
    segment += section(b'__text', vm, 0x60, 0x200)
    segment += section(b'__stubs', vm + 0x100, 36, 0x300, 8, 0, 12)
    symtab = struct.pack('<6I', 2, 24, 0x400, 6, 0x480, len(strings))
    dysymtab = [0] * 20
    dysymtab[0:2] = [0xb, 80]; dysymtab[14:16] = [0x600, 3]
    commands = segment + symtab + struct.pack('<20I', *dysymtab)
    data = bytearray(0x60c)
    data[:32] = struct.pack('<8I', 0xfeedfacf, 0x100000c, 0, 6, 3, len(commands), 0, 0)
    data[32:32 + len(commands)] = commands
    for i in range(0, 0x60, 4): struct.pack_into('<I', data, 0x200 + i, 0xd503201f)
    def call(at, target): struct.pack_into('<I', data, 0x200 + at, 0x94000000 | (((target - at) // 4) & 0x3ffffff))
    if inlined:
        if completion_clock:
            call(0, 0x10c)
            if interleaved: call(4, 0x40)
            call(8, 0x118); call(12, 0x100)
        else:
            call(0, 0x100); call(4, 0x10c)
            if interleaved: call(8, 0x40)
            call(12, 0x118)
    else:
        if interleaved: call(0, 0x40)
        if completion_clock: call(0x50, 0); call(0x54, 0x100)
        else: call(0x50, 0x100); call(0x54, 0)
    for i, at in enumerate((0, 0x40, 0x50, None, None, None)):
        struct.pack_into('<IBBHQ', data, 0x400 + i * 16, offsets[i], 0xe if at is not None else 1,
                         1 if at is not None else 0, 0, vm + at if at is not None else 0)
    data[0x480:0x480 + len(strings)] = strings
    struct.pack_into('<3I', data, 0x600, 3, 4, 5)
    if debug_alias:
        # N_BNSYM/STAB line-table record sharing an actual function address.
        # Its empty name must never replace the defined text symbol.
        struct.pack_into('<I', data, 32 + 232 + 12, 7)
        struct.pack_into('<IBBHQ', data, 0x460, 0, 0x2e, 1, 0, vm + 0x40)
    return bytes(data)


result = module.inspect(image())
assert result['interleavedDiscovery'] and result['postDiscoveryClockFunctions'] == ['_ios_stuck_store_recovery_poll']
assert module.inspect(image(inlined=True))['discoveryInlined']
assert module.inspect(image(inlined=True, debug_alias=True))['discoveryInlined']
# A debug symbol alone cannot establish the required hot-service call.
debug_only = bytearray(image(inlined=True, debug_alias=True))
hot_name = struct.unpack_from('<I', debug_only, 0x410)[0]
struct.pack_into('<IBBHQ', debug_only, 0x410, hot_name, 1, 0, 0, 0)
struct.pack_into('<IBBHQ', debug_only, 0x460, hot_name, 0x2e, 1, 0, 0x100000040)
try:
    module.inspect(bytes(debug_only))
except ValueError:
    pass
else:
    raise AssertionError('debug-only call target accepted as production code')
# Normal non-executable metadata for the newly packaged Run14 callback. The
# inspector proves linkage/markers, not a live pressure event or memory saving.
pressure = bytearray(image(inlined=True))
stroff, strlen = 0x480, struct.unpack_from('<I', pressure, 32 + 232 + 20)[0]
callback = b'_madeira_pressure_boundary_request\0'
struct.pack_into('<I', pressure, 32 + 232 + 12, 7)
struct.pack_into('<I', pressure, 32 + 232 + 20, strlen + len(callback))
struct.pack_into('<IBBHQ', pressure, 0x460, strlen, 0xf, 1, 0, 0x10000005c)
pressure[stroff + strlen:stroff + strlen + len(callback)] = callback
pressure.extend(b'[pressure-boundary-v1]\0[pressure-owner-v1]\0')
assert module.inspect(bytes(pressure), require_pressure_boundary=True)['pressureBoundaryRequired']
# Mixed commit coverage requires its actual linked census provider plus policy
# and bounded-plan identity. Source correctness is checked separately against
# the native compiled-source provenance; no ARM64 fixture bytes are executed.
mixed = bytearray(pressure)
mixed_provider = b'_ios_swap_stats_line\0'
mixed[stroff + strlen:stroff + strlen + len(callback)] = mixed_provider.ljust(len(callback), b'\0')
mixed.extend(b'[swap-fresh-coverage-v1]\0policy=cs2-mixed-fresh-v1 plan-cap=64 host-page-limit=65536\0'
             b'scope=cumulative-logical-bytes physical-freed=unmeasured\0')
module.inspect(bytes(mixed), require_mixed_fresh=True)
mixed_undefined = bytearray(mixed)
struct.pack_into('<IBBHQ', mixed_undefined, 0x460, strlen, 1, 0, 0, 0)
for stale in (bytes(pressure), bytes(mixed_undefined), bytes(mixed).replace(b'cs2-mixed-fresh-v1', b'cs2-stale-fresh-v1')):
    try:
        module.inspect(stale, require_mixed_fresh=True)
    except ValueError:
        pass
    else:
        raise AssertionError('stale mixed fresh package accepted')
# Non-executable metadata also requires the new linked helper and phase markers.
scoped = bytearray(pressure)
name = b'_ios_store_split_crossing_timed\0'
scoped[stroff + strlen:stroff + strlen + len(callback)] = name.ljust(len(callback), b'\0')
scoped.extend(b'[store-recovery-scope-v1] advisory=unheld commit=fresh-held held-qos=user-interactive '
              b'write0-us= write1-us= prepare-read-us= suspend-us= recovery-worker=')
assert module.inspect(bytes(scoped), require_recovery_scope=True)['recoveryScopeRequired']
# Churn backing needs BOTH the linked native consumer and a defined provider;
# a log string or an unresolved import alone cannot bless an old package.
churn = bytearray(pressure)
provider = b'_madeira_private_commit_budget\0'
assert len(provider) <= len(callback)
churn[stroff + strlen:stroff + strlen + len(callback)] = provider.ljust(len(callback), b'\0')
markers = b'[swap-churn-budget-v1]\0policy=cs2-fresh-private-v2\0'
try:
    module.inspect(bytes(churn), require_churn_backing=True)
except ValueError:
    pass
else:
    raise AssertionError('churn provider without compiled consumer accepted')
churn.extend(markers)
module.inspect(bytes(churn), require_churn_backing=True)
try:
    module.inspect(bytes(churn).replace(b'cs2-fresh-private-v2',b'cs2-whole-private-v1'), require_churn_backing=True)
except ValueError:
    pass
else:
    raise AssertionError('old unexercised whole-view policy accepted as fresh-subcommit candidate')
try:
    module.inspect(image() + markers, require_churn_backing=True)
except ValueError:
    pass
else:
    raise AssertionError('churn markers without a defined native provider accepted')
try:
    module.inspect(image(), require_recovery_scope=True)
except ValueError:
    pass
else:
    raise AssertionError('missing scope producer accepted')
for arguments in ((False, True, False), (True, False, False), (False, True, True), (True, False, True)):
    try:
        module.inspect(image(*arguments))
    except ValueError:
        continue
    raise AssertionError('inspector accepted a missing production call path')
print('PASS read-only Mach-O inspector: ARM64 call targets, import stubs, discovery interleaving and post-scan clock order; no code executed')

policy=b'[wow-window-reclaim-v1] policy=common-child-retire-v1 scope=host-app physical-freed=unmeasured'
required=['_ios_wow_reclaim_dead_windows','_ios_child_boot_is_held',
          '_ios_thread_process_window_retirement','_ios_thread_mach_port_is_dead']
symbols=[(name,0xf,1,0x1000+i*16) for i,name in enumerate(required)]
calls={'_wine_ios_child_main':[(0x2000,required[0])],required[0]:[(0x2010,required[1])]}
assert module.wow_cleanup_contract(policy,symbols,calls)['wowCommonCleanupRequired']
for data,entries,graph in [(b'',symbols,calls),(policy,symbols[1:],calls),
                           (policy,[(n,1,0,0) for n in required],calls),
                           (policy,symbols,{}),(policy,symbols,{'_wine_ios_child_main':calls['_wine_ios_child_main']})]:
    try: module.wow_cleanup_contract(data,entries,graph)
    except ValueError: pass
    else: raise AssertionError('stale or uncalled native cleanup producer accepted')
try: module.inspect(image(),require_wow_common_cleanup=True)
except ValueError: pass
else: raise AssertionError('old Mach-O image passed common child cleanup requirement')
print('PASS common-child package contract: defined native producers, compiled child-to-cleanup and cleanup-to-gate calls; stale/undefined/uncalled producers rejected')

# Compiled metadata contract: markers alone or an undefined receipt cannot pass.
retry_contract = module.mach_retry_contract
retry_data=b'policy=mach-retry-episode-v1 slots=512 verified-native-access [mach-retry-episode-v1] verified-reset repair-unresolved'
retry_symbols=[('_ios_fault_retry_note',0xe,1,0x1000)]
retry_calls={'_ios_mach_deliver_guest_exception_inner':[(0x2000,'_ios_fault_retry_note')], '_bus_handler':[(0x3000,'_ios_fault_retry_note')]}
retry_contract(retry_data,retry_symbols,retry_calls)
for data,symbols,functions in [(b'',retry_symbols,retry_calls),(retry_data,[],retry_calls),(retry_data,retry_symbols,{'_bus_handler':retry_calls['_bus_handler']}),(retry_data,retry_symbols,{'_ios_mach_deliver_guest_exception_inner':retry_calls['_ios_mach_deliver_guest_exception_inner']})]:
    try: retry_contract(data,symbols,functions)
    except ValueError: pass
    else: raise AssertionError('incomplete compiled retry contract passed')
print('PASS actual Mach retry package contract: stable policy storage, defined producer and both compiled callers; receipt-only/undefined/missing caller rejected')

# Single-use Mach delivery may inline all the way into the real server thread.
root_calls={'_ios_mach_exception_thread':retry_calls['_ios_mach_deliver_guest_exception_inner'], '_bus_handler.cold.1':retry_calls['_bus_handler']}
report=retry_contract(retry_data,retry_symbols,root_calls)
assert report['machCallers']==['_ios_mach_exception_thread'] and report['posixCallers']==['_bus_handler.cold.1']
print('PASS compiled retry caller contract preserves Mach-server inlining and cold POSIX fragments')

# Metadata-only call graph fixtures for the actual newly required native path.
assert module.PRIVATE_BUDGET_POLICY in (root/'build/dxmt-ios/private_commit_native.h').read_bytes(), 'recovery package gate differs from current native budget producer'
zero_data=b'cs2-growing-reservation-v1 [swap-retained-zero-v1] policy=retained-zero-v1 cs2-retained-zero-recommit-v1 cs2-retained-zero-union-v1 coverage=live-zero-union-v1 cs2-reservation-fair-v1 [swap-distribution-v1] cs2-interior-borrow-v1 [swap-interior-v1] growth=second-half cs2-headroom-private-v1 [swap-adaptive-v1] '+module.PRIVATE_BUDGET_POLICY+b' cs2-reservation-fair-suffix-v1 [swap-large-v1] policy=reservation-fair-suffix-v1'
zero_symbols=[(name,0xe,1,0x1000+i*16) for i,name in enumerate(('_ios_churn_decommit_zero','_ios_churn_recommit_zero','_md_churn_reuse_zero','_madeira_private_commit_budget','_md_churn_coverage','_md_churn_select','_md_churn_abort_direct','_ios_churn_interior_commit','_md_churn_interior_plan','_ios_churn_adaptive_commit','_md_churn_adaptive_size','_md_churn_adaptive_can_admit','_ios_churn_reservation_commit','_md_churn_large_plan','_md_churn_large_ready_plan','_md_churn_adaptive_room','_md_churn_reservation_room'))]
zero_calls={'_decommit_pages_evidence_impl':[(0x2000,'_ios_churn_decommit_zero')],
            '_ios_swap_commit':[(0x3000,'_ios_churn_recommit_zero'),(0x3010,'_md_churn_select'),(0x3020,'_md_churn_abort_direct'),(0x3030,'_anon_mmap_fixed'),(0x3040,'_ios_churn_interior_commit'),(0x3050,'_ios_churn_adaptive_commit')],
            '_ios_churn_recommit_zero':[(0x3100,'_md_churn_reuse_zero'),(0x3200,'_anon_mmap_fixed')],
            '_ios_churn_decommit_zero':[(0x4000,'_anon_mmap_fixed')],
            '_md_churn_reuse_zero':[(0x5000,'_md_churn_coverage')],
            '_md_churn_coverage':[],'_md_churn_select':[],'_md_churn_abort_direct':[],
            '_ios_churn_interior_commit':[(0x6000,'_md_churn_interior_plan'),(0x6010,'_md_churn_abort_direct'),(0x6020,'_mmap')],
            '_md_churn_interior_plan':[],
            '_ios_churn_adaptive_commit':[(0x7000,'_md_churn_adaptive_size'),(0x7010,'_md_churn_adaptive_can_admit'),(0x7020,'_ios_churn_budget_query'),(0x7030,'_anon_mmap_fixed'),(0x7040,'_md_churn_abort_direct'),(0x7050,'_ios_churn_reservation_commit')],
            '_ios_churn_budget_query':[(0x7100,'_madeira_private_commit_budget')],
            '_md_churn_adaptive_size':[],'_md_churn_adaptive_can_admit':[],
            '_ios_churn_reservation_commit':[(0x8000,'_md_churn_large_plan'),(0x8004,'_md_churn_large_ready_plan'),(0x8008,'_md_churn_adaptive_room'),(0x800c,'_md_churn_abort_direct'),(0x8010,'_anon_mmap_fixed'),(0x8014,'_ios_churn_recommit_zero'),(0x8018,'_ios_churn_budget_query')],
            '_md_churn_large_plan':[],'_md_churn_large_ready_plan':[],'_md_churn_adaptive_room':[(0x9000,'_md_churn_reservation_room')],'_md_churn_reservation_room':[]}
zero_calls['_md_churn_growth_offer']=[]
zero_calls['_md_churn_growth_hint']=[]
zero_calls['_ios_churn_reservation_commit'] += [(0x801c,'_md_churn_growth_hint'),(0x8020,'_md_churn_growth_offer')]
assert module.retained_zero_contract(zero_data,zero_symbols,zero_calls)['policy']=='retained-zero-v1'
try: module.retained_zero_contract(zero_data.replace(module.PRIVATE_BUDGET_POLICY,b'budget=graphics-adjusted-two-floor-double-charge'),zero_symbols,zero_calls)
except ValueError as error: assert module.PRIVATE_BUDGET_POLICY.decode() in str(error)
else: raise AssertionError('old private-budget policy accepted by current recovery package gate')
# A marker and quota calls without the new fresh-zero producer are insufficient.
no_admission_zero=dict(zero_calls);no_admission_zero['_ios_swap_commit']=[(p,t) for p,t in zero_calls['_ios_swap_commit'] if 'mmap' not in t]
try:module.retained_zero_contract(zero_data,zero_symbols,no_admission_zero)
except ValueError:pass
else:raise AssertionError('new distribution without a fresh admission producer accepted')
for missing in ('_md_churn_coverage','_md_churn_reuse_zero','_md_churn_select','_md_churn_abort_direct','_ios_churn_interior_commit','_md_churn_interior_plan'):
    calls={k:[(pc,t) for pc,t in rows if t!=missing] for k,rows in zero_calls.items()}
    try:module.retained_zero_contract(zero_data,zero_symbols,calls)
    except ValueError:pass
    else:raise AssertionError('union marker without actual reachable producer accepted')
for data,symbols,calls in [(b'',zero_symbols,zero_calls),(zero_data,[],zero_calls),
                          (zero_data,zero_symbols,{}),
                          (zero_data,zero_symbols,{k:v for k,v in zero_calls.items() if k!='_ios_swap_commit'}),
                          (zero_data,zero_symbols,{k:v for k,v in zero_calls.items() if k!='_ios_churn_decommit_zero'}),
                          (zero_data,zero_symbols,{k:v for k,v in zero_calls.items() if k!='_ios_churn_recommit_zero'})]:
    try: module.retained_zero_contract(data,symbols,calls)
    except ValueError: pass
    else: raise AssertionError('marker-only or uncalled retained-zero implementation accepted')
try: module.inspect(image()+zero_data,require_retained_zero=True)
except ValueError: pass
else: raise AssertionError('old native image with new markers accepted')
print('PASS retained-zero native package contract: defined producer, native mapper and compiled decommit/recommit callers; old marker-only implementation rejected')

# Exercise the ENTIRE Mach-O parser and selection layer, not just the decoded
# graph contract. This fails when a required new provider is omitted from the
# inspector's selected-function list despite being defined in executable text.
def complete_retained_image(omit=None):
    graph=dict(zero_calls)
    graph.update(_ios_stuck_store_check=[(0,'_ios_stuck_store_hot_check')],
                 _ios_stuck_store_hot_check=[],
                 _ios_stuck_store_recovery_poll=[(0,'_ios_stuck_store_check'),(4,'_clock_gettime')],
                 _clock_gettime=[],_anon_mmap_fixed=[],_mmap=[],_madeira_private_commit_budget=[])
    if omit:
        graph={name:[(pc,t) for pc,t in calls if t!=omit] for name,calls in graph.items()}
    names=list(graph);vm=0x100000000;text_size=64*len(names);text_offset=0x200;symoff=text_offset+text_size;stroff=symoff+16*len(names)
    strings=bytearray(b'\0');offsets=[]
    for name in names:offsets.append(len(strings));strings.extend(name.encode()+b'\0')
    segment=struct.pack('<II16sQQQQIIII',0x19,152,b'__TEXT',vm,text_size,0,symoff,5,5,1,0)
    segment+=struct.pack('<16s16sQQIIIIIIII',b'__text',b'__TEXT',vm,text_size,text_offset,2,0,0,0x80000400,0,0,0)
    commands=segment+struct.pack('<6I',2,24,symoff,len(names),stroff,len(strings));data=bytearray(stroff+len(strings))
    data[:32]=struct.pack('<8I',0xfeedfacf,0x100000c,0,6,2,len(commands),0,0);data[32:32+len(commands)]=commands
    for i,name in enumerate(names):
        struct.pack_into('<IBBHQ',data,symoff+16*i,offsets[i],0xe,1,0,vm+i*64)
        for j in range(16):struct.pack_into('<I',data,text_offset+i*64+j*4,0xd503201f)
        for j,(_,target) in enumerate(graph[name]):
            delta=names.index(target)*64-(i*64+j*4);struct.pack_into('<I',data,text_offset+i*64+j*4,0x94000000|((delta//4)&0x3ffffff))
    data[stroff:]=strings;data.extend(zero_data);return bytes(data)
full_report={}
module.inspect(complete_retained_image(),require_retained_zero=True,retained_report=full_report)
assert full_report['interiorPolicy']=='interior-borrow-v1' and full_report['interiorFreshProducer']
for missing in ('_ios_churn_interior_commit','_md_churn_interior_plan','_md_churn_abort_direct','_mmap','_ios_churn_adaptive_commit','_md_churn_adaptive_size','_md_churn_adaptive_can_admit','_ios_churn_budget_query','_madeira_private_commit_budget','_ios_churn_reservation_commit','_md_churn_large_plan','_md_churn_large_ready_plan','_md_churn_adaptive_room','_md_churn_reservation_room'):
    try:module.inspect(complete_retained_image(missing),require_retained_zero=True)
    except ValueError:pass
    else:raise AssertionError('complete parser accepted missing compiled interior dependency: '+missing)
import hashlib
frozen=root/'tests/fixtures/store-recovery-inspector-75c0e4fb.py'
assert hashlib.sha256(frozen.read_bytes()).hexdigest()=='f5cecf033d1a22eef8c6913fe0dd20b034e032e72786fc5be6bec9740426964c'
old_spec=importlib.util.spec_from_file_location('installed_package_inspector',frozen)
old_module=importlib.util.module_from_spec(old_spec);old_spec.loader.exec_module(old_module)
try:old_module.inspect(complete_retained_image(),require_retained_zero=True)
except ValueError as error:assert 'interior provider is not executable text' in str(error)
else:raise AssertionError('frozen old parser did not reproduce missing helper selection')
print('PASS frozen old parser rejects defined interior helper; corrected complete Mach-O parsing accepts it and rejects missing compiled dependencies')

# Adding the policy text to Source01's prefix-only graph must still fail.
prefix_only={k:[(pc,t) for pc,t in rows if t!='_ios_churn_reservation_commit'] for k,rows in zero_calls.items()}
try:module.retained_zero_contract(zero_data,zero_symbols,prefix_only)
except ValueError:pass
else:raise AssertionError('old prefix-only implementation with new marker accepted')
assert full_report['reservationPolicy']=='reservation-fair-suffix-v1'
print('PASS full Mach-O parser requires executable large planner, ready-reuse, lane/physical budget, native zero map, rollback and actual adaptive caller')
