#!/usr/bin/env python3
"""Read-only proof of shared private lifetime receipts in the linked native.
Requires real text providers and CPU/graphics/retirement caller paths, not only
policy strings or renamed provenance. Never executes target instructions.
"""
import argparse,hashlib,json,struct,zipfile
from pathlib import Path
def native_functions(data):
    assert len(data) >= 32 and struct.unpack_from('<II', data) == (0xfeedfacf, 0x100000c)
    count, commands = struct.unpack_from('<II', data, 16)
    assert count < 65536 and commands <= len(data) - 32
    pos = 32
    segments, sections, symbols, indirect = [], [], None, None
    for _ in range(count):
        cmd, size = struct.unpack_from('<II', data, pos)
        assert size >= 8 and pos + size <= 32 + commands
        if cmd == 0x19:
            vm, span, off, length = struct.unpack_from('<4Q', data, pos + 24)
            assert off <= len(data) and length <= len(data) - off
            segments.append((vm, off, length))
            nsects = struct.unpack_from('<I', data, pos + 64)[0]
            assert 72 + nsects * 80 <= size
            for i in range(nsects):
                at = pos + 72 + i * 80
                address, extent = struct.unpack_from('<QQ', data, at + 32)
                flags, first, stride = struct.unpack_from('<III', data, at + 64)
                sections.append((address, extent, flags, first, stride))
        elif cmd == 2:
            symbols = struct.unpack_from('<4I', data, pos + 8)
        elif cmd == 0xb:
            indirect = struct.unpack_from('<II', data, pos + 56)
        pos += size
    assert symbols, 'linked private memory proof needs native symbols'
    symoff, nsym, stroff, strsize = symbols
    assert nsym <= 1 << 22 and symoff + nsym * 16 <= len(data) and stroff + strsize <= len(data)
    names, defined = [], {}
    for i in range(nsym):
        index, kind, section, _, address = struct.unpack_from('<IBBHQ', data, symoff + i * 16)
        assert index < strsize
        end = data.find(b'\0', stroff + index, stroff + strsize)
        assert end >= 0
        name = data[stroff + index:end].decode('utf-8', 'replace')
        names.append(name)
        if not kind & 0xe0 and kind & 0x0e == 0x0e and section:
            defined[name] = address
    indirectoff, nindirect = indirect or (0,0)
    assert indirectoff + nindirect * 4 <= len(data)
    destinations = {v: k for k, v in defined.items()}
    for address, extent, flags, first, stride in sections:
        if flags & 0xff != 8:
            continue
        assert stride and extent % stride == 0 and first + extent // stride <= nindirect
        for i in range(extent // stride):
            index = struct.unpack_from('<I', data, indirectoff + (first + i) * 4)[0]
            if index & 0xc0000000:
                continue
            assert index < nsym
            destinations[address + i * stride] = names[index]

    def body(name):
        start = defined.get(name)
        assert start, 'missing compiled native function: ' + name
        section_end = next((a + n for a, n, f, _, _ in sections if a <= start < a + n and f & 0x80000000),None)
        assert section_end is not None,'native symbol is not executable text: '+name
        end = min([section_end] + [v for v in defined.values() if start < v <= section_end])
        assert 0 < end - start <= 65536 and (end - start) % 4 == 0
        for vm, off, length in segments:
            if vm <= start and end - vm <= length:
                raw = data[off + start - vm:off + end - vm]
                break
        else:
            raise AssertionError('native function is outside file-backed text')
        branches, sites = [], []
        for i in range(0, len(raw), 4):
            word = struct.unpack_from('<I', raw, i)[0]
            if word & 0x7c000000 == 0x14000000:
                imm = word & 0x03ffffff
                if imm & 0x02000000:
                    imm -= 0x04000000
                target = start + i + imm * 4
                destination=destinations.get(target, hex(target))
                branches.append(destination)
                sites.append(dict(offset=i,target=destination))
        return dict(address=start, bytes=len(raw), codeSHA256=hashlib.sha256(raw).hexdigest(), branches=branches, branchSites=sites), raw

    return {name:address for name,address in defined.items() if any(a<=address<a+n and flags & 0x80000000 for a,n,flags,_,_ in sections)},body

def inspect(data):
    assert b'materialized-private-receipts-v1' in data
    defined,body=native_functions(data)
    names=('_madeira_private_commit_acquire','_madeira_private_commit_finish',
        '_madeira_private_commit_retire','_madeira_private_commit_native_removed',
        '_madeira_private_commit_reserved','_madeira_private_commit_unmaterialized',
        '_madeira_private_commit_materialized','_madeira_private_commit_rearm',
        '_madeira_private_commit_budget','_md_private_commit_settle_locked','_md_private_commit_debt',
        '_md_churn_materialize_fresh','_md_churn_private_rearm_range',
        '_ios_churn_medium_commit','_md_churn_medium_ready_plan')
    providers={name:body(name)[0] for name in names}
    def path(start,target):
        todo=[(start,[start])];seen=set()
        while todo:
            at,steps=todo.pop(0)
            if at==target:return steps
            if at in seen or len(steps)>8:continue
            seen.add(at)
            if at not in defined:continue
            proof,_=body(at)
            todo.extend((dst,steps+[dst]) for dst in proof['branches'] if dst in defined and dst not in seen)
        raise AssertionError('missing compiled private-receipt path: '+start+' -> '+target)
    roots=('_ios_swap_commit','_ios_churn_adaptive_commit','_ios_churn_reservation_commit',
        '_ios_churn_medium_commit','_ios_churn_interior_commit')
    acquired={name:path(name,'_madeira_private_commit_acquire') for name in roots}
    finished={name:path(name,'_madeira_private_commit_finish') for name in roots}
    materialized={name:path(name,'_md_churn_materialize_fresh') for name in roots}
    for name in roots:
        assert '_md_churn_materialize_fresh' in body(name)[0]['branches'], 'missing direct materialization in '+name
        assert any('mmap' in branch for branch in body(name)[0]['branches']), 'missing fresh zero producer: '+name
    reused=body('_ios_churn_recommit_zero')[0]
    assert '_madeira_private_commit_acquire' not in reused['branches'], 'paid recommit must not buy new debt'
    materialized['_ios_churn_recommit_zero']=path('_ios_churn_recommit_zero','_md_churn_materialize_fresh')
    transfer=path('_md_churn_materialize_fresh','_madeira_private_commit_materialized')
    materializer,raw=body('_md_churn_materialize_fresh')
    words=list(struct.unpack('<'+'I'*(len(raw)//4),raw))
    # Read-only ARM64 decoding of this one initializer. STRB wzr writes one
    # zero byte; the ADD must advance that same address/index register by a
    # complete 16-KiB page, inside a backward conditional loop. An old scrub
    # loop plus a new policy string cannot satisfy this compiled contract.
    stores=[]
    for i,w in enumerate(words):
        if w & 0xffc0001f == 0x3900001f: # STRB wzr,[Xn,#imm12]
            stores.append((i,{(w>>5)&31}))
        elif w & 0xffe00c1f == 0x3820081f: # STRB wzr,[Xn,Rm,...]
            stores.append((i,{(w>>5)&31,(w>>16)&31}))
    loops=[]
    for i,w in enumerate(words):
        if w & 0xff000010 == 0x54000000 or w & 0x7e000000 == 0x34000000:
            imm=(w>>5)&0x7ffff
            if imm & 0x40000:imm-=0x80000
            target=i+imm
            if 0<=target<i:loops.append((target,i))
    proved=[]
    for si,registers in stores:
        for ai,w in enumerate(words):
            if w & 0xff000000 != 0x91000000:continue # ADD Xd,Xn,#imm{,LSL#12}
            step=((w>>10)&0xfff)<<(12 if w&(1<<22) else 0)
            rd,rn=w&31,(w>>5)&31
            if step==16384 and rd==rn and rd in registers and any(lo<=si<ai<hi for lo,hi in loops):
                proved.append(dict(storeOffset=si*4,strideOffset=ai*4,pageBytes=step))
    assert proved,'fresh materializer lacks its compiled byte-zero/16-KiB-stride loop'
    fences=[i*4 for i,w in enumerate(words) if w in (0xd5033bbf,0xd5033fbf)]
    calls=[s['offset'] for s in materializer['branchSites'] if s['target']=='_madeira_private_commit_materialized']
    assert calls and any(p['strideOffset']<f<min(calls) for p in proved for f in fences), 'missing completed-write fence before materialization receipt'
    assert not any(n in materializer['branches'] for n in ('_memset','_memcpy','_bzero')), 'fresh materializer must not replace sparse writes with a payload clear/copy'
    gpu=path('__madeira_ctl','_md_resource_growth_acquire')
    protection=path('_md_resource_growth_acquire','_md_private_commit_debt')
    # Settlement must precede the fresh physical measurement. Query helpers
    # may be inlined; their actual task/OS callees then establish the order.
    measurements=('_md_memory_pressure_query','_md_memory_pressure_query_impl','_task_info','_os_proc_available_memory')
    settled={}
    for name in ('_madeira_private_commit_acquire','_madeira_private_commit_budget','_md_resource_growth_acquire'):
        proof,_=body(name)
        settle=[s['offset'] for s in proof['branchSites'] if s['target']=='_md_private_commit_settle_locked']
        query=[s['offset'] for s in proof['branchSites'] if s['target'] in measurements]
        assert settle and query and min(settle)<min(query), 'debt settlement must precede fresh measurement: '+name
        settled[name]=dict(settleOffsets=settle,measurementOffsets=query)
    rearmed={}
    for role,candidates in dict(decommit=('_decommit_pages_evidence_impl','_decommit_pages'),
                                reset=('_allocate_virtual_memory',),
                                protection=('_ios_protect_host_range','_mprotect_range_raw')).items():
        for candidate in candidates:
            if candidate not in defined:continue
            try:rearmed[role]=path(candidate,'_md_churn_private_rearm_range');break
            except AssertionError:pass
        assert role in rearmed,'missing native charge-drop rearm path: '+role
    rearmed['provider']=path('_md_churn_private_rearm_range','_madeira_private_commit_rearm')
    retirement=[name for name in defined if name.startswith('_md_churn_') and '_madeira_private_commit_native_removed' in body(name)[0]['branches']]
    assert retirement,'no native retirement proof reaches lifetime receipts'
    assert '_madeira_private_commit_retire' in providers['_madeira_private_commit_native_removed']['branches']
    assert '_madeira_private_commit_retire' in providers['_madeira_private_commit_finish']['branches']
    assert '_pthread_mutex_trylock' in providers['_madeira_private_commit_acquire']['branches']
    assert not any('pthread_mutex_lock' in target or 'pthread_cond_' in target for target in providers['_madeira_private_commit_acquire']['branches'])
    # Verify both callers in actual Native code. New strings alone cannot
    # establish success-only retirement, so follow the production file-map
    # path through to the existing native receipt consumer as well.
    assert b'sparse-decommit-v1' in data
    park,restore='_ios_private_decommit_park','_ios_private_recommit'
    decommit=rearmed['decommit'][0]
    sparse=dict(park=body(park)[0],recommit=body(restore)[0],
        producer=path(decommit,park),zero=path(decommit,'_ios_churn_decommit_zero'),
        map=path(park,'_ios_swap_map'),retire=path('_ios_swap_map','_madeira_private_commit_native_removed'),
        recommitCaller=path('_allocate_virtual_memory',restore),
        refresh=path(restore,'_anon_mmap_fixed'),offsetRelease=path(restore,'_ios_swap_release_range'))
    # Follow both the plain file fallback and the gaps in a partial growing
    # placement. An unrelated madvise call or an unreferenced selector in
    # __text must not qualify an older blanket-RANDOM producer.
    pager=dict(producer=body('_ios_swap_map')[0],
               advice=body('_ios_swap_private_pager_advice')[0],
               selector=body('_md_churn_pager_mode')[0],
               commitPath=path('_ios_swap_commit','_ios_swap_map'),
               partialPath=path('_ios_churn_reservation_commit','_ios_swap_map'))
    def ordered(proof, *steps):
        at=-1
        for targets in steps:
            site=next((s for s in proof['branchSites']
                       if s['offset']>at and s['target'] in targets),None)
            assert site, 'missing or out-of-order bulk pager branch: '+str(targets)
            at=site['offset']
    ordered(pager['producer'],('_mmap','_ios_ev_swap_map'),('_ios_swap_private_pager_advice',))
    ordered(pager['advice'],('_ios_cs2_current_private_owner',),('_md_churn_pager_mode',),('_madvise',))
    assert not any('pthread_cond_' in t or 'md_resource_growth_acquire' in t
                   for f in (park,restore) for t in body(f)[0]['branches'])
    # Trace direct calls from the actual commit producers. A policy string
    # alone (or unrelated callers retaining dead helpers) is insufficient.
    assert b'cs2-growing-reservation-v1' in data
    growth={}
    for producer,helpers in (
        ('_ios_churn_adaptive_commit',('_md_churn_growth_hint','_md_churn_ordinary_offer','_ios_churn_reservation_commit')),
        ('_ios_churn_medium_commit',('_md_churn_ordinary_offer',)),
        ('_ios_churn_reservation_commit',('_md_churn_growth_hint','_md_churn_growth_offer','_md_churn_large_plan')),
        ('_md_churn_growth_hint',('_md_churn_growth_ready',)),
        ('_md_churn_growth_offer',('_md_churn_reservation_room',))):
        branches=body(producer)[0]['branches']
        for helper in helpers:
            assert helper in branches and helper in defined, 'missing growth edge '+producer+' -> '+helper
            growth[helper]=body(helper)[0]
    return dict(policy='materialized-private-receipts-v1',privateDecommit=sparse,growthPlacement=growth,bulkPager=pager,imageSHA256=hashlib.sha256(data).hexdigest(),providers=providers,
        acquirePaths=acquired,finishPaths=finished,graphicsConsumer=gpu,graphicsDebt=protection,nativeRetirement=retirement,
        materializePaths=materialized,materializeTransfer=transfer,materializeLoop=proved,
        materializeFenceOffsets=fences,settlementBeforeMeasurement=settled,rearmPaths=rearmed,
        totalCapBytes=301989888,adaptiveCapBytes=268435456,legacyCapBytes=33554432,mediumViewCapBytes=16777216,
        recommit=reused,accounting='logical lifetime cap separate from unmaterialized physical debt; completed sparse fresh-zero writes transfer debt before a new physical measurement; native charge-dropping operations rearm first; no extra paid-reuse charge')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path,nargs='?');p.add_argument('--ipa',type=Path);a=p.parse_args()
    if a.ipa:
        with zipfile.ZipFile(a.ipa) as z:data=z.read('Payload/Madeira.app/Madeira.debug.dylib')
    else:
        assert a.image;data=a.image.read_bytes()
    print(json.dumps(inspect(data),sort_keys=True))
