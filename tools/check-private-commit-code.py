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
    assert symbols, 'linked upload proof needs native symbols'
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
        assert start, 'missing compiled upload function: ' + name
        section_end = next((a + n for a, n, f, _, _ in sections if a <= start < a + n and f & 0x80000000),None)
        assert section_end is not None,'upload symbol is not executable text: '+name
        end = min([section_end] + [v for v in defined.values() if start < v <= section_end])
        assert 0 < end - start <= 65536 and (end - start) % 4 == 0
        for vm, off, length in segments:
            if vm <= start and end - vm <= length:
                raw = data[off + start - vm:off + end - vm]
                break
        else:
            raise AssertionError('upload function is outside file-backed text')
        branches = []
        for i in range(0, len(raw), 4):
            word = struct.unpack_from('<I', raw, i)[0]
            if word & 0x7c000000 == 0x14000000:
                imm = word & 0x03ffffff
                if imm & 0x02000000:
                    imm -= 0x04000000
                target = start + i + imm * 4
                branches.append(destinations.get(target, hex(target)))
        return dict(address=start, bytes=len(raw), codeSHA256=hashlib.sha256(raw).hexdigest(), branches=branches), raw

    return {name:address for name,address in defined.items() if any(a<=address<a+n and flags & 0x80000000 for a,n,flags,_,_ in sections)},body

def inspect(data):
    assert b'private-lifetime-receipts-v1' in data
    defined,body=native_functions(data)
    names=('_madeira_private_commit_acquire','_madeira_private_commit_finish',
        '_madeira_private_commit_retire','_madeira_private_commit_native_removed',
        '_madeira_private_commit_reserved','_md_private_commit_debt',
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
    for name in roots:
        assert any('mmap' in branch for branch in body(name)[0]['branches']), 'missing fresh zero producer: '+name
    reused=body('_ios_churn_recommit_zero')[0]
    assert '_madeira_private_commit_acquire' not in reused['branches'], 'paid recommit must not buy new debt'
    gpu=path('__madeira_ctl','_md_resource_growth_acquire')
    protection=path('_md_resource_growth_acquire','_md_private_commit_debt')
    retirement=[name for name in defined if name.startswith('_md_churn_') and '_madeira_private_commit_native_removed' in body(name)[0]['branches']]
    assert retirement,'no native retirement proof reaches lifetime receipts'
    assert '_madeira_private_commit_retire' in providers['_madeira_private_commit_native_removed']['branches']
    assert '_madeira_private_commit_retire' in providers['_madeira_private_commit_finish']['branches']
    assert '_pthread_mutex_trylock' in providers['_madeira_private_commit_acquire']['branches']
    assert not any('pthread_mutex_lock' in target or 'pthread_cond_' in target for target in providers['_madeira_private_commit_acquire']['branches'])
    return dict(policy='private-lifetime-receipts-v1',imageSHA256=hashlib.sha256(data).hexdigest(),providers=providers,
        acquirePaths=acquired,finishPaths=finished,graphicsConsumer=gpu,graphicsDebt=protection,nativeRetirement=retirement,
        totalCapBytes=301989888,adaptiveCapBytes=268435456,legacyCapBytes=33554432,mediumViewCapBytes=16777216,
        recommit=reused,accounting='full prospective lifetime incl untouched/resident; no residency refunds or extra paid-reuse charge')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path,nargs='?');p.add_argument('--ipa',type=Path);a=p.parse_args()
    if a.ipa:
        with zipfile.ZipFile(a.ipa) as z:data=z.read('Payload/Madeira.app/Madeira.debug.dylib')
    else:
        assert a.image;data=a.image.read_bytes()
    print(json.dumps(inspect(data),sort_keys=True))
