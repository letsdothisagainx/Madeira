#!/usr/bin/env python3
"""Inspect the actual linked small-buffer producer, native leases and view propagation."""
import argparse
import hashlib
import json
from pathlib import Path
import struct


def growth_sites(start, caller, target, selector):
    """Require a direct AArch64 BL and a nonconstant decision in the linked helper."""
    sites = []
    for i, (word,) in enumerate(struct.iter_unpack('<I', caller)):
        if word >> 26 != 0b100101:
            continue
        displacement = ((word & 0x03ffffff) ^ 0x02000000) - 0x02000000
        pc = start + i * 4
        if pc + displacement * 4 == target:
            sites.append(pc)
    assert sites, 'native placement producer does not call the slab growth selector'
    # Accept both branch and conditional-select lowering. The executable
    # Metal fixture checks the admission boundaries of the same source.
    words = [word for word, in struct.iter_unpack('<I', selector)]
    assert len(words) >= 5 and any(
        w & 0xff000010 == 0x54000000 or  # B.cond
        w & 0x7c000000 == 0x34000000 or  # CBZ/CBNZ or TBZ/TBNZ
        w & 0x1fe00000 == 0x1a800000     # CSEL family
        for w in words
    ), 'slab growth selector has no compiled conditional decision'
    return sites


def inspect(data):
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
    assert symbols and indirect, 'linked placement proof needs native symbols and stubs'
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
    indirectoff, nindirect = indirect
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
        assert start, 'missing compiled placement function: ' + name
        section_end = next(a + n for a, n, f, _, _ in sections if a <= start < a + n and f & 0x80000000)
        end = min([section_end] + [v for v in defined.values() if start < v <= section_end])
        assert 0 < end - start <= 65536 and (end - start) % 4 == 0
        for vm, off, length in segments:
            if vm <= start and end - vm <= length:
                raw = data[off + start - vm:off + end - vm]
                break
        else:
            raise AssertionError('placement function is outside file-backed text')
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

    assert (b'[small-buffer-heap-v1] policy=placement-lease-v1 slab=16384 base=33554432 '
            b'cap=37748736 max-length=4096 empty-reserve=0 spill=dense-4k-v1\0') in data
    allocate, raw = body('_mdsb_new_buffer')
    growth, selector = body('_mdsb_growth_limit')
    allocate['growthCalls'] = growth_sites(allocate['address'], raw, growth['address'], selector)
    assert any(v in ('_memset','_bzero','___memset_chk') for v in allocate['branches']), 'placed buffer has no compiled zero initialization'
    assert '_objc_setAssociatedObject' in allocate['branches'], 'placed native buffer has no lifetime association'
    assert '_md_small_buffer_begin' in allocate['branches'], 'complete slab growth bypasses physical admission'
    inherit, _ = body('_mdsb_inherit')
    assert '_objc_getAssociatedObject' in inherit['branches'] and '_objc_setAssociatedObject' in inherit['branches']
    # C Unix implementations already start with an underscore; Mach-O adds
    # another. The single-underscore name is the public C thunk, which routes
    # indirectly through the Unix table and is not the allocation producer.
    producer, _ = body('__MTLDevice_newBuffer')
    assert '_mdsb_new_buffer' in producer['branches'], 'actual native buffer creator does not reach pool'
    views={}
    for name in ('__MTLBuffer_newTexture','__MTLTexture_newTextureView'):
        proof,_=body(name);assert '_mdsb_inherit' in proof['branches'],'view drops placement lifetime';views[name]=proof
    retire,_=body('_mdsb_retire')
    assert '_pthread_mutex_lock' in retire['branches'] and '_pthread_mutex_unlock' in retire['branches']
    dealloc,_=body('-[MadeiraSmallBufferLease dealloc]')
    assert '_mdsb_retire' in dealloc['branches'],'slot not tied to actual native lease deallocation'
    return dict(policy='placement-lease-v1',spill='dense-4k-v1',growthLimit=growth,
                nativeSHA256=hashlib.sha256(data).hexdigest(),allocation=allocate,producer=producer,
                inherit=inherit,views=views,retirement=retire,dealloc=dealloc)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('native', type=Path)
    args = parser.parse_args()
    print(json.dumps(inspect(args.native.read_bytes()), sort_keys=True))
