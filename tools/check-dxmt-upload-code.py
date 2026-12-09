#!/usr/bin/env python3
"""Require actual compiled completed-tail calls in PE and native initializers.
Read-only metadata inspection; never load or execute target instructions.
"""
import argparse,hashlib,json,runpy,struct
from pathlib import Path
POLICY=b'[upload-batch-start-v1] policy=completed-tail-v1'

def inspect_native(data):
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

    matches=[name for name in defined if 'rewind_completed_tail' in name and '$' not in name and
             any(a <= defined[name] < a+n and flags & 0x80000000 for a,n,flags,_,_ in sections)]
    assert len({defined[name] for name in matches})==1, 'missing/ambiguous native completed-tail implementation'
    helper=matches[0];implementation,raw=body(helper)
    assert any(raw) and len(raw)>=4
    callers=[]
    for name in defined:
        if not any(tag in name for tag in ('prepareUploadLocked','initWithData')):continue
        # Function-local receipt/constants have the enclosing method in their
        # mangled name too. Only instruction sections can contain callers.
        if not any(a <= defined[name] < a+n and flags & 0x80000000 for a,n,flags,_,_ in sections):continue
        proof,raw=body(name)
        if helper in proof['branches']:callers.append(dict(symbol=name,**proof))
    assert callers,'actual native initializer does not call completed-tail preparation'
    return dict(policy='completed-tail-v1',nativeSHA256=hashlib.sha256(data).hexdigest(),implementation=dict(symbol=helper,**implementation),callers=callers)


def inspect(data):
    assert POLICY in data,'missing completed-tail policy'
    if data[:2]==b'MZ':
        pe=runpy.run_path(str(Path(__file__).with_name('check-dxmt-incomplete-code.py')))
        return pe['inspect'](data,names=['rewind_completed_tail'],caller_tags=('prepareUploadLocked','initWithData'),policy='completed-tail-v1')
    return inspect_native(data)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);a=p.parse_args()
    print(json.dumps(inspect(a.image.read_bytes()),sort_keys=True))
