#!/usr/bin/env python3
"""Read the linked ARM64 destination-copy and deferred cleanup code; never run it."""
import argparse
import hashlib
import json
from pathlib import Path
import struct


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
    assert symbols and indirect, 'linked socket proof needs native symbols and stubs'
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
        assert start, 'missing compiled socket function: ' + name
        section_end = next(a + n for a, n, f, _, _ in sections if a <= start < a + n and f & 0x80000000)
        end = min([section_end] + [v for v in defined.values() if start < v <= section_end])
        assert 0 < end - start <= 65536 and (end - start) % 4 == 0
        for vm, off, length in segments:
            if vm <= start and end - vm <= length:
                raw = data[off + start - vm:off + end - vm]
                break
        else:
            raise AssertionError('socket function is outside file-backed text')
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

    capture, raw = body('_ios_socket_capture_send_destination')
    assert any(v in ('_memcpy', '___memcpy_chk') for v in capture['branches']), 'compiled capture does not copy address bytes'
    stores = sum(1 for i in range(0, len(raw), 4)
                 if (struct.unpack_from('<I', raw, i)[0] & 0x3b400000) in (0x39000000, 0x29000000))
    assert stores >= 2, 'compiled capture does not publish pointer and length'
    cleanup, _ = body('_async_send_proc')
    assert '_release_fileio' in cleanup['branches'], 'deferred socket completion has no request release'
    callers = []
    for name in ('_sock_ioctl_send', '_sock_ioctl'):
        if name in defined:
            entry, _ = body(name)
            if '_ios_socket_capture_send_destination' in entry['branches']:
                callers.append(name)
    assert callers, 'actual AFD send producer does not call the compiled destination copy'
    return dict(policy='submission-owned-v1', nativeSHA256=hashlib.sha256(data).hexdigest(),
                capture=capture, cleanup=cleanup, producerCallers=callers,
                scope='linked instructions and caller; runtime benefit requires device evidence')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('native', type=Path)
    args = parser.parse_args()
    print(json.dumps(inspect(args.native.read_bytes()), sort_keys=True))
