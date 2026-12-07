#!/usr/bin/env python3
"""Metadata-only negative cases for the linked socket-code package gate."""
import importlib.util
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('destination_code', ROOT / 'tools/check-socket-destination-code.py')
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
base = 0x100000000
data = bytearray(0x2000)
struct.pack_into('<8I', data, 0, 0xfeedfacf, 0x100000c, 0, 6, 3, 232 + 24 + 80, 0, 0)
struct.pack_into('<II16s4Q4I', data, 32, 0x19, 232, b'__TEXT', base + 0x1000, 0x200,
                 0x1000, 0x200, 5, 5, 2, 0)
for at, name, address, size, flags, stride in [(104, b'__text', base + 0x1000, 0x100, 0x80000400, 0),
                                              (184, b'__stubs', base + 0x1100, 12, 8, 12)]:
    struct.pack_into('<16s16sQQ8I', data, at, name, b'__TEXT', address, size,
                     address - base, 2, 0, 0, flags, 0, stride, 0)
strings = bytearray(b'\0')
names = ['_ios_socket_capture_send_destination', '_async_send_proc', '_sock_ioctl', '_release_fileio', '_memcpy']
for i, name in enumerate(names):
    index = len(strings)
    strings += name.encode() + b'\0'
    struct.pack_into('<IBBHQ', data, 0x1800 + 16 * i, index, 1 if i == 4 else 0x0e,
                     0 if i == 4 else 1, 0, 0 if i == 4 else base + [0x1000, 0x1040, 0x1060, 0x1080][i])
struct.pack_into('<6I', data, 264, 2, 24, 0x1800, 5, 0x1850, len(strings))
data[0x1850:0x1850 + len(strings)] = strings
struct.pack_into('<20I', data, 288, 0xb, 80, *([0] * 12), 0x1980, 1, 0, 0, 0, 0)
struct.pack_into('<I', data, 0x1980, 4)
for at in range(0x1000, 0x110c, 4):
    struct.pack_into('<I', data, at, 0xd503201f)  # metadata fixture only, never executed
def branch(at, target, call=False):
    struct.pack_into('<I', data, at, (0x94000000 if call else 0x14000000) | (((target - at) // 4) & 0x3ffffff))
struct.pack_into('<II', data, 0x1000, 0xf9000001, 0xb9000802)
branch(0x1008, 0x1100)
branch(0x1040, 0x1080)
branch(0x1060, 0x1000, True)
proof = gate.inspect(data)
assert proof['producerCallers'] == ['_sock_ioctl']
for broken in [data.replace(b'_memcpy\0', b'_memset\0'),
               data[:0x1000] + b'\x1f\x20\x03\xd5' * 2 + data[0x1008:],
               data[:0x1060] + b'\x1f\x20\x03\xd5' + data[0x1064:]]:
    try:
        gate.inspect(broken)
    except AssertionError:
        pass
    else:
        raise AssertionError('stale/missing compiled socket operation accepted')
print('PASS linked-code gate: destination memcpy, state stores and actual producer call required; fixtures never execute instructions')
