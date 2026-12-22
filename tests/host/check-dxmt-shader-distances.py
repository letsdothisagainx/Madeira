#!/usr/bin/env python3
"""Compare the shipping shader cache with a973c438 using owned byte arrays."""
from pathlib import Path
import hashlib
import os
import re
import shlex
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
OLD = ROOT / 'tests/host/fixtures/shader-bytecode-a973c438.hpp'
NEW = ROOT / 'build/dxmt-ios/shader_bytecode.hpp'
assert hashlib.sha256(OLD.read_bytes()).hexdigest() == '7068bbbcb9b1b50509c357f6b42ff8a813e539185b72761fe90110d5655c6fc1'

# One complete, unmodified ISGN/OSGN/SHDR program from the pinned Wine tests.
source = (ROOT / 'wine/dlls/d3d11/tests/d3d11.c').read_bytes()
programs = []
for match in re.finditer(rb'0x43425844(?:[,\s]+0x[0-9a-fA-F]{8}){1023,}', source):
    words = [int(w, 16) for w in match.group().replace(b',', b' ').split()]
    data = struct.pack('<%dI' % len(words), *words)
    if hashlib.sha256(data).hexdigest() == '9bcc5f6f46cbaffde418d5783d702f895b5ec638b10a8316c6e45405b1ce6072':
        assert words[6] == len(data) and data[words[10]:words[10]+4] == b'SHDR'
        programs.append(data)
assert len(programs) == 1

CPP = r'''
#define ShaderBytecode Installed
#include "shader-bytecode-a973c438.hpp"
#undef ShaderBytecode
#include "exposed.hpp"
#include <cassert>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <vector>
using namespace dxmt;
using Bytes = std::vector<uint8_t>;

static size_t compare(const Bytes &b, size_t &old_total, size_t &new_total) {
  Installed before;
  ShaderBytecode after;
  const auto count = ShaderBytecode::shortMatches();
  before.assign(b.data(), b.data() + b.size());
  after.assign(b.data(), b.data() + b.size());
  const size_t old = before.storage_size(), now = after.storage_size();
  const auto matches = ShaderBytecode::shortMatches() - count;
  assert(now <= old);
  if (before.packed()) assert(after.packed() && old - now == matches);
  auto a = before.view();
  auto c = after.view();
  assert(!std::memcmp(a.data, b.data(), b.size()));
  assert(!std::memcmp(c.data, b.data(), b.size()));
  after.clear();
  if (c.restored) assert(!std::memcmp(c.data, b.data(), b.size()));
  old_total += old;
  new_total += now;
  return matches;
}

// Supply literal prefixes and explicit distance tags to the production
// decoder on both sides of the direct/extended boundary. Exercise positions
// above 64 KiB too, where all legal offsets must remain representable.
static void boundary(size_t position, size_t direct) {
  assert(ShaderBytecode::shortDistanceCount(position) == direct);
  Bytes prefix;
  for (size_t p=0; p<position;) {
    const size_t n = std::min<size_t>(128, position-p);
    prefix.push_back(uint8_t(n-1));
    for (size_t i=0; i<n; ++i,++p) prefix.push_back(uint8_t(p%251));
  }
  const size_t farthest = std::min<size_t>(65535, position);
  for (size_t offset : {size_t{1}, direct, direct+1, farthest}) {
    if (!offset || offset>farthest) continue;
    Bytes encoded=prefix, dst(position+131);
    encoded.push_back(0xff);
    if (offset>direct) encoded.push_back(uint8_t(direct + (offset-1)/256));
    encoded.push_back(uint8_t(offset-1));
    assert(ShaderBytecode::unpackCompact(encoded.data(), encoded.size(), dst.data(), dst.size()));
    for (size_t i=position; i<dst.size(); ++i) assert(dst[i] == dst[i-offset]);
    assert(!ShaderBytecode::unpackCompact(encoded.data(), encoded.size()-1, dst.data(), dst.size()));
    assert(!ShaderBytecode::unpackCompact(encoded.data(), encoded.size(), dst.data(), dst.size()-1));
  }
  if (position>=65536) {
    prefix.insert(prefix.end(), {0x80,0xff,0xff}); // 65536 exceeds lookbehind
    Bytes dst(position+4);
    assert(!ShaderBytecode::unpackCompact(prefix.data(), prefix.size(), dst.data(), dst.size()));
  }
}

int main(int argc,char **argv) {
  assert(argc==2);
  std::ifstream input(argv[1],std::ios::binary);
  const Bytes program((std::istreambuf_iterator<char>(input)),std::istreambuf_iterator<char>());
  assert(program.size()==12712);
  size_t old=0, now=0;
  const auto matches=compare(program,old,now);
  assert(matches>0 && now<old);
  std::printf("SHADER_DISTANCE Wine-D3D11 logical=%zu old=%zu new=%zu direct=%llu\n",
              program.size(), old, now, (unsigned long long)matches);
  boundary(1,256); boundary(256,256); boundary(257,254); boundary(512,254);
  boundary(513,253); boundary(32768,128); boundary(65280,1);
  boundary(65281,0); boundary(65535,0); boundary(65536,0); boundary(73728,0);
  old=now=0;
  uint32_t r=73;
  auto next=[&] {r=r*1664525u+1013904223u; return uint8_t(r>>24);};
  for (size_t n : {4095,4096,4097,8192,16384,32768,65280,65535,65536,65537,131072}) {
    for (unsigned stride : {1,4,19,64,127,128,192,254,255,256,257,512,4096,65535}) {
      Bytes b(n);
      for (size_t i=0; i<n; ++i) b[i]=i>=stride && (i%255)<231 ? b[i-stride] : next();
      compare(b,old,now);
    }
  }
  std::printf("SHADER_DISTANCE mixed-synthetic old=%zu new=%zu\n",old,now);
  assert(now<old);
  // Owned bytes including workspace, exact output capacity and raw fallback.
  Bytes flat(8192,7), encoded(flat.size()), decoded(flat.size());
  std::vector<uint32_t> history(4096);
  size_t hits=0;
  auto pack=[&](size_t capacity) {
    std::fill(history.begin(),history.end(),0);
    hits=0;
    return ShaderBytecode::packCompact(flat.data(),flat.size(),encoded.data(),capacity,history.data(),hits);
  };
  const auto used=pack(encoded.size());
  assert(used && hits && !pack(used-1) && pack(used)==used);
  assert(ShaderBytecode::unpackCompact(encoded.data(),used,decoded.data(),decoded.size()) && flat==decoded);
  {
    ShaderBytecode::Workspace busy(4u<<20);
    ShaderBytecode raw;
    raw.assign(program.data(),program.data()+program.size());
    assert(!raw.packed() && raw.storage_size()==program.size());
    assert(!std::memcmp(raw.view().data,program.data(),program.size()));
  }
  assert(!ShaderBytecode::retainedStorage() && !ShaderBytecode::workspaceBytes());
  std::puts("PASS bit-exact pinned shader, mixed controls, short/long transitions, overlap, truncation and workspace fallback");
}
'''

with tempfile.TemporaryDirectory(prefix='shader-distance-') as directory:
    tmp = Path(directory)
    text = NEW.read_text()
    assert text.count('class ShaderBytecode {') == 1
    (tmp / 'exposed.hpp').write_text(text.replace('class ShaderBytecode {', 'class ShaderBytecode { public:'))
    (tmp / 'program.dxbc').write_bytes(programs[0])
    cpp = tmp / 'codec.cpp'
    cpp.write_text(CPP)
    exe = tmp / 'codec'
    subprocess.run([*shlex.split(os.environ.get('CXX', 'c++')), '-std=c++20', '-O1', '-g',
                    '-fsanitize=address,undefined', '-fno-omit-frame-pointer', '-I'+str(OLD.parent),
                    str(cpp), '-o', str(exe)], check=True)
    subprocess.run([str(exe), str(tmp / 'program.dxbc')], check=True, timeout=45)
