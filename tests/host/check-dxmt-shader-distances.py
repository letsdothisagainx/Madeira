#!/usr/bin/env python3
"""Compare a973c438, dcb8fa9e and the shipping shader cache using owned arrays."""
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
COMPACT = OLD.with_name('shader-bytecode-dcb8fa9e.hpp')
assert hashlib.sha256(COMPACT.read_bytes()).hexdigest() == '67bbe5aa545670e9c6466a93fbe1f425a2752b944088b249796f6b02c16175a6'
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
#define ShaderBytecode Original
#include "shader-bytecode-a973c438.hpp"
#undef ShaderBytecode
#define ShaderBytecode Compact
#include "compact.hpp"
#undef ShaderBytecode
#include "exposed.hpp"
#include <cassert>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <vector>
using namespace dxmt;
using Bytes = std::vector<uint8_t>;

// Compare the installed and shipping owners with the same input and scratch
// limits. A change in greedy token cost need not help every stream.
struct Totals {
  size_t installed = 0, candidate = 0, larger = 0, smaller = 0;
  void add(const Bytes &data) {
    Compact before;
    ShaderBytecode after;
    before.assign(data.data(), data.data()+data.size());
    after.assign(data.data(), data.data()+data.size());
    assert(after.size()==data.size() && after.storage_size()<=data.size());
    assert(ShaderBytecode::retainedStorage()==after.storage_size());
    assert(!ShaderBytecode::workspaceBytes());
    installed+=before.storage_size();
    candidate+=after.storage_size();
    smaller+=after.storage_size()<before.storage_size();
    larger+=after.storage_size()>before.storage_size();
    const auto a=before.view();
    const auto b=after.view();
    assert(!std::memcmp(a.data,data.data(),data.size()));
    assert(!std::memcmp(b.data,data.data(),data.size()));
    after.clear();
    if (b.restored) assert(!std::memcmp(b.data,data.data(),data.size()));
  }
  void print(const char *name) const {
    std::printf("SHADER_WORDS %s installed=%zu candidate=%zu smaller=%zu larger=%zu\n",
                name,installed,candidate,smaller,larger);
  }
};

static void checkStream(const Bytes &encoded,const Bytes &expected) {
  Bytes dst(expected.size());
  auto decode=[&](size_t size,size_t length) {
    return ShaderBytecode::unpackWords(encoded.data(),size,dst.data(),length);
  };
  assert(decode(encoded.size(),dst.size()) && dst==expected);
  assert(!decode(encoded.size(),dst.size()-1));
  const size_t start=encoded.size()>300 ? encoded.size()-7 : 0;
  for(size_t i=start;i<encoded.size();++i) assert(!decode(i,dst.size()));
}

// Exact capacity and one byte short on real tag boundaries. Leave a guard
// byte after the advertised span even in hosts without allocator redzones.
static Bytes encode(const Bytes &src) {
  Bytes out(2*src.size()+8);
  auto pack=[&](size_t capacity) {
    std::vector<uint32_t> history(4096);
    size_t hits=0;
    out[capacity]=0xde;
    size_t n=ShaderBytecode::packWords(src.data(),src.size(),out.data(),capacity,history.data(),hits);
    assert(out[capacity]==0xde && n<=capacity);
    return n;
  };
  const size_t n=pack(out.size()-1);
  assert(n && !pack(n-1) && pack(n)==n);
  out.resize(n);
  checkStream(out,src);
  return out;
}

static void wordTags() {
  // A cycle of 1..4 distinct bytes followed by overlapping repeats produces
  // the complete fused tag range, excluding the two shorter word encodings.
  for(unsigned n=1;n<=4;++n) for(unsigned count=4;count<=19;++count) {
    Bytes b;
    for(unsigned i=0;i<n+count;++i) b.push_back(uint8_t(1+i%n));
    const auto encoded=encode(b);
    if(n==4 && (count==4 || count==8)) {
      checkStream({uint8_t(0x70+count-4),1,2,3,4,3},b);
      continue;
    }
    assert(encoded[0]==0x40+16*(n-1)+(count-4) && encoded.size()==n+2);
  }
  for(unsigned offset=4;offset<=64;offset+=4) for(unsigned count : {4,8}) {
    Bytes b;
    for(unsigned i=0;i<offset+count;++i) b.push_back(uint8_t(i%offset));
    assert(encode(b).back()==0x20+(count==8 ? 16 : 0)+(offset/4-1));
  }
  for(size_t n : {1,30,31,32,33,286,287,288}) {
    Bytes b;
    // Unique 4-byte windows even across 256.
    for(size_t i=0;i<n;++i) b.push_back(uint8_t(i<256 ? i : 255-i%256));
    const auto encoded=encode(b);
    assert(encoded[0]==std::min<size_t>(31,n-1));
    if(n>=32) assert(encoded[1]==std::min<size_t>(255,n-32));
  }
  Bytes dst(128);
  for(const Bytes &bad : {Bytes{0x20},Bytes{0x3f},Bytes{0x1f},Bytes{0x1f,255,0},
                         Bytes{0x40,0,1},Bytes{0x80,0},Bytes{0x7f,1,2,3,4,4}}) {
    assert(!ShaderBytecode::unpackWords(bad.data(),bad.size(),dst.data(),dst.size()));
  }
}

static size_t compare(const Bytes &b, size_t &old_total, size_t &new_total) {
  Original before;
  Compact after;
  const auto count = Compact::shortMatches();
  before.assign(b.data(), b.data() + b.size());
  after.assign(b.data(), b.data() + b.size());
  const size_t old = before.storage_size(), now = after.storage_size();
  const auto matches = Compact::shortMatches() - count;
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
  assert(Compact::shortDistanceCount(position) == direct);
  assert(ShaderBytecode::shortDistanceCount(position) == direct);
  // Use 1..31-byte literal runs, valid in both formats. Keep the last
  // byte separate so a one-byte fused lead crosses the distance transition.
  Bytes prefix;
  for (size_t p=0; p<position-1;) {
    const size_t n = std::min<size_t>(31, position-1-p);
    prefix.push_back(uint8_t(n-1));
    for (size_t i=0; i<n; ++i,++p) prefix.push_back(uint8_t(p%251));
  }
  prefix.push_back(0);
  prefix.push_back(uint8_t((position-1)%251));
  const size_t farthest = std::min<size_t>(65535, position);
  for (size_t offset : {size_t{1}, direct, direct+1, farthest}) {
    if (!offset || offset>farthest) continue;
    Bytes encoded=prefix, dst(position+131);
    encoded.push_back(0xff);
    if (offset>direct) encoded.push_back(uint8_t(direct + (offset-1)/256));
    encoded.push_back(uint8_t(offset-1));
    assert(Compact::unpackCompact(encoded.data(), encoded.size(), dst.data(), dst.size()));
    for (size_t i=position; i<dst.size(); ++i) assert(dst[i] == dst[i-offset]);
    assert(!Compact::unpackCompact(encoded.data(), encoded.size()-1, dst.data(), dst.size()));
    assert(!Compact::unpackCompact(encoded.data(), encoded.size(), dst.data(), dst.size()-1));
    checkStream(encoded,dst);
    encoded[prefix.size()-2]=0x4f;  // one literal followed by a 19-byte match
    encoded.erase(encoded.begin()+prefix.size()); // drop standalone match tag
    dst.resize(position+19);
    checkStream(encoded,dst);
  }
  if (direct>0 && direct<256) {
    Bytes noncanonical=prefix, dst(position+4);
    noncanonical.insert(noncanonical.end(), {0x80,uint8_t(direct),0}); // extended offset 1
    assert(!ShaderBytecode::unpackWords(noncanonical.data(),noncanonical.size(),dst.data(),dst.size()));
  }
  if (position>=65536) {
    prefix.insert(prefix.end(), {0x80,0xff,0xff}); // 65536 exceeds lookbehind
    Bytes dst(position+4);
    assert(!Compact::unpackCompact(prefix.data(), prefix.size(), dst.data(), dst.size()));
    assert(!ShaderBytecode::unpackWords(prefix.data(), prefix.size(), dst.data(), dst.size()));
  }
}

int main(int argc,char **argv) {
  assert(argc==2);
  std::ifstream input(argv[1],std::ios::binary);
  const Bytes program((std::istreambuf_iterator<char>(input)),std::istreambuf_iterator<char>());
  assert(program.size()==12712);
  Totals wine,mixed,repeated,noise;
  wine.add(program);
  wine.print("Wine-D3D11");
  assert(wine.candidate<wine.installed);
  encode(program);
  wordTags();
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
      mixed.add(b);
    }
  }
  std::printf("SHADER_DISTANCE mixed-synthetic old=%zu new=%zu\n",old,now);
  assert(now<old);
  mixed.print("mixed-synthetic");
  for(size_t n : {4096,65535,65536,131072}) {
    Bytes b(n);
    for(auto &v : b) v=next();
    noise.add(b);
    encode(b);
    for(size_t i=0; i<n; ++i) b[i]=uint8_t(i%4);
    repeated.add(b);
    encode(b);
  }
  noise.print("random");
  repeated.print("repeated");
  assert(noise.installed==noise.candidate);
  // The 32-byte literal escape can cost an extra byte per run. Expose
  // this tradeoff alongside the mixed corpus, and verify every restored byte.
  Totals adverse;
  Bytes longRuns(16384);
  for(size_t i=0;i<longRuns.size();++i) longRuns[i]=(i%128<64) ? next() : longRuns[i-64];
  adverse.add(longRuns);
  adverse.print("long-literal-runs");
  encode(longRuns);
  // Owned bytes including workspace, exact output capacity and raw fallback.
  Bytes flat(8192,7), encoded(flat.size()), decoded(flat.size());
  std::vector<uint32_t> history(4096);
  size_t hits=0;
  auto pack=[&](size_t capacity) {
    std::fill(history.begin(),history.end(),0);
    hits=0;
    return Compact::packCompact(flat.data(),flat.size(),encoded.data(),capacity,history.data(),hits);
  };
  encode(flat);
  const auto used=pack(encoded.size());
  assert(used && hits && !pack(used-1) && pack(used)==used);
  assert(Compact::unpackCompact(encoded.data(),used,decoded.data(),decoded.size()) && flat==decoded);
  {
    Compact::Workspace busy(4u<<20);
    Compact raw;
    raw.assign(program.data(),program.data()+program.size());
    assert(!raw.packed() && raw.storage_size()==program.size());
    assert(!std::memcmp(raw.view().data,program.data(),program.size()));
  }
  {
    ShaderBytecode::Workspace busy(4u<<20);
    ShaderBytecode raw;
    raw.assign(program.data(),program.data()+program.size());
    assert(!raw.packed() && raw.storage_size()==program.size());
    assert(!std::memcmp(raw.view().data,program.data(),program.size()));
  }
  assert(!ShaderBytecode::retainedLogical() && !ShaderBytecode::retainedStorage() && !ShaderBytecode::workspaceBytes());
  assert(!Compact::retainedStorage() && !Compact::workspaceBytes());
  std::puts("PASS bit-exact pinned shader, mixed controls, word/fused tags, short/long transitions, overlap, truncation and workspace fallback");
}
'''

with tempfile.TemporaryDirectory(prefix='shader-distance-') as directory:
    tmp = Path(directory)
    for file, name in [(COMPACT, 'compact.hpp'), (NEW, 'exposed.hpp')]:
        text = file.read_text()
        assert text.count('class ShaderBytecode {') == 1
        (tmp / name).write_text(text.replace('class ShaderBytecode {', 'class ShaderBytecode { public:'))
    (tmp / 'program.dxbc').write_bytes(programs[0])
    cpp = tmp / 'codec.cpp'
    cpp.write_text(CPP)
    exe = tmp / 'codec'
    subprocess.run([*shlex.split(os.environ.get('CXX', 'c++')), '-std=c++20', '-O1', '-g',
                    '-fsanitize=address,undefined', '-fno-omit-frame-pointer', '-I'+str(OLD.parent),
                    str(cpp), '-o', str(exe)], check=True)
    subprocess.run([str(exe), str(tmp / 'program.dxbc')], check=True, timeout=45)
