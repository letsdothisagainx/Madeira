#!/usr/bin/env python3
"""Normal owned-data checks of the production bytecode storage implementation."""
from pathlib import Path
import os
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
CPP = r'''
#include "shader_bytecode.hpp"
#include <cassert>
#include <cstdio>
#include <thread>
#include <vector>
using dxmt::ShaderBytecode;
static std::vector<uint8_t> data(size_t n,bool repeated){
 std::vector<uint8_t> bytes(n);uint32_t state=0x51349a27;
 for(size_t i=0;i<n;++i){state^=state<<13;state^=state>>17;state^=state<<5;bytes[i]=repeated?uint8_t((i%223)*19):uint8_t(state);}
 return bytes;
}
static void one(size_t size,bool repeated){
 auto bytes=data(size,repeated);const uint8_t empty=0;
 const auto*p=bytes.empty()?&empty:bytes.data();
 const auto before=ShaderBytecode::retainedStorage();
 {
  ShaderBytecode owner;owner.assign(p,p+size);assert(owner.size()==size);
  assert(owner.storage_size()<=size && ShaderBytecode::retainedStorage()==before+owner.storage_size());
  if(owner.packed())assert(owner.storage_size()<=size-size/8);
  if(size>=4096 && size<=(2u<<20) && repeated)assert(owner.packed());
  if(size<4096 || size>(2u<<20))assert(!owner.packed());
  auto restored=owner.view();assert(!size || !std::memcmp(restored.data,p,size));
  // The compressed source and a restored view have independent lifetimes.
  owner.clear();if(restored.restored)assert(!size || !std::memcmp(restored.data,p,size));
 }
 assert(ShaderBytecode::retainedStorage()==before && ShaderBytecode::workspaceBytes()==0);
}
int main(){
 for(size_t n:{size_t(0),size_t(1),size_t(3),size_t(127),size_t(4095),size_t(4096),size_t(4097),size_t(65536),size_t(2u<<20),size_t((2u<<20)+1)}){
  one(n,false);one(n,true);
 }
 // Repeated and overlapping matches, long literals and every length tail.
 for(size_t n=4096;n<4356;++n){one(n,false);one(n,true);}
 for(unsigned period=1;period<=16;++period){
  std::vector<uint8_t> bytes(65539);for(size_t i=0;i<bytes.size();++i)bytes[i]=uint8_t(i%period);
  ShaderBytecode owner;owner.assign(bytes.data(),bytes.data()+bytes.size());assert(owner.packed());
  auto restored=owner.view();assert(!std::memcmp(restored.data,bytes.data(),bytes.size()));
 }
 {auto bytes=data(65536,true);ShaderBytecode cache;cache.assign(bytes.data(),bytes.data()+bytes.size());
  std::printf("owned-fixture logical=%zu stored=%zu saved-capacity=%zu physical-saving=unmeasured\n",cache.size(),cache.storage_size(),cache.size()-cache.storage_size());
  const auto original=cache.view();cache.assign(original.data,original.data+cache.size());
  const auto again=cache.view();assert(!std::memcmp(again.data,bytes.data(),bytes.size()));}
 {auto bytes=data(2u<<20,true);std::vector<std::thread> workers;
  for(unsigned i=0;i<16;++i)workers.emplace_back([&]{for(unsigned j=0;j<3;++j){
   ShaderBytecode owner;owner.assign(bytes.data(),bytes.data()+bytes.size());
   assert(ShaderBytecode::workspaceBytes()<=(4u<<20));auto view=owner.view();assert(!std::memcmp(view.data,bytes.data(),bytes.size()));
  }});
  for(auto&t:workers)t.join();}
 assert(!ShaderBytecode::retainedLogical()&&!ShaderBytecode::retainedStorage()&&!ShaderBytecode::workspaceBytes());
 std::puts("PASS exact bytes, raw fallback, size bounds, overlapping matches, transactional self-replacement, retirement, concurrent 4MiB scratch cap; no GPU or iPhone-memory claim");
}
'''
with tempfile.TemporaryDirectory(prefix='madeira-bytecode-') as directory:
    source=Path(directory)/'fixture.cpp'
    source.write_text(CPP)
    exe=Path(directory)/'fixture'
    subprocess.run([*shlex.split(os.environ.get('CXX','c++')),'-std=c++20','-O1','-g','-pthread',
                    '-fsanitize=address,undefined','-I'+str(ROOT/'build/dxmt-ios'),str(source),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True,timeout=45)
