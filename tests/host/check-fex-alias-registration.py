#!/usr/bin/env python3
"""Compile actual staged alias metadata operations; never execute guest bytes."""
from pathlib import Path
import os,re,subprocess,tempfile
ROOT=Path(__file__).resolve().parents[2]
def function(s,sig):
 a=s.index(sig);b=s.index('{',a);d=0
 for t in re.finditer(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[{}]',s[b:],re.S):
  if t[0]=='{':d+=1
  elif t[0]=='}':
   d-=1
   if not d:return s[a:b+t.end()]
 raise AssertionError(sig)
def alias_code(s,new):
 prefix=s[s.index('struct IosAliasEntry {'):s.index('\nextern "C" {\n\n// ml357:')]
 table=s[s.index('static constexpr uint64_t kIosSubfloorDefaultFloor' if new else 'static constexpr uint64_t kIosSubfloorFloor'):s.index('/* ======================= end ml951 SUB-FLOOR WINDOWS')]
 functions=(function(s,'static uint64_t IosAliasReceipt(')+'\n' if new else '')+function(s,('uint64_t' if new else 'void')+' BTCpu64IosAddAliasMapping(')+'\n'+function(s,'uint64_t IosJitTranslate(')+'\n'+function(s,'uint64_t IosJitReverseTranslate(')
 return '#include <cstdint>\n#include <cstddef>\n#include <cstdio>\n#include <atomic>\n#include <cstring>\n#include "fex_alias_contract.h"\nnamespace LogMan::Msg {template<class...T>void EFmt(T...) {}}\n'+prefix+table+functions
main=r'''
#define CHECK(x) do{if(!(x)){std::fprintf(stderr,"line %d: %s\n",__LINE__,#x);return 1;}}while(0)
static void reset(){std::memset(IosAliasEntries,0,sizeof(IosAliasEntries));IosAliasCount=0;IosAliasLast=nullptr;g_JitLow=~0ull;g_JitHigh=0;}
static constexpr uint64_t Pe=0x71ba970000,Pool=0x7c2bf44000,Bytes=0xb0000,Rva=0x2ece6;
int main(){
 reset();
 for(unsigned i=0;i<160+125;i++)BTCpu64IosAddAliasMapping(0x5000000000ull+i*0x100000ull,0x6000000000ull+i*0x100000ull,0x10000);
 RECEIPT_CALL
#if NEW
 unsigned status=0,n=0;CHECK(madeira_alias_receipt(result,&status,&n)&&status==1&&n==286);
 CHECK(MadeiraFEXAliasABIV1==MADEIRA_FEX_ALIAS_ABI_V1&&kMaxEntries==MADEIRA_FEX_ALIAS_CAPACITY);
 CHECK(IosJitReverseTranslate(Pool+Rva)==Pe+Rva&&IosJitTranslate(Pe+Rva)==Pool+Rva);
 CHECK(IosJitReverseTranslate(Pool+Bytes)==Pool+Bytes);
 CHECK(IosJitReverseTranslate(Pool-1)==Pool-1);
 puts("PASS actual staged FEX: 160 startup + 125 late mappings, then recorded winhttp tuple at entry 286, both address translations correct");
 result=BTCpu64IosAddAliasMapping(Pe,Pool,Bytes);CHECK(madeira_alias_receipt(result,&status,&n)&&status==2&&n==286);
 result=BTCpu64IosAddAliasMapping(Pe+0x1000,Pool+0x200000,Bytes);CHECK(madeira_alias_receipt(result,&status,&n)&&status==3&&n==286);
 CHECK(IosJitReverseTranslate(Pool+Rva)==Pool+Rva);
 CHECK(IosJitTranslate(Pe+0x1000+Rva)==Pool+0x200000+Rva);
 result=BTCpu64IosAddAliasMapping(Pe+0x400000,Pool+0x200000,Bytes);
 CHECK(madeira_alias_receipt(result,&status,&n)&&status==3&&n==286);
 CHECK(IosJitTranslate(Pe+0x1000+Rva)==Pe+0x1000+Rva);
 CHECK(IosJitReverseTranslate(Pool+0x200000+Rva)==Pe+0x400000+Rva);
 puts("PASS exact duplicate, PE overlap and pool reuse retire stale lookup entries without changing live occupancy");
 // Canonicalization is not code permission: ordinary data remains data.
 CHECK(IosJitReverseTranslate(Pool+0x200000+0x40000)==Pe+0x400000+0x40000);
 auto executable=[](uint64_t p){return p>=Pe+0x400000+0x10000&&p-(Pe+0x400000+0x10000)<0x1ed69;};
 CHECK(executable(IosJitReverseTranslate(Pool+0x200000+Rva)));
 CHECK(!executable(IosJitReverseTranslate(Pool+0x200000+0x40000)));
 CHECK(!executable(IosJitReverseTranslate(Pool+0x900000)));
 reset();for(unsigned i=0;i<kMaxEntries;i++){
  result=BTCpu64IosAddAliasMapping(0x5000000000ull+i*0x100000ull,0x6000000000ull+i*0x100000ull,0x10000);
  CHECK(madeira_alias_receipt(result,&status,&n)&&status==1&&n==i+1);
 }
 result=BTCpu64IosAddAliasMapping(Pe,Pool,Bytes);
 CHECK(madeira_alias_receipt(result,&status,&n)&&status==5&&n==kMaxEntries);
 CHECK(IosJitReverseTranslate(Pool+Rva)==Pool+Rva&&IosAliasCount==kMaxEntries);
 result=BTCpu64IosAddAliasMapping(UINT64_MAX-7,Pool,32);
 CHECK(madeira_alias_receipt(result,&status,&n)&&status==0&&n==kMaxEntries);
 CHECK(!madeira_alias_receipt(0,&status,&n));
 puts("PASS genuine 672-entry exhaustion returns checked refusal; invalid/unknown addresses are not made executable");
 // Save/restore numeric metadata models independently loaded private CPU images.
 IosAliasEntry saved[MADEIRA_FEX_ALIAS_CAPACITY];std::memcpy(saved,IosAliasEntries,sizeof(saved));
 reset();BTCpu64IosAddAliasMapping(Pe,Pool,Bytes);CHECK(IosJitReverseTranslate(Pool+Rva)==Pe+Rva);
 reset();std::memcpy(IosAliasEntries,saved,sizeof(saved));IosAliasCount=MADEIRA_FEX_ALIAS_CAPACITY;
 CHECK(IosJitTranslate(Pe+Rva)==Pe+Rva);
 puts("PASS independent process-private metadata; table entry stride/offsets remain 32/0/8/16");
#else
 CHECK(IosAliasCount==256&&IosJitReverseTranslate(Pool+Rva)==Pool+Rva);
 puts("BASELINE actual pinned 256-entry producer: late winhttp tuple is silently absent after ordinary metadata prefill; no fault executed");
#endif
 return 0;
}
'''
with tempfile.TemporaryDirectory(prefix='madeira-alias-normal-') as tmp:
 d=Path(tmp);subprocess.run(['python3',str(ROOT/'tools/build/stage-fex-compat.py'),'stage',str(d/'stage'),'--backend','arm64ec'],check=True)
 original=(ROOT/'FEX/Source/Windows/ARM64EC/IosJitAlias.cpp').read_text();staged=(d/'stage/Source/Windows/ARM64EC/IosJitAlias.cpp').read_text()
 for name,text,new in [('baseline',original,False),('candidate',staged,True)]:
  body=main.replace('RECEIPT_CALL','auto result=BTCpu64IosAddAliasMapping(Pe,Pool,Bytes);' if new else 'BTCpu64IosAddAliasMapping(Pe,Pool,Bytes);')
  code=alias_code(text,new)+'\n'+body
  path=d/(name+'.cpp');path.write_text(code)
  subprocess.run([os.getenv('CXX','c++'),'-std=c++17','-O2','-Wall','-Wextra','-Werror','-Wno-unused-function','-DNEW='+str(int(new)),
   '-I'+str(ROOT/'build/ntdll-unix'),str(path),'-o',str(d/name)],check=True)
  subprocess.run([str(d/name)],check=True)
 asm=(d/'stage/Source/Windows/ARM64EC/Module.S').read_text()
 assert asm.count('pair with callback count publication')==3
 assert 'x9, lsl #5' in asm and asm.count('sub x16, x16, #32')==3
 assert 'ldr x23, [x16, #16]' in asm and 'ldr x4, [x16, #8]' in asm
 assert 'MadeiraFEXAliasABIV1 DATA' in (d/'stage/Source/Windows/ARM64EC/libarm64ecfex_ios.def').read_text()
 native=(ROOT/'build/ntdll-unix/virtual_ios.c').read_text()
 assert 'IOS_ALIAS_PREFILL_TARGET MADEIRA_FEX_ALIAS_PREFILL' in native
 assert native.index('static pthread_mutex_t virtual_mutex;') < native.index('NTSTATUS unixcall_ios_push_jit_aliases(void *args)')
 assert '(unsigned)pushed >= IOS_ALIAS_PREFILL_TARGET' in native
 core=(ROOT/'FEX/FEXCore/Source/Interface/Core/Core.cpp').read_text()
 assert 'const uint64_t PeRIP = IosJitReverseTranslate(GuestRIP);' in core
 assert 'Frame->State.rip = PeRIP;' in core and 'return Frame->Pointers.DispatcherLoopTop;' in core
 print('PASS actual staged C++/assembly layout, acquire count publication, fixed foreign prefill and existing canonicalization/code-classification path')
