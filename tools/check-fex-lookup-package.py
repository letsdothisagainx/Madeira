#!/usr/bin/env python3
"""Bind both shipping PE LookupCache constructors/initializers to staged inputs.
Read COFF/ARM64 metadata only. Never execute instructions. Reject old scans even
with a new marker. The HasL2=false initializer arm must contain no payload loop.
"""
import argparse, hashlib, importlib.util, json, struct, subprocess, tempfile, zipfile
from pathlib import Path
R=Path(__file__).resolve().parents[1]
PATHS={'wow64':'aarch64-windows/xtajit.dll','arm64ec':'arm64ec-windows/xtajit64.dll'}
MANIFEST='arm64ec-windows/madeira-lookup-init.json'
POLICY=b'[lookup-init-v1] policy=fresh-anon-no-scan-v1 mode=l1-only initializer-payload-read=0'
CPP='FEXCore/Source/Interface/Core/LookupCache.cpp'
HEADER='FEXCore/Source/Interface/Core/LookupCache.h'
SOURCES=(CPP,HEADER,'FEXCore/Source/Interface/Core/Core.cpp','FEXCore/Source/Interface/Context/Context.h',
         'Source/Windows/ARM64EC/Module.cpp','FEXCore/Source/Interface/Core/JIT/MemoryOps.cpp',
         'FEXCore/include/FEXCore/Utils/AllocatorHooks.h','Source/Windows/WOW64/Module.cpp','FEXCore/Source/Interface/Core/JIT/BranchOps.cpp')
INPUTS=('build/fex-compat/cs2-pair-order.patch','tools/check-fex-pair-order-package.py',
        'build/fex-compat/wow-callback-return.patch','build/fex-compat/lookup-demand-zero.patch','tools/build/stage-fex-compat.py','tools/build/build-fex-pe-compat.sh','tools/check-fex-lookup-package.py','FEX/Source/Windows/Common/WinAPI/Alloc.cpp','build/ntdll-unix/virtual_ios.c')
def digest(data):return hashlib.sha256(data).hexdigest()
def pe_functions(data, wanted=()):
    pe=struct.unpack_from('<I',data,60)[0];assert data[pe:pe+4]==b'PE\0\0'
    sections=struct.unpack_from('<H',data,pe+6)[0];sym,n=struct.unpack_from('<II',data,pe+12);opt=struct.unpack_from('<H',data,pe+20)[0]
    assert 0<n<1000000 and sym+18*n+4<=len(data),'COFF symbol bounds'
    sec=[]
    for i in range(sections):
        at=pe+24+opt+40*i;vsize,rva,size,raw=struct.unpack_from('<IIII',data,at+8);flags=struct.unpack_from('<I',data,at+36)[0];assert raw+size<=len(data);sec.append((rva,raw,size,flags))
    strings=sym+18*n;length=struct.unpack_from('<I',data,strings)[0];assert strings+length<=len(data)
    entries=[];i=0
    while i<n:
        at=sym+18*i;name=data[at:at+8]
        if name[:4]==bytes(4):
            off=strings+struct.unpack_from('<I',name,4)[0];assert strings<=off<strings+length;end=data.find(b'\0',off,strings+length);assert end>=0;name=data[off:end]
        else:name=name.rstrip(b'\0')
        value,section,typ,_,aux=struct.unpack_from('<IhHBB',data,at+8)
        if typ==32 and 0<section<=len(sec):entries.append((name,value,section))
        i+=1+aux
    result={};aliases={}
    for raw_name,value,section in entries:
        name=raw_name.removeprefix(b'#')
        if wanted:
            if not (wanted(name) if callable(wanted) else name in wanted):continue
            key=name
            # ARM64EC can emit two symbols for a single definition. Depending
            # on LLD, one or both carry the # prefix. Reject different bodies.
            if key in result:
                prev=aliases.pop(key,None)
                assert struct.unpack_from('<H',data,pe+4)[0] in (0x8664,0xa641) and prev and prev[1:]==(section,value) and b'#'+name in (raw_name,prev[0]), 'ambiguous executable COFF function'
                continue
            aliases[key]=(raw_name,section,value)
        elif b'MadeiraInitializeLookup' in name:key='initializer'
        elif b'LookupCacheC2E' in name:key='constructor'
        else:continue
        rva,raw,size,flags=sec[section-1];assert flags&0x60000000==0x60000000 and not flags&0x80000000
        end=min([v for _,v,s in entries if s==section and v>value]+[size]);assert 4<=end-value<=32768 and end<=size and not (end-value)%4
        result[key]=(rva+value,data[raw+value:raw+end])
    return result

def edges(code,known_bool=None):
    words=list(struct.unpack('<'+'I'*(len(code)//4),code));graph={};gate=None
    # noinline initializer's fifth C++ argument is HasL2 in w4. Require the
    # actual early CBZ/TBZ decision on that argument, before it is overwritten.
    if known_bool is not None:
        for at,w in enumerate(words[:16]):
            if w&0x7e000000==0x34000000 and w&31==4:
                nonzero=bool(w&0x01000000);bits=(w>>5)&0x7ffff;delta=(bits^0x40000)-0x40000;gate=(at,at+delta if bool(known_bool)==nonzero else at+1);break
            if w&0x7e000000==0x36000000 and w&31==4 and ((w>>19)&31)==0:
                nonzero=bool(w&0x01000000);bits=(w>>5)&0x3fff;delta=(bits^0x2000)-0x2000;gate=(at,at+delta if bool(known_bool)==nonzero else at+1);break
        assert gate,'missing compiled HasL2 argument guard'
    for at,w in enumerate(words):
        if gate and at==gate[0]:graph[at]=[gate[1]];continue
        bits=None;unconditional=False
        if w&0xff000010==0x54000000:bits=(w>>5)&0x7ffff;shift=19
        elif w&0x7e000000==0x34000000:bits=(w>>5)&0x7ffff;shift=19
        elif w&0x7e000000==0x36000000:bits=(w>>5)&0x3fff;shift=14
        elif w&0xfc000000==0x14000000:bits=w&0x3ffffff;shift=26;unconditional=True
        terminal=w&0xfffffc1f in (0xd65f0000,0xd61f0000)
        targets=[] if terminal or unconditional else [at+1]
        if bits is not None:targets.append(at+(bits^(1<<(shift-1)))-(1<<(shift-1)))
        graph[at]=[p for p in targets if 0<=p<len(words)]
    def walk(start):
        pending=[start];seen=set()
        while pending:
            at=pending.pop()
            if at in seen:continue
            seen.add(at);pending.extend(graph[at])
        return seen
    reachable=walk(0);atomic=0
    for at in reachable:
        for dest in graph[at]:
            if dest>=at or at not in walk(dest):continue
            window=words[dest:at]
            assert len(window)<=8 and sum(w&0x3f000000==0x08000000 for w in window)>=2,'payload scan cycle in relevant initialization path'
            atomic+=1
    return dict(reachableInstructions=len(reachable),atomicRetryEdges=atomic,hasL2Guard=gate[0]*4 if gate else None)

def inspect(data):
    funcs=pe_functions(data);assert set(funcs)=={'constructor','initializer'},'actual noinline lookup initializer unavailable (old scan)'
    assert POLICY in data,'lookup initialization policy unavailable'
    ctor,init=funcs['constructor'],funcs['initializer'];ctor_proof=edges(ctor[1]);init_proof=edges(init[1],False)
    calls=[]
    for at in range(0,len(ctor[1]),4):
        w=struct.unpack_from('<I',ctor[1],at)[0]
        if w&0x7c000000==0x14000000:
            bits=w&0x3ffffff;dest=ctor[0]+at+((bits^0x2000000)-0x2000000)*4
            if dest==init[0]:calls.append(at)
    assert calls,'actual constructor does not reach inspected initializer'
    return dict(imageSHA256=digest(data),bytes=len(data),constructor=dict(rva=ctor[0],bytes=len(ctor[1]),codeSHA256=digest(ctor[1]),initializerCalls=calls,**ctor_proof),l1Only=dict(rva=init[0],bytes=len(init[1]),codeSHA256=digest(init[1]),**init_proof))

def source_inputs(transaction=None):
    if transaction:
        state=json.loads((transaction/'manifest.json').read_text());staged={p:state['after'][p] for p in SOURCES};original={p:digest((transaction/'originals'/p).read_bytes()) for p in staged}
    else:
        spec=importlib.util.spec_from_file_location('lookup_stage',R/'tools/build/stage-fex-compat.py');s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);s.stage(d,R/'FEX','both');staged={p:digest((d/p).read_bytes()) for p in SOURCES};original={p:digest((R/'FEX'/p).read_bytes()) for p in staged}
    return dict(sourceRevision=subprocess.check_output(['git','-C',str(R),'rev-parse','HEAD'],text=True).strip(),FEX=subprocess.check_output(['git','-C',str(R),'rev-parse','HEAD:FEX'],text=True).strip(),inputs={p:digest((R/p).read_bytes()) for p in INPUTS},original=original,staged=staged)

def check(root,ipa=None,write=False,transaction=None):
    assert not write or transaction
    expected=dict(schema='madeira-lookup-demand-zero-v1',policy='fresh-anon-no-scan-v1',sources=source_inputs(transaction if write else None),modules={k:inspect((root/p).read_bytes()) for k,p in PATHS.items()})
    manifest=root/MANIFEST
    if write:manifest.write_text(json.dumps(expected,sort_keys=True,indent=2)+'\n')
    else:assert json.loads(manifest.read_text())==expected,'stale lookup source/code receipt'
    if ipa:
        with zipfile.ZipFile(ipa) as z:
            for p in (*PATHS.values(),MANIFEST):assert z.read('Payload/Madeira.app/'+p)==(root/p).read_bytes(),'stale IPA lookup component'
    print('PASS lookup constructor has no payload-scan cycle; HasL2=false skips full initializer scans; both compiled modules and exact staged sources bound',json.dumps(expected['modules'],sort_keys=True))
    return expected
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--root',type=Path,required=True);p.add_argument('--ipa',type=Path);p.add_argument('--write',action='store_true');p.add_argument('--transaction',type=Path);a=p.parse_args();check(a.root,a.ipa,a.write,a.transaction)
