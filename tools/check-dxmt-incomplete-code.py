#!/usr/bin/env python3
"""Metadata-only proof of actual texture recovery calls in all shipping PE ABIs.
Preserves ARM64EC native aliases while excluding its x64 exit thunks. Never
loads a target module or executes its instructions.
"""
import hashlib,struct

def inspect(data, names=None, caller_tags=None, policy='bounded-owner-retry-v1'):
    pe=struct.unpack_from('<I',data,0x3c)[0]
    assert data[pe:pe+4]==b'PE\0\0'
    machine,nsec=struct.unpack_from('<HH',data,pe+4)
    sym,n=struct.unpack_from('<II',data,pe+12)
    opt=struct.unpack_from('<H',data,pe+20)[0]
    assert 0<n<1000000 and sym+18*n+4<=len(data),'COFF function proof unavailable'
    secs=[]
    for i in range(nsec):
        at=pe+24+opt+40*i
        vs,rva,size,raw=struct.unpack_from('<IIII',data,at+8)
        flags=struct.unpack_from('<I',data,at+36)[0]
        secs.append((rva,raw,size,flags))
    strings=sym+18*n
    length=struct.unpack_from('<I',data,strings)[0]
    assert strings+length<=len(data)
    funcs=[];i=0
    while i<n:
        at=sym+18*i;name=data[at:at+8]
        if name[:4]==bytes(4):
            offset=struct.unpack_from('<I',name,4)[0];assert 4<=offset<length
            end=data.index(0,strings+offset,strings+length);name=data[strings+offset:end]
        else:name=name.rstrip(b'\0')
        value,section,typ,storage,aux=struct.unpack_from('<IhHBB',data,at+8)
        if typ==32 and 0<section<=nsec:funcs.append((name.decode(errors='replace'),value,section))
        i+=1+aux
    def canonical(tag):
        matches=[f for f in funcs if tag in f[0] and '$' not in f[0]]
        targets={(v,section) for _,v,section in matches}
        assert len(targets)==1,'missing or ambiguous compiled implementation: '+tag
        return matches[0]
    def body(f):
        name,value,section=f;rva,raw,size,flags=secs[section-1]
        end=min([v for _,v,s in funcs if s==section and v>value]+[size])
        assert flags&0x20000000 and 0<end-value<=262144 and end<=size
        return rva+value,data[raw+value:raw+end]
    names=names or ['CompletedRetirementEpoch','RetryIncompleteForQueue']
    caller_tags=caller_tags or ('ReclaimTextureGrowth','CreateDeviceTextureInternal')
    targets={}
    implementations={}
    for name in names:
        f=canonical(name);address,code=body(f)
        assert len(code)>=4 and any(code),'empty compiled implementation: '+name
        targets[address]=name
        implementations[name]=dict(symbol=f[0],rva=address,bytes=len(code),codeSHA256=hashlib.sha256(code).hexdigest())
    callers=[]
    for f in funcs:
        if not any(x in f[0] for x in caller_tags):continue
        start,code=body(f);calls={name:[] for name in names}
        if machine in (0xaa64,0xa641,0x8664): # ARM64EC hybrid retains AMD64 PE machine metadata.
            assert len(code)%4==0
            for off in range(0,len(code),4):
                word=struct.unpack_from('<I',code,off)[0]
                if word&0xfc000000==0x94000000:
                    delta=word&0x3ffffff
                    if delta&0x2000000:delta-=0x4000000
                    destination=start+off+4*delta
                    if destination in targets:calls[targets[destination]].append(off)
        elif machine==0x14c:
            for off in range(len(code)-4):
                if code[off]==0xe8:
                    destination=start+off+5+struct.unpack_from('<i',code,off+1)[0]
                    if destination in targets:calls[targets[destination]].append(off)
        else:raise AssertionError('unsupported D3D11 architecture')
        if any(calls.values()):callers.append(dict(symbol=f[0],rva=start,bytes=len(code),codeSHA256=hashlib.sha256(code).hexdigest(),calls=calls))
    for name in names:
        assert any(f['calls'][name] for f in callers),'actual texture recovery does not reach '+name
    return dict(policy=policy,machine=hex(machine),imageSHA256=hashlib.sha256(data).hexdigest(),implementations=implementations,callers=callers)


if __name__=='__main__':
    import argparse,json
    from pathlib import Path
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);a=p.parse_args()
    print(json.dumps(inspect(a.image.read_bytes()),sort_keys=True))
