#!/usr/bin/env python3
"""Bounded read-only official-module inspection. Never executes game code."""
from pathlib import Path
import argparse,hashlib,subprocess,urllib.request,zipfile,struct,json
import capstone,pefile,xxhash
TOOL='https://github.com/SteamRE/DepotDownloader/releases/download/DepotDownloader_3.4.0/DepotDownloader-linux-x64.zip'
SHA='a999dec66b4850fc961bd50366696d23c2d0fad7b18790e6a5647b2f19097a53'
def main():
 p=argparse.ArgumentParser();p.add_argument('--scratch',type=Path,required=True);a=p.parse_args();d=a.scratch;d.mkdir(parents=True,exist_ok=True)
 b=urllib.request.urlopen(TOOL,timeout=45).read((40<<20)+1);assert hashlib.sha256(b).hexdigest()==SHA
 (d/'tool.zip').write_bytes(b)
 with zipfile.ZipFile(d/'tool.zip') as z:z.extract('DepotDownloader',d)
 tool=d/'DepotDownloader';tool.chmod(0o700);(d/'files.txt').write_text('game/bin/win64/steamnetworkingsockets.dll\n')
 with (d/'download.log').open('w') as log:r=subprocess.run([str(tool),'-app','730','-depot','2347771','-filelist',str(d/'files.txt'),'-dir',str(d/'images'),'-max-downloads','2'],stdout=log,stderr=subprocess.STDOUT,timeout=180)
 print('anonymous-download-status',r.returncode,flush=True)
 assert r.returncode==0,'anonymous Steam retrieval failed; no game execution'
 name='steamnetworkingsockets.dll';path=d/'images/game/bin/win64'/name;data=path.read_bytes();assert len(data)<=64<<20
 pe=pefile.PE(data=data);ident=xxhash.xxh3_64_intdigest(name.encode())^((pe.OPTIONAL_HEADER.SizeOfImage<<32)|pe.FILE_HEADER.TimeDateStamp)
 print(json.dumps(dict(module=name,identity=f'{ident:016x}',imageSize=pe.OPTIONAL_HEADER.SizeOfImage,timestamp=pe.FILE_HEADER.TimeDateStamp,sha256=hashlib.sha256(data).hexdigest())),flush=True)
 assert ident==int('d721336878f8b2dd',16),'module does not match AE09D81D; no attribution to current run'
 imports={i.address-pe.OPTIONAL_HEADER.ImageBase:i.name.decode() for dll in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]) for i in dll.imports if i.name}
 print('socket-imports',json.dumps({hex(a):v for a,v in imports.items() if any(k in v.lower() for k in ('send','recv','addr','peername','sockname','connect'))}),flush=True)
 md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True;matches=0
 for row in getattr(pe,'DIRECTORY_ENTRY_EXCEPTION',[]):
  begin,end=row.struct.BeginAddress,row.struct.EndAddress
  if end<=begin or end-begin>65536:continue
  ins=list(md.disasm(pe.get_data(begin,end-begin),begin))
  for pos,i in enumerate(ins):
   if i.mnemonic!='call':continue
   for op in i.operands:
    if op.type==capstone.x86.X86_OP_MEM and op.mem.base==capstone.x86.X86_REG_RIP:
     target=i.address+i.size+op.mem.disp;callee=imports.get(target,'')
     if callee not in ('WSASendMsg','WSASendTo','sendto','inet_addr','inet_pton','getpeername','getsockname'):continue
     matches+=1;assert matches<=40
     print(f'MATCH caller={begin:#x}..{end:#x} api={callee} call={i.address:#x}',flush=True)
     for x in ins[max(0,pos-30):pos+5]:print(f' {x.address:#x} {x.bytes.hex()} {x.mnemonic} {x.op_str}',flush=True)
 print('matching-boundaries',matches,flush=True)
 # Read only the identity-matched caller and its direct address helper(s).
 ranges=[(0xcbb20,0xcc03f),(0x7a060,0x7a1e0),(0x7a1e0,0x7a430)]
 for begin,end in list(ranges):
  for i in md.disasm(pe.get_data(begin,end-begin),begin):
   if i.mnemonic=='call' and i.operands[0].type==capstone.x86.X86_OP_IMM:
    target=i.operands[0].imm
    print('direct-helper',hex(i.address),hex(target),flush=True)
 print('send-function-begin',flush=True)
 for i in md.disasm(pe.get_data(0xcbb20,0xcc03f-0xcbb20),0xcbb20):
  print(hex(i.address),i.mnemonic,i.op_str,flush=True)
 print('send-function-end',flush=True)
 for begin,end in ranges[1:]:
  print('address-helper-begin',hex(begin),flush=True)
  for i in md.disasm(pe.get_data(begin,end-begin),begin):print(hex(i.address),i.mnemonic,i.op_str,flush=True)
  print('address-helper-end',flush=True)
if __name__=='__main__':main()
