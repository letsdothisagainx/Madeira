#!/usr/bin/env python3
"""Owned fixed-width loader observation bridge; retain the parent IOSB overlay."""
import argparse,hashlib,json,runpy
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
FILES=('dlls/wow64/process.c','dlls/wow64/wow64.spec','dlls/wow64/system.c')
HEADER='dlls/wow64/madeira_loader_progress.h'
MAGIC=0x4d4c420100280060

def stage(sources):
 out=dict(sources);s=out[FILES[0]]
 anchor='NTSTATUS WINAPI wow64_NtSetInformationProcess( UINT *args )\n'
 helper='''#include "madeira_loader_progress.h"
DECLSPEC_ALIGN(8) ULONGLONG MadeiraLoaderBridgeABIV1=0x4d4c420100280060ull;
DECLSPEC_ALIGN(8) ULONGLONG MadeiraRegistrationBridgeABIV1=0x4d52420100400001ull;
/* get_ptr has already translated the record buffer. Embedded pointers still
 * belong to the guest namespace; never forward them as native addresses. */
NTSTATUS WINAPI MadeiraLoaderObservationForwardV1(HANDLE handle,PROCESSINFOCLASS class,const void *ptr,ULONG len)
{
    C_ASSERT(sizeof(struct madeira_loader_observation)==40);
    C_ASSERT(sizeof(struct madeira_loader_wait_observation)==96);
    if(handle!=NtCurrentProcess())return STATUS_INVALID_HANDLE;
    if(!ptr)return STATUS_INVALID_PARAMETER;
    if((unsigned)class==MADEIRA_LOADER_PROGRESS_CLASS)
    {
        struct madeira_loader_observation row;
        if(len!=sizeof(row))return STATUS_INFO_LENGTH_MISMATCH;
        memcpy(&row,ptr,sizeof(row));
        if(row.size!=sizeof(row) || row.version!=1 || row.classification!=1 ||
           row.tid!=(unsigned)(ULONG_PTR)NtCurrentTeb()->ClientId.UniqueThread ||
           row.waiter_tid!=row.tid || row.lock>0xffffffffull ||
           (row.kind!=1 && row.kind!=2) ||
           (row.kind==1 && (row.phase<1 || row.phase>11)) ||
           (row.kind==2 && (row.phase || !row.owner_tid || !row.lock)))return STATUS_INVALID_PARAMETER;
        row.lock=(ULONG_PTR)guest_ptr32((ULONG)row.lock);
        row.classification=0x10001u;
        return NtSetInformationProcess(handle,class,&row,sizeof(row));
    }
    if((unsigned)class==MADEIRA_LOADER_WAIT_CLASS)
    {
        struct madeira_loader_wait_observation row;
        if(len!=sizeof(row))return STATUS_INFO_LENGTH_MISMATCH;
        memcpy(&row,ptr,sizeof(row));
        if(row.size!=sizeof(row) || row.version!=1 || row.abi!=32 ||
           row.tid!=(unsigned)(ULONG_PTR)NtCurrentTeb()->ClientId.UniqueThread ||
           row.event<1 || row.event>8 || row.flags>3 ||
           row.address>0xffffffffull || row.queue>0xffffffffull || row.copy>0xffffffffull ||
           row.caller>0xffffffffull || row.entry>0xffffffffull)return STATUS_INVALID_PARAMETER;
        row.address=(ULONG_PTR)guest_ptr32((ULONG)row.address);
        row.queue=(ULONG_PTR)guest_ptr32((ULONG)row.queue);
        row.copy=(ULONG_PTR)guest_ptr32((ULONG)row.copy);
        row.caller=(ULONG_PTR)guest_ptr32((ULONG)row.caller);
        row.entry=(ULONG_PTR)guest_ptr32((ULONG)row.entry);
        return NtSetInformationProcess(handle,class,&row,sizeof(row));
    }
    if((unsigned)class==MADEIRA_REGISTRATION_CLASS)
    {
        struct madeira_registration_observation row;
        if(len!=sizeof(row))return STATUS_INFO_LENGTH_MISMATCH;
        memcpy(&row,ptr,sizeof(row));
        if(row.size!=64 || row.version!=1 || row.event<1 || row.event>6 || row.flags>1 ||
           row.tid!=(unsigned)(ULONG_PTR)NtCurrentTeb()->ClientId.UniqueThread)return STATUS_INVALID_PARAMETER;
        return NtSetInformationProcess(handle,class,&row,sizeof(row));
    }
    return STATUS_INVALID_INFO_CLASS;
}

'''
 if s.count(anchor)!=1:raise ValueError('WOW64 process bridge input changed')
 s=s.replace(anchor,helper+anchor,1)
 start=s.index(anchor);pos=s.index('    switch (class)\n    {',start)
 s=s[:pos]+s[pos:].replace('    switch (class)\n    {','''    switch (class)
    {
    case (PROCESSINFOCLASS)MADEIRA_LOADER_PROGRESS_CLASS:
    case (PROCESSINFOCLASS)MADEIRA_LOADER_WAIT_CLASS:
    case (PROCESSINFOCLASS)MADEIRA_REGISTRATION_CLASS:
        return MadeiraLoaderObservationForwardV1(handle,class,ptr,len);
''',1)
 out[FILES[0]]=s;out[FILES[1]]+='\n@ extern -private MadeiraLoaderBridgeABIV1\n@ extern -private MadeiraRegistrationBridgeABIV1\n@ stdcall -private MadeiraLoaderObservationForwardV1(ptr long ptr long)\n@ extern -private MadeiraAddressWaitBridgeABIV1\n@ stdcall -private MadeiraAddressWaitForwardV1(ptr long)\n'
 out[FILES[2]]=runpy.run_path(str(ROOT/'tools/build/stage-address-wait-bridge.py'))['wow'](out[FILES[2]])
 return out

def sha(b):return hashlib.sha256(b).hexdigest()
def apply(wine,backup):
 if backup.exists() and any(backup.iterdir()):raise ValueError('nonempty bridge backup')
 if (wine/HEADER).exists():raise ValueError('unowned bridge header')
 before={p:(wine/p).read_bytes() for p in FILES}
 after={p:s.encode() for p,s in stage({p:b.decode() for p,b in before.items()}).items()}
 backup.mkdir(parents=True,exist_ok=True)
 for p,b in before.items():
  f=backup/p;f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(b)
 header=(ROOT/'build/ntdll-unix/loader_progress_abi.h').read_bytes()+b'\n'+(ROOT/'build/ntdll-unix/registration_observation.h').read_bytes()
 (backup/'manifest.json').write_text(json.dumps({'files':{p:[sha(before[p]),sha(after[p])] for p in FILES},'header':sha(header)}))
 (wine/HEADER).write_bytes(header)
 for p,b in after.items():(wine/p).write_bytes(b)
def restore(wine,backup):
 if not (backup/'manifest.json').exists():return
 m=json.loads((backup/'manifest.json').read_text())
 for p,h in m['files'].items():
  if sha((wine/p).read_bytes()) not in h or sha((backup/p).read_bytes())!=h[0]:raise ValueError('unrelated bridge edits')
 if (wine/HEADER).exists() and sha((wine/HEADER).read_bytes())!=m['header']:raise ValueError('unrelated bridge header')
 for p in m['files']:(wine/p).write_bytes((backup/p).read_bytes())
 (wine/HEADER).unlink(missing_ok=True);(backup/'manifest.json').unlink()
if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('action',choices=['apply','restore']);a.add_argument('--wine',type=Path,required=True);a.add_argument('--backup',type=Path,required=True);v=a.parse_args();(apply if v.action=='apply' else restore)(v.wine,v.backup)
