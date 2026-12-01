#!/usr/bin/env python3
"""Stage a fixed-width guest32 wait operation; never export native lists."""
import argparse,json,hashlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
def once(s,a,b):
 if s.count(a)!=1:raise ValueError('address wait bridge source contract changed: '+a[:75])
 return s.replace(a,b,1)
def pe(s):
 # Runs after the loader/lifetime overlays. Other ABIs retain their real
 # native table and the same lifetime join; guest32 delegates the operation.
 anchor='NTSTATUS WINAPI RtlWaitOnAddress( const void *addr, const void *cmp, SIZE_T size,\n                                  const LARGE_INTEGER *timeout )\n{'
 helper='''#include "madeira_address_wait.h"
DECLSPEC_ALIGN(8) ULONGLONG MadeiraAddressWaitABIV1=MADEIRA_ADDRESS_WAIT_MAGIC;
#ifdef __i386__
static NTSTATUS madeira_address_call(unsigned op,const void *address,const void *compare,SIZE_T width,
                                    const LARGE_INTEGER *timeout,const void *caller)
{
    /* The native operation retains the same mandatory unlink/join contract. */
    static const volatile char lifetime_contract[]="[wait-address-lifetime-v1]";
    (void)lifetime_contract[0];
    struct madeira_address_wait row={sizeof(row),1,op,width,(ULONG_PTR)address,(ULONG_PTR)compare,
        timeout?(ULONGLONG)timeout->QuadPart:0,timeout!=NULL,0,(ULONG_PTR)caller,(ULONG_PTR)futex_queues};
    ULONG error=NtCurrentTeb()->LastErrorValue,status=NtCurrentTeb()->LastStatusValue;
    row.watch=(madeira_loader_owned()?1:0)|(madeira_wait_ui_thread()?2:0);
    NTSTATUS result=NtQuerySystemInformation((SYSTEM_INFORMATION_CLASS)MADEIRA_ADDRESS_WAIT_CLASS,&row,sizeof(row),NULL);
    NtCurrentTeb()->LastErrorValue=error;NtCurrentTeb()->LastStatusValue=status;
    return result;
}
#endif
'''
 helper=helper.replace('#include "madeira_address_wait.h"',(ROOT/'build/ntdll-unix/address_wait_abi.h').read_text())
 s=once(s,anchor,helper+anchor+'''
#ifdef __i386__
    return madeira_address_call(1,addr,cmp,size,timeout,__builtin_return_address(0));
#else''')
 a=s.index(anchor);b=s.index('\n}',a);s=s[:b]+'\n#endif'+s[b:]
 for name,op in [('RtlWakeAddressSingle',2),('RtlWakeAddressAll',3)]:
  anchor='void WINAPI '+name+'( const void *addr )\n{'
  s=once(s,anchor,anchor+f'''
#ifdef __i386__
    madeira_address_call({op},addr,NULL,0,NULL,__builtin_return_address(0));
    return;
#else''')
  a=s.index(anchor);b=s.index('\n}',a);s=s[:b]+'\n#endif'+s[b:]
 return s
def wow(s):
 anchor='NTSTATUS WINAPI wow64_NtQuerySystemInformation( UINT *args )\n'
 helper='''#include "madeira_address_wait.h"
DECLSPEC_ALIGN(8) ULONGLONG MadeiraAddressWaitBridgeABIV1=MADEIRA_ADDRESS_WAIT_MAGIC;
NTSTATUS WINAPI MadeiraAddressWaitForwardV1(const void *data,ULONG len)
{
    struct madeira_address_wait row;
    C_ASSERT(sizeof(row)==64);
    if(!data || len!=sizeof(row))return STATUS_INFO_LENGTH_MISMATCH;
    memcpy(&row,data,sizeof(row));
    if(row.size!=sizeof(row) || row.version!=1 || row.operation<1 || row.operation>3 ||
       row.timeout_present>1 || row.watch>3 || row.address>0xffffffffull ||
       row.compare>0xffffffffull || row.caller>0xffffffffull || row.copy>0xffffffffull)
        return STATUS_INVALID_PARAMETER;
    row.address=(ULONG_PTR)guest_ptr32((ULONG)row.address);
    row.compare=(ULONG_PTR)guest_ptr32((ULONG)row.compare);
    row.caller=(ULONG_PTR)guest_ptr32((ULONG)row.caller);
    row.copy=(ULONG_PTR)guest_ptr32((ULONG)row.copy);
    return NtQuerySystemInformation((SYSTEM_INFORMATION_CLASS)MADEIRA_ADDRESS_WAIT_CLASS,&row,sizeof(row),NULL);
}

'''
 helper=helper.replace('#include "madeira_address_wait.h"',(ROOT/'build/ntdll-unix/address_wait_abi.h').read_text())
 s=once(s,anchor,helper+anchor);start=s.index(anchor);pos=s.index('    switch (class)\n    {',start)
 s=s[:pos]+s[pos:].replace('    switch (class)\n    {','''    switch (class)
    {
    case (SYSTEM_INFORMATION_CLASS)MADEIRA_ADDRESS_WAIT_CLASS:
        if(retlen)*retlen=0;
        return MadeiraAddressWaitForwardV1(ptr,len);
''',1)
 return s
def native_sync(s):return s+'\n#include "'+str(ROOT/'build/ntdll-unix/address_wait_native.h')+'"\n'
def native_system(s):
 a='    switch (class)\n    {';start=s.index('NTSTATUS WINAPI NtQuerySystemInformation(');pos=s.index(a,start)
 return s[:pos]+s[pos:].replace(a,'''    if((unsigned)class==0xf00e) {
        extern NTSTATUS ios_address_wait_dispatch(const void *,ULONG);
        if(ret_size)*ret_size=0;
        return ios_address_wait_dispatch(info,size);
    }
'''+a,1)
def sha(b):return hashlib.sha256(b).hexdigest()
def apply(wine,backup,kind):
 file='dlls/ntdll/sync.c' if kind=='pe' else 'dlls/wow64/system.c'
 spec='dlls/ntdll/ntdll.spec' if kind=='pe' else 'dlls/wow64/wow64.spec'
 header=str(Path(file).parent/'madeira_address_wait.h')
 if backup.exists() and any(backup.iterdir()):raise ValueError('nonempty bridge backup')
 if (wine/header).exists():raise ValueError('unowned bridge header')
 before={f:(wine/f).read_bytes() for f in (file,spec)}
 after={file:(pe if kind=='pe' else wow)(before[file].decode()).encode(),spec:before[spec]+(b'\n@ extern -private MadeiraAddressWaitABIV1\n' if kind=='pe' else b'\n@ extern -private MadeiraAddressWaitBridgeABIV1\n@ stdcall -private MadeiraAddressWaitForwardV1(ptr long)\n')}
 backup.mkdir(parents=True,exist_ok=True)
 for f,b in before.items():p=backup/f;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
 h=(ROOT/'build/ntdll-unix/address_wait_abi.h').read_bytes();(wine/header).write_bytes(h)
 (backup/'manifest.json').write_text(json.dumps(dict(files={f:[sha(before[f]),sha(after[f])] for f in before},header=header,headerSHA=sha(h))))
 for f,b in after.items():(wine/f).write_bytes(b)
def restore(wine,backup):
 p=backup/'manifest.json'
 if not p.exists():return
 m=json.loads(p.read_text())
 for f,h in m['files'].items():
  if sha((wine/f).read_bytes()) not in h or sha((backup/f).read_bytes())!=h[0]:raise ValueError('unrelated address bridge edits')
 if sha((wine/m['header']).read_bytes())!=m['headerSHA']:raise ValueError('unrelated address header')
 for f in m['files']:(wine/f).write_bytes((backup/f).read_bytes())
 (wine/m['header']).unlink();p.unlink()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('action',choices=['apply','restore']);p.add_argument('--kind',choices=['pe','wow']);p.add_argument('--wine',type=Path,required=True);p.add_argument('--backup',type=Path,required=True);a=p.parse_args()
 if a.action=='apply':apply(a.wine,a.backup,a.kind)
 else:restore(a.wine,a.backup)
