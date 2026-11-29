#!/usr/bin/env python3
"""Owned ntdll shutdown overlay; parent SCM loader edits are retained."""
import argparse,hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
FILES=('dlls/ntdll/loader.c','dlls/ntdll/sync.c','dlls/ntdll/ntdll.spec')
HEADER='dlls/ntdll/madeira_loader_progress.h'
def replace(s,a,b):
 if s.count(a)!=1:raise ValueError('loader cleanup source anchor changed')
 return s.replace(a,b,1)
def stage(sources):
 out=dict(sources);s=out[FILES[0]]
 s=replace(s,'WINE_DEFAULT_DEBUG_CHANNEL(module);','WINE_DEFAULT_DEBUG_CHANNEL(module);\nULONGLONG MadeiraLoaderCleanupABIV1=0x4d4c430100000001ull;')
 s=replace(s,'    void **pointers;\n\n    TRACE("()\\n");','    void **pointers, *fls, *expansion;\n    UINT detached_count;\n\n    TRACE("()\\n");')
 s=replace(s,'    RtlProcessFlsData( NtCurrentTeb()->FlsSlots, 1 );\n\n    RtlEnterCriticalSection( &loader_section );','    madeira_loader_phase(1);\n    RtlProcessFlsData( NtCurrentTeb()->FlsSlots, 1 );\n    madeira_loader_phase(2);\n\n    RtlEnterCriticalSection( &loader_section );\n    madeira_loader_phase(3);')
 a='''    RtlAcquirePebLock();
    if ((pointers = NtCurrentTeb()->ThreadLocalStoragePointer))
    {
        NtCurrentTeb()->ThreadLocalStoragePointer = NULL;
        for (i = 0; i < tls_module_count; i++) RtlFreeHeap( GetProcessHeap(), 0, pointers[i] );
        RtlFreeHeap( GetProcessHeap(), 0, pointers );
    }
    RtlProcessFlsData( NtCurrentTeb()->FlsSlots, 2 );
    NtCurrentTeb()->FlsSlots = NULL;
    RtlFreeHeap( GetProcessHeap(), 0, NtCurrentTeb()->TlsExpansionSlots );
    NtCurrentTeb()->TlsExpansionSlots = NULL;
    RtlReleasePebLock();

    RtlLeaveCriticalSection( &loader_section );'''
 b='''    /* Madeira: detach under loader/PEB synchronization, then dispose only
     * this thread's owned storage. alloc_tls_slot skips the NULL TLS pointer;
     * the captured count cannot grow when another DLL loads after unlock.
     * All DLL/TLS callbacks and FLS callback pass 1 have already completed.
     * Heap disposal can enter VM/FEX notification locks and must not retain
     * the process-wide loader lock merely to free unreachable thread data. */
    madeira_loader_phase(4);
    RtlAcquirePebLock();
    detached_count = tls_module_count;
    pointers = NtCurrentTeb()->ThreadLocalStoragePointer;
    NtCurrentTeb()->ThreadLocalStoragePointer = NULL;
    fls = NtCurrentTeb()->FlsSlots;
    NtCurrentTeb()->FlsSlots = NULL;
    expansion = NtCurrentTeb()->TlsExpansionSlots;
    NtCurrentTeb()->TlsExpansionSlots = NULL;
    RtlReleasePebLock();
    RtlLeaveCriticalSection( &loader_section );

    madeira_loader_phase(5);
    if (pointers)
    {
        for (i = 0; i < detached_count; i++) RtlFreeHeap( GetProcessHeap(), 0, pointers[i] );
        RtlFreeHeap( GetProcessHeap(), 0, pointers );
    }
    RtlProcessFlsData( fls, 2 );
    RtlFreeHeap( GetProcessHeap(), 0, expansion );
    madeira_loader_phase(6);'''
 s=replace(s,a,b)
 # Definition comes after ntdll headers, before the actual shutdown routine.
 anchor='void WINAPI LdrShutdownThread(void)\n'
 s=replace(s,anchor,'#define MADEIRA_LOADER_PE 1\n#include "madeira_loader_progress.h"\n\n'+anchor)
 out[FILES[0]]=s
 s=out[FILES[1]];anchor='NTSTATUS WINAPI RtlpWaitForCriticalSection( RTL_CRITICAL_SECTION *crit )\n'
 s=replace(s,anchor,'#define MADEIRA_LOADER_PE 1\n#include "madeira_loader_progress.h"\n\n'+anchor)
 anchor='''        timeout = (TRACE_ON(relay) ? 300 : 60);'''
 s=replace(s,anchor,anchor+'''\n        if (crit == NtCurrentTeb()->Peb->LoaderLock)\n            madeira_loader_wait(crit,HandleToULong(crit->OwningThread));''')
 out[FILES[1]]=s;out[FILES[2]]+='\n@ extern -private MadeiraLoaderCleanupABIV1\n';return out
def sha(b):return hashlib.sha256(b).hexdigest()
def apply(wine,backup):
 if backup.exists() and any(backup.iterdir()):raise ValueError('nonempty loader backup')
 if (wine/HEADER).exists():raise ValueError('loader header already exists')
 original={p:(wine/p).read_bytes() for p in FILES};new={p:s.encode() for p,s in stage({p:b.decode() for p,b in original.items()}).items()}
 backup.mkdir(parents=True,exist_ok=True)
 for p,b in original.items():
  dest=backup/p;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(b)
 header=(ROOT/'build/ntdll-unix/loader_progress_abi.h').read_bytes()
 (backup/'manifest.json').write_text(json.dumps({'files':{p:[sha(original[p]),sha(new[p])] for p in FILES},'header':sha(header)}))
 (wine/HEADER).write_bytes(header)
 for p,b in new.items():(wine/p).write_bytes(b)
def restore(wine,backup):
 if not (backup/'manifest.json').exists():return
 m=json.loads((backup/'manifest.json').read_text())
 for p,hashes in m['files'].items():
  if sha((wine/p).read_bytes()) not in hashes or sha((backup/p).read_bytes())!=hashes[0]:raise ValueError('unrelated loader edits')
 if (wine/HEADER).exists() and sha((wine/HEADER).read_bytes())!=m['header']:raise ValueError('unrelated loader header')
 for p in m['files']:(wine/p).write_bytes((backup/p).read_bytes())
 (wine/HEADER).unlink(missing_ok=True);(backup/'manifest.json').unlink()
if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('action',choices=['apply','restore']);a.add_argument('--wine',type=Path,required=True);a.add_argument('--backup',type=Path,required=True);v=a.parse_args();(apply if v.action=='apply' else restore)(v.wine,v.backup)
