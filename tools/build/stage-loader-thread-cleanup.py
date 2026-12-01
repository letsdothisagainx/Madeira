#!/usr/bin/env python3
"""Owned ntdll shutdown overlay; parent SCM loader edits are retained."""
import argparse,hashlib,json,runpy
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
FILES=('dlls/ntdll/loader.c','dlls/ntdll/sync.c','dlls/ntdll/ntdll.spec')
HEADER='dlls/ntdll/madeira_loader_progress.h'
def replace(s,a,b):
 if s.count(a)!=1:raise ValueError('loader cleanup source anchor changed')
 return s.replace(a,b,1)
def stage(sources):
 out=dict(sources);s=out[FILES[0]]
 s=replace(s,'WINE_DEFAULT_DEBUG_CHANNEL(module);','WINE_DEFAULT_DEBUG_CHANNEL(module);\nDECLSPEC_ALIGN(8) ULONGLONG MadeiraLoaderCleanupABIV1=0x4d4c430100000001ull;\nULONG MadeiraUIWaitThreadV1;')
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
 # Thread initialization is distinct from thread shutdown. Preserve every
 # original TLS/DLL attach and lock operation; only publish its phase.
 start=s.index('void loader_init( CONTEXT *context, void **entry )')
 end=s.index('\n}',start)+2
 prefix,body,tail=s[:start],s[start:end],s[end:]
 body=replace(body,'    RtlEnterCriticalSection( &loader_section );',
     '    madeira_loader_phase(7);\n    RtlEnterCriticalSection( &loader_section );\n    madeira_loader_phase(8);')
 body=replace(body,'        init_user_process_params();','        init_user_process_params();\n        madeira_wait_ui_initialize();')
 body=replace(body,'        thread_attach();','        madeira_loader_phase(9);\n        thread_attach();')
 body=replace(body,'    RtlLeaveCriticalSection( &loader_section );\n}',
     '    madeira_loader_phase(10);\n    RtlLeaveCriticalSection( &loader_section );\n    madeira_loader_phase(11);\n}')
 s=prefix+body+tail
 out[FILES[0]]=s
 s=out[FILES[1]];anchor='NTSTATUS WINAPI RtlpWaitForCriticalSection( RTL_CRITICAL_SECTION *crit )\n'
 s=replace(s,anchor,'#define MADEIRA_LOADER_PE 1\n#include "madeira_loader_progress.h"\n\n'+anchor)
 anchor='''        timeout = (TRACE_ON(relay) ? 300 : 60);'''
 s=replace(s,anchor,anchor+'''\n        if (crit == NtCurrentTeb()->Peb->LoaderLock)\n            madeira_loader_wait(crit,HandleToULong(crit->OwningThread));''')
 # Use existing PE64 node tail padding for a watched-wait tag. Native and EC
 # consumers keep the same 32-byte layout. Never inspect guest lock payload.
 s=replace(s,'    DWORD tid;\n};\n\nstruct futex_queue','    DWORD tid;\n    DWORD md_watch;\n};\n\nstruct futex_queue')
 s=replace(s,'    entry.tid = GetCurrentThreadId();','    entry.tid = GetCurrentThreadId();\n    entry.md_watch = 0;')
 # Capture only loader-owned address waits, reusing the existing reads.
 a=s.index('static BOOL compare_addr(');b=s.index('\n/***********************************************************************',a)
 s=s[:a]+'''static BOOL compare_addr( const void *addr, const void *cmp, SIZE_T size,
                          ULONGLONG *observed, ULONGLONG *expected )
{
    ULONGLONG a,b;
    switch(size)
    {
        case 1: a=*(const UCHAR*)addr; b=*(const UCHAR*)cmp; break;
        case 2: a=*(const USHORT*)addr; b=*(const USHORT*)cmp; break;
        case 4: a=*(const ULONG*)addr; b=*(const ULONG*)cmp; break;
        case 8: a=*(const ULONG64*)addr; b=*(const ULONG64*)cmp; break;
        default: return FALSE;
    }
    if(observed)*observed=a;
    if(expected)*expected=b;
    return a==b;
}
''' +s[b:]
 a=s.index('NTSTATUS WINAPI RtlWaitOnAddress(');b=s.index('\n}',a)+2
 body=s[a:b]
 body=replace(body,'    NTSTATUS ret;','    NTSTATUS ret;\n    int md_loader=madeira_loader_owned(),md_ui=madeira_wait_ui_thread();\n    int md_watch=md_loader || (md_ui && (!timeout || timeout->QuadPart<=-50000000));\n    struct madeira_loader_wait_observation md_wait={0};')
 body=replace(body,'    entry.tid = GetCurrentThreadId();\n    entry.md_watch = 0;\n\n    spin_lock( &queue->lock );','''    entry.tid = GetCurrentThreadId();
    entry.md_watch = 0;

    if(md_watch)
    {
        md_wait.event=1;md_wait.width=size;md_wait.address=(ULONG_PTR)addr;
        md_wait.queue=(ULONG_PTR)queue;md_wait.copy=(ULONG_PTR)futex_queues;
        md_wait.caller=(ULONG_PTR)__builtin_return_address(0);md_wait.entry=(ULONG_PTR)&entry;
        madeira_wait_track(addr);if(md_ui)md_wait.flags=2;if(md_loader)madeira_wait_send(&md_wait);
    }
    spin_lock( &queue->lock );''')
 body=replace(body,'compare_addr( addr, cmp, size )','compare_addr( addr, cmp, size, md_watch ? &md_wait.observed_value : NULL, md_watch ? &md_wait.compare_value : NULL )')
 body=replace(body,'        spin_unlock( &queue->lock );\n        return STATUS_SUCCESS;',
     '        spin_unlock( &queue->lock );\n        if(md_loader){md_wait.event=3;md_wait.flags|=1;md_wait.status=STATUS_SUCCESS;madeira_wait_send(&md_wait); }\n        return STATUS_SUCCESS;')
 body=replace(body,'    ret = NtWaitForAlertByThreadId( addr, timeout );',
     '    if(md_watch){if(md_ui){struct madeira_loader_wait_observation timing=md_wait;timing.event=8;timing.flags=2;timing.compare_value=timeout?(ULONGLONG)timeout->QuadPart:0;timing.observed_value=0;madeira_wait_send(&timing);}md_wait.event=2;md_wait.flags|=1;madeira_wait_send(&md_wait); }\n    ret = NtWaitForAlertByThreadId( addr, timeout );\n    if(md_watch){md_wait.event=3;md_wait.status=ret;madeira_wait_send(&md_wait); }')
 s=s[:a]+body+s[b:]
 s=replace(s,'        RtlWaitOnAddress( &u.s->owners, &new.s.owners, sizeof(short), NULL );',
     '        madeira_wait_srw(lock,1,__builtin_return_address(0),(unsigned)new.l);\n        RtlWaitOnAddress( &u.s->owners, &new.s.owners, sizeof(short), NULL );')
 s=replace(s,'        RtlWaitOnAddress( u.s, &new.s, sizeof(struct srw_lock), NULL );',
     '        madeira_wait_srw(lock,2,__builtin_return_address(0),(unsigned)new.l);\n        RtlWaitOnAddress( u.s, &new.s, sizeof(struct srw_lock), NULL );')
 for how,event,target in [('single',5,'tid'),('all',6,'0')]:
  anchor='    ios_futex_note_wake( "'+how+'", addr, queue, '+('tid != 0' if how=='single' else 'count')+' );'
  s=replace(s,anchor,anchor+'''
    if(madeira_wait_known(addr))
    {
        struct madeira_loader_wait_observation row={0};
        row.event='''+str(event)+''';row.address=(ULONG_PTR)addr;row.queue=(ULONG_PTR)queue;
        row.copy=(ULONG_PTR)futex_queues;row.caller=(ULONG_PTR)__builtin_return_address(0);
        row.target_tid='''+target+''';row.width='''+('tid!=0' if how=='single' else 'count')+''';
        madeira_wait_send(&row);
    }''')
 # Record selected native/EC wakes of a guest32 watched node too. Selection
 # happens under the existing queue lock; only copied metadata escapes it.
 for name in ['RtlWakeAddressSingle','RtlWakeAddressAll']:
  a=s.index('void WINAPI '+name+'(');b=s.index('\n}',a)+2;body=s[a:b]
  decl='    DWORD tid = 0;' if name.endswith('Single') else '    unsigned int count = 0;'
  body=replace(body,decl,decl+'\n    unsigned md_native_watch = 0;')
  body=replace(body,'            entry->addr = NULL;','            md_native_watch |= entry->md_watch;\n            entry->addr = NULL;')
  body=replace(body,'    if(madeira_wait_known(addr))','    if(madeira_wait_known(addr) || md_native_watch)')
  s=s[:a]+body+s[b:]
 s=runpy.run_path(str(ROOT/'tools/build/stage-address-wait-bridge.py'))['pe'](s)
 out[FILES[1]]=s;out[FILES[2]]+='\n@ extern -private MadeiraLoaderCleanupABIV1\n@ extern -private MadeiraAddressWaitABIV1\n';return out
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
