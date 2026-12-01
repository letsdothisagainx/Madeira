#!/usr/bin/env python3
"""Passive hooks around the existing native alert, no new wait or wake."""
from pathlib import Path
import sys

def stage(s):
 a='NTSTATUS WINAPI NtAlertThreadByThreadId( HANDLE tid )\n'
 assert s.count(a)==1
 s=s.replace(a,'extern void ios_loader_alert_observe(unsigned,unsigned,unsigned);\nextern void ios_loader_alert_kernel(unsigned,int,int,unsigned);\nextern void ios_loader_alert_park(const void *,const void *);\n\n'+a,1)
 start=s.index(a);end=s.index('\n#if defined(USE_FUTEX)',start)
 body=s[start:end]
 a='    if (!entry) return STATUS_INVALID_CID;'
 assert body.count(a)==1
 body=body.replace(a,'    if (!entry) { ios_loader_alert_observe((unsigned)(ULONG_PTR)tid,STATUS_INVALID_CID,0); return STATUS_INVALID_CID; }',1)
 a='''        if (!InterlockedExchange( futex, 1 ))
            futex_wake_one( futex );
        return STATUS_SUCCESS;'''
 b='''        int ios_issued = !InterlockedExchange( futex, 1 );
        int ios_kernel_result=0,ios_kernel_errno=0;
        if (ios_issued) {ios_kernel_result=futex_wake_one(futex);if(ios_kernel_result==-1)ios_kernel_errno=errno;}
        ios_loader_alert_observe((unsigned)(ULONG_PTR)tid,STATUS_SUCCESS,ios_issued);
        ios_loader_alert_kernel((unsigned)(ULONG_PTR)tid,ios_kernel_result,ios_kernel_errno,ios_issued);
        return STATUS_SUCCESS;'''
 assert body.count(a)==1;body=body.replace(a,b,1)
 s=s[:start]+body+s[end:]
 start=s.index('NTSTATUS WINAPI NtWaitForAlertByThreadId(')
 a='    if (!entry) return STATUS_INVALID_CID;'
 tail=s[start:];assert tail.count(a)>=1
 tail=tail.replace(a,a+'\n    ios_loader_alert_park(address,entry);',1)
 result=s[:start]+tail
 import runpy
 bridge=runpy.run_path(str(Path(__file__).with_name('stage-address-wait-bridge.py')))
 return bridge['native_sync'](result)
if __name__=='__main__':
 p=Path(sys.argv[1]);p.write_text(stage(p.read_text()))
