#!/usr/bin/env python3
"""Owned registration-boundary metadata; no result, argument or retry changes."""
from pathlib import Path
import argparse,hashlib,json
ROOT=Path(__file__).resolve().parents[2]
FILE='programs/regsvr32/regsvr32.c';HEADER='programs/regsvr32/madeira_registration.h'
def stage(s):
 def replace(a,b):
  nonlocal s
  if s.count(a)!=1:raise ValueError('registration source anchor changed: '+a[:60])
  s=s.replace(a,b,1)
 replace('static void reexec_self( WORD machine )','''#define MADEIRA_REGISTRATION_PE 1
#include "madeira_registration.h"

static void reexec_self( WORD machine )''')
 replace('    Wow64DisableWow64FsRedirection(&cookie);','    madeira_registration_note(3,machine,NULL,0,0,0,0);\n    Wow64DisableWow64FsRedirection(&cookie);')
 replace('        DWORD exit_code;','        DWORD exit_code;\n        madeira_registration_note(4,machine,NULL,pi.dwProcessId,pi.dwThreadId,0,1);')
 replace('        GetExitCodeProcess(pi.hProcess, &exit_code);','        BOOL md_exit_observed=GetExitCodeProcess(pi.hProcess, &exit_code);')
 replace('        ExitProcess(exit_code);','        madeira_registration_note(5,machine,NULL,pi.dwProcessId,pi.dwThreadId,md_exit_observed?exit_code:0,md_exit_observed);\n        ExitProcess(exit_code);')
 replace('        WINE_TRACE("failed to restart, err=%ld\\n", GetLastError());','        madeira_registration_note(4,machine,NULL,0,0,0,0);\n        WINE_TRACE("failed to restart, err=%ld\\n", GetLastError());')
 replace('    if(!*DllHandle)\n    {','    if(!*DllHandle)\n    {\n        madeira_registration_note(1,0,strDll,0,0,0,0);')
 replace('        ExitProcess(LOADLIBRARY_FAILED);','        madeira_registration_note(6,0,strDll,0,0,LOADLIBRARY_FAILED,0);\n        ExitProcess(LOADLIBRARY_FAILED);')
 replace('    proc = (VOID *) GetProcAddress(*DllHandle, procName);','    madeira_registration_note(2,0,strDll,0,0,0,1);\n    proc = (VOID *) GetProcAddress(*DllHandle, procName);')
 return s
def sha(b):return hashlib.sha256(b).hexdigest()
def apply(wine,backup):
 if backup.exists():raise ValueError('existing registration backup')
 if (wine/HEADER).exists():raise ValueError('unowned registration header')
 original=(wine/FILE).read_bytes();generated=stage(original.decode()).encode();header=(ROOT/'build/ntdll-unix/registration_observation.h').read_bytes()
 backup.mkdir(parents=True);(backup/'source').write_bytes(original);(backup/'manifest.json').write_text(json.dumps({'before':sha(original),'after':sha(generated),'header':sha(header)}))
 (wine/HEADER).write_bytes(header);(wine/FILE).write_bytes(generated)
def restore(wine,backup):
 if not (backup/'manifest.json').exists():return
 m=json.loads((backup/'manifest.json').read_text());original=(backup/'source').read_bytes()
 if sha(original)!=m['before'] or sha((wine/FILE).read_bytes()) not in (m['before'],m['after']) or sha((wine/HEADER).read_bytes())!=m['header']:raise ValueError('unrelated registration source edit')
 (wine/FILE).write_bytes(original);(wine/HEADER).unlink();(backup/'manifest.json').unlink()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('action',choices=['apply','restore']);p.add_argument('--wine',type=Path,required=True);p.add_argument('--backup',type=Path,required=True);a=p.parse_args();(apply if a.action=='apply' else restore)(a.wine,a.backup)
