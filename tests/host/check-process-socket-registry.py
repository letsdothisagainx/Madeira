#!/usr/bin/env python3
"""Actual bounded registry + child handshake/caller on ordinary owned sockets."""
from pathlib import Path
import hashlib,os,re,subprocess,tempfile
r=Path(__file__).resolve().parents[2]
def function(s,signature):
 a=s.index(signature);b=s.index('{',a);depth=0
 for t in re.finditer(r'''/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[{}]''',s[b:],re.S):
  if t[0]=='{':depth+=1
  elif t[0]=='}':
   depth-=1
   if not depth:return s[a:b+t.end()]
 raise AssertionError(signature)
s=(r/'build/ntdll-unix/server_ios.c').read_text();loader=(r/'build/ntdll-unix/loader_ios.c').read_text();process=(r/'build/ntdll-unix/process_ios.c').read_text()
functions=['static struct ios_proc_token ios_socket_resolve(', 'static int ios_proc_socket_index(', 'static int ios_current_fd_socket(', 'BOOL ios_process_is_exiting(', 'void ios_process_mark_exiting(', 'static int ios_socket_retirement_context(', 'static void ios_socket_bind_current(', 'void ios_proc_socket_bootstrap_begin(', 'void ios_proc_socket_bootstrap_abort(', 'static NTSTATUS ios_register_session_socket(', 'static NTSTATUS ios_register_proc_socket(', 'NTSTATUS server_init_process_child(']
a=loader.index('        PEB *parent_peb = peb;',loader.index('DECLSPEC_EXPORT void wine_ios_child_main('));b=loader.index('        {\n            extern void madeira_child_process_started',a)
caller='''static NTSTATUS checked_child_start(int child_fd_socket,size_t *out){
NTSTATUS status;size_t startup_info_size=0;*out=0;PEB *child_peb=(PEB *)fixture_owner;int argc=3;char *args[]={"fixture",NULL};char **argv=args;
'''+loader[a:b]+'''*out=startup_info_size;return STATUS_SUCCESS;}'''
assert 'ios_process_exiting_ptr' not in process and 'BOOL *ios_process_exiting_ptr' not in s
assert 'ios_proc_socket_count' not in s
for sig in ['void CDECL wine_server_send_fd(', 'int wine_server_receive_fd(']:
 body=function(s,sig);assert body.index('ios_proc_pin(')<body.index('sendmsg(' if 'send_fd' in sig else 'recvmsg(')<body.index('ios_proc_unpin(')
assert 'ios_proc_socket_bootstrap_abort(1)' in process
assert 'args->socketfd=-1;' in process
baseline=(r/'tests/fixtures/run34-socket-registry-baseline.h').read_text()
assert hashlib.sha256(baseline.encode()).hexdigest()=='dbb0d3536ce8b748e414262b305a0f38f02f73c51cbf34305760587278d445b7'
with tempfile.TemporaryDirectory(prefix='ordinary-process-sockets-') as td:
 t=Path(td)
 (t/'baseline.c').write_text('''#include <stdio.h>
#define IOS_MAX_PROC_SOCKETS 64
#define IOS_DEAD_PEB_MAX 64
#define FALSE 0
#define FDT_MASTER 1
#define wine_log_write(...) ((void)0)
#define ios_fdt_reg(...) ((void)0)
struct {void *peb;int fd,exiting;} ios_proc_sockets[64];static int ios_proc_socket_count;static void *ios_dead_pebs[64];
'''+baseline+'''
int main(void){unsigned accepted=0;for(unsigned i=0;i<400;i++){ios_register_proc_socket((void*)(unsigned long)(i+1),i);if(i<64){if(ios_proc_sockets[i].peb!=(void*)(unsigned long)(i+1))return 1;accepted++;ios_proc_sockets[i].peb=NULL;}}
if(accepted!=64||ios_proc_socket_count!=400)return 1;puts("BASELINE actual ed8 registry: 336/400 sequential registrations silently refused; no out-of-bounds lookup executed");return 0;}
''')
 subprocess.run([os.getenv('CC','cc'),'-std=gnu11',str(t/'baseline.c'),'-o',str(t/'baseline')],check=True);subprocess.run([str(t/'baseline')],check=True)
 # The related cache's actual allocation/release helpers must reuse retired slots.
 cache=s[s.index('struct ios_fd_cache {') if 'struct ios_fd_cache {' in s else s.index('struct ios_fd_cache\n{'):s.index('/* ml571: drop')]
 cache=cache[:cache.index('static struct ios_fd_cache *ios_get_fd_cache(')]+function(s,'static struct ios_fd_cache *ios_get_fd_cache(')
 cache+= '\n'+function(s,'void ios_fd_cache_release(')
 (t/'actual_process_sockets.h').write_text('\n'.join(function(s,sig) for sig in functions)+'\n'+cache+'\n'+caller)
 subprocess.run([os.getenv('CC','cc'),'-std=gnu11','-O2','-Wall','-Wextra','-Wno-unused-function','-Wno-unused-variable','-Wno-unused-but-set-variable','-pthread','-I'+str(r/'build/ntdll-unix'),'-I'+str(t),str(r/'tests/host/process_socket_registry_test.c'),'-o',str(t/'current')],check=True)
 subprocess.run([str(t/'current')],check=True,timeout=30)
print('PASS actual FD-cache allocation/release: 400 short lifetimes reuse one slot while root/parent stay valid; no unregistered cache fallback')
print('PASS checked production caller restores bootstrap globals and unlocks before failure; actual receive is unreachable on capacity refusal; failure abort closes only its owned endpoint')
