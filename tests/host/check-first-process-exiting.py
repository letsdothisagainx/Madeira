#!/usr/bin/env python3
"""Actual lifetime flags and Wine locks; ordinary owned sockets, no Wine execution."""
from pathlib import Path
import os,re,subprocess,tempfile
r=Path(__file__).resolve().parents[2]
s=(r/'build/ntdll-unix/server_ios.c').read_text();p=(r/'build/ntdll-unix/process_ios.c').read_text();h=(r/'wine/dlls/ntdll/unix/unix_private.h').read_text()
def function(source,signature):
 a=source.index(signature);b=source.index('{',a);depth=0
 for t in re.finditer(r'''/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[{}]''',source[b:],re.S):
  if t[0]=='{':depth+=1
  elif t[0]=='}':
   depth-=1
   if not depth:return source[a:b+t.end()]
 raise AssertionError(signature)
terminate=function(p,'NTSTATUS WINAPI NtTerminateProcess( HANDLE handle, LONG exit_code )')
assert 'ios_process_mark_exiting();' in terminate and 'ios_process_is_exiting()' in terminate
assert 'ios_process_exiting_ptr' not in s+p and '&process_exiting' not in s
assert '#else\n        if (!handle) process_exiting = TRUE;' in terminate
code='''#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <errno.h>
#include "process_socket_registry.h"
typedef int BOOL;BOOL process_exiting=0;
static struct ios_proc_registry ios_socket_registry=IOS_PROC_REGISTRY_INITIALIZER;
static _Thread_local struct ios_proc_token ios_socket_current;
static uintptr_t current_owner;static uint64_t current_lease;static unsigned current_pid;
static void *ios_jit_current_peb(void){return (void *)current_owner;}
static int ios_native_current_process_identity(uintptr_t*o,uint64_t*l,unsigned*p){*o=current_owner;*l=current_lease;*p=current_pid;return current_owner&&current_lease&&current_pid;}
#define CHECK(x) do{if(!(x))return 1;}while(0)
'''
for sig in ['static inline void mutex_lock( pthread_mutex_t *mutex )','static inline void mutex_unlock( pthread_mutex_t *mutex )']:code+='\n'+function(h,sig)
for sig in ['static struct ios_proc_token ios_socket_resolve(', 'BOOL ios_process_is_exiting(', 'void ios_process_mark_exiting(']:code+='\n'+function(s,sig)
code+='''
static pthread_mutex_t mutex=PTHREAD_MUTEX_INITIALIZER;static int tried;
static void *other(void *unused){(void)unused;tried=pthread_mutex_trylock(&mutex);if(!tried)pthread_mutex_unlock(&mutex);return NULL;}
int main(void){int peers[3];struct ios_proc_token t[3];
for(unsigned i=0;i<3;i++){int fd[2];CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,fd));peers[i]=fd[1];CHECK(!ios_proc_register(&ios_socket_registry,i+1,i?i:0,fd[0],i==0,&t[i]));CHECK(ios_proc_bind(&ios_socket_registry,&t[i],i+100,i+10));}
current_owner=1;ios_socket_current=t[0];ios_process_mark_exiting();CHECK(ios_process_is_exiting()&&!process_exiting);
current_owner=2;ios_socket_current=t[1];CHECK(!ios_process_is_exiting());pthread_t thread;
mutex_lock(&mutex);CHECK(!pthread_create(&thread,NULL,other,NULL)&&!pthread_join(thread,NULL)&&tried==EBUSY);mutex_unlock(&mutex);CHECK(!pthread_create(&thread,NULL,other,NULL)&&!pthread_join(thread,NULL)&&tried==0);
ios_process_mark_exiting();CHECK(ios_process_is_exiting()&&!process_exiting);current_owner=3;ios_socket_current=t[2];CHECK(!ios_process_is_exiting());
current_owner=0;ios_socket_current=(struct ios_proc_token){0};ios_process_mark_exiting();CHECK(ios_process_is_exiting()&&!process_exiting);CHECK(!ios_proc_exiting(&ios_socket_registry,t[2],0));
for(unsigned i=0;i<3;i++){CHECK(ios_proc_retire(&ios_socket_registry,t[i]));close(peers[i]);}
puts("PASS actual lifetime getters/setters: root/child/sibling isolation, unknown context cannot mutate session, Wine mutexes still exclude after root exit flag; no escaped BOOL pointer");return 0;}
'''
with tempfile.TemporaryDirectory(prefix='ordinary-exiting-state-') as d:
 t=Path(d);(t/'check.c').write_text(code)
 subprocess.run([os.getenv('CC','cc'),'-std=gnu11','-Wall','-Wextra','-Werror','-Wno-unused-function','-pthread','-I'+str(r/'build/ntdll-unix'),str(t/'check.c'),'-o',str(t/'check')],check=True)
 subprocess.run([str(t/'check')],check=True)
