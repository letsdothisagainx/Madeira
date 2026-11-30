#!/usr/bin/env python3
"""Execute the actual fresh-image selector on ordinary owned file metadata."""
from pathlib import Path
import os,re,subprocess,tempfile
ROOT=Path(__file__).resolve().parents[2]
def function(s,signature):
 a=s.index(signature);b=s.index('{',a);depth=0
 for t in re.finditer(r'''/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[{}]''',s[b:],re.S):
  if t[0]=='{':depth+=1
  elif t[0]=='}':
   depth-=1
   if not depth:return s[a:b+t.end()]
 raise AssertionError(signature)
source=(ROOT/'build/ntdll-unix/process_ios.c').read_text()
pre=r'''
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>
#include <assert.h>
typedef wchar_t WCHAR;typedef uint16_t WORD,USHORT;typedef unsigned NTSTATUS;typedef void*HANDLE;
typedef struct {unsigned short Length,MaximumLength;WCHAR *Buffer;}UNICODE_STRING;
typedef struct {UNICODE_STRING*ObjectName;}OBJECT_ATTRIBUTES;
struct pe_image_info {unsigned machine,is_hybrid,image_flags,wine_builtin,image_charact;};
#define IMAGE_FLAGS_ComPlusNativeReady 1
#define IMAGE_FILE_EXECUTABLE_IMAGE 2
#define IMAGE_FILE_DLL 0x2000
#define STATUS_SUCCESS 0
#define STATUS_NO_MEMORY 0xc0000017u
#define STATUS_DLL_NOT_FOUND 0xc0000135u
#define STATUS_NOT_SUPPORTED 0xc00000bbu
#define OBJ_CASE_INSENSITIVE 64
#define FILE_OPEN 1
#define wcsnicmp wcsncasecmp
#define InitializeObjectAttributes(a,n,f,h,d) ((a)->ObjectName=(n))
enum loadorder{LO_DEFAULT,LO_DISABLED,LO_NATIVE,LO_NATIVE_BUILTIN,LO_BUILTIN,LO_BUILTIN_NATIVE};
static enum loadorder order;static unsigned calls,closed,bad_variant;
static unsigned supported_machines_count=3;static USHORT supported_machines[]={0xaa64,0x8664,0x14c};
static enum loadorder get_load_order(UNICODE_STRING*n){(void)n;return order;}
const WCHAR *ios_process_system_directory(WORD m){return m==0x14c?L"\\??\\C:\\windows\\syswow64\\":m==0x8664?L"\\??\\C:\\windows\\system32\\":L"\\??\\C:\\windows\\system32\\";}
const char *ios_process_bundle_root(void){return "/owned/bundle";}
static void init_unicode_string(UNICODE_STRING*s,WCHAR*p){s->Buffer=p;s->Length=wcslen(p)*sizeof(WCHAR);s->MaximumLength=s->Length+sizeof(WCHAR);}
static unsigned unix_to_nt_file_name(char*p,WCHAR**out,unsigned f){(void)f;*out=calloc(strlen(p)+1,sizeof(WCHAR));mbstowcs(*out,p,strlen(p)+1);return 0;}
static void NtClose(HANDLE h){assert(h);closed++;}
static unsigned get_pe_file_info(OBJECT_ATTRIBUTES*a,UNICODE_STRING*n,char**unix_name,HANDLE*h,struct pe_image_info*i){
 calls++;WCHAR *p=a->ObjectName->Buffer;assert(wcsstr(p,L"/owned/bundle/"));
 unsigned m=wcsstr(p,L"i386-windows")?0x14c:wcsstr(p,L"arm64ec-windows")?0x8664:0xaa64;
 *h=(HANDLE)2;*unix_name=strdup("owned selected file");init_unicode_string(n,wcsdup(p));
 *i=(struct pe_image_info){m,m==0x8664,0,!bad_variant,2};return 0;}
#include "process_machine_policy.h"
'''
post=r'''
static void check(unsigned original,unsigned requested,unsigned hybrid,unsigned managed,unsigned builtin,const WCHAR *name,unsigned wanted,unsigned expected){
 UNICODE_STRING path,nt;init_unicode_string(&path,(WCHAR*)name);init_unicode_string(&nt,wcsdup(name));
 OBJECT_ATTRIBUTES attr={&path};char *unix_name=strdup("original");HANDLE handle=(HANDLE)1;
 struct pe_image_info info={original,hybrid,managed,builtin,2};unsigned branch=99,before=calls;
 unsigned status=ios_select_process_image(&attr,&nt,&unix_name,&handle,&info,requested,&branch);
 assert(status==expected);
 if(!status){assert(info.machine==wanted);assert(ios_machine_process_identity(info.machine,requested,managed,0xaa64)==(managed?0xaa64:requested?requested:wanted));}
 if(!status && wanted!=original){assert(branch==IOS_MACHINE_BUNDLE && attr.ObjectName==&nt && calls==before+1 && handle==(HANDLE)2);}
 else assert(calls==before || bad_variant);
 free(nt.Buffer);free(unix_name);
}
int main(void){
 const WCHAR*system=L"\\??\\C:\\windows\\system32\\regsvr32.exe";
 check(0xaa64,0x14c,0,0,1,system,0x14c,0);check(0xaa64,0x8664,0,0,1,system,0x8664,0);
 check(0x8664,0xaa64,1,0,1,system,0xaa64,0);check(0xaa64,0xaa64,0,0,1,system,0xaa64,0);
 check(0xaa64,0,0,0,1,system,0xaa64,0);check(0x14c,0x14c,0,0,1,system,0x14c,0);
 check(0xaa64,0x8664,1,0,0,system,0xaa64,0); /* ARM64X maps through the existing hybrid path */
 check(0x14c,0x14c,0,1,0,system,0x14c,0); /* existing .NET promotion, no relabel */
 check(0xaa64,0x14c,0,0,0,system,0,STATUS_NOT_SUPPORTED);
 check(0xaa64,0x14c,0,0,1,L"\\??\\C:\\games\\regsvr32.exe",0,STATUS_NOT_SUPPORTED);
 check(0xaa64,0x14c,0,0,1,L"\\??\\C:\\windows\\system32\\..\\regsvr32.exe",0,STATUS_NOT_SUPPORTED);
 order=LO_NATIVE;check(0xaa64,0x14c,0,0,1,system,0,STATUS_NOT_SUPPORTED);
 order=LO_DISABLED;check(0xaa64,0xaa64,0,0,1,system,0,STATUS_DLL_NOT_FOUND);
 order=LO_BUILTIN_NATIVE;check(0xaa64,0x14c,0,0,1,system,0x14c,0);
 bad_variant=1;check(0xaa64,0x14c,0,0,1,system,0,STATUS_NOT_SUPPORTED);
 assert(closed>=5);
 puts("PASS actual selector: compatible builtin reopened before startup; native/i386/AMD64 hybrid; no-request, .NET and ARM64X preserved; private application/native-only/disabled/incompatible variant refused; file/metadata and effective machine agree");
}
'''
with tempfile.TemporaryDirectory(prefix='process-machine-metadata-') as td:
 p=Path(td)/'case.c';p.write_text(pre+function(source,'static NTSTATUS ios_select_process_image(')+post)
 subprocess.run([os.getenv('CC','cc'),'-std=gnu11','-I'+str(ROOT/'build/ntdll-unix'),str(p),'-o',str(p.with_suffix(''))],check=True)
 subprocess.run([str(p.with_suffix(''))],check=True)
create=function(source,'NTSTATUS WINAPI NtCreateUserProcess(')
assert create.index('get_pe_file_info(')<create.index('ios_select_process_image(')<create.index('SERVER_START_REQ( new_process )')<create.index('spawn_process(')
assert 'req->machine        = machine;' in create
spawn=function(source,'static NTSTATUS spawn_process(')
assert 'args->effective_machine = effective_machine;' in spawn and 'args->pe_info = *pe_info;' in spawn
entry=function(source,'static void *ios_child_thread_entry(')
assert 'ios_child_main_machine = args->effective_machine;' in entry
assert entry.index('ios_child_main_machine = args->effective_machine;')<entry.index('wine_ios_child_main(')
loader=(ROOT/'build/ntdll-unix/loader_ios.c').read_text()
assert loader.index('int child_is_i386 = ios_child_main_machine')<loader.index('status = virtual_alloc_teb( &teb );',loader.index('int child_is_i386 = ios_child_main_machine'))
virtual=(ROOT/'build/ntdll-unix/virtual_ios.c').read_text()
assert 'if (machine && machine != nt->FileHeader.Machine)' in virtual
print('PASS real caller integration: selection precedes server/spawn; effective identity reaches early guest-window/TEB path; final image-machine check remains')
