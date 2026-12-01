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
env=(ROOT/'build/ntdll-unix/env_ios.c').read_text()
loader=(ROOT/'build/ntdll-unix/loader_ios.c').read_text()
file_source=(ROOT/'wine/dlls/ntdll/unix/file.c').read_text()
protocol=(ROOT/'wine/include/wine/server_protocol.h').read_text()
a=protocol.index('struct startup_info_data\n{');b=protocol.index('};',a)+2
structure=protocol[a:b]
fixture=ROOT/'tests/host/process_machine_path_fixture.c'
def decoder(process):
    case=process.split("        case PS_ATTRIBUTE_IMAGE_NAME:",1)[1].split("            break;",1)[0]
    return "static NTSTATUS decode_image_attribute(const void *buffer,size_t bytes,UNICODE_STRING *out) {\nstruct {struct {size_t Size;void *ValuePtr;} Attributes[1];} attributes={{{bytes,(void *)buffer}}},*ps_attr=&attributes;\nsize_t i=0;NTSTATUS status=0;UNICODE_STRING path={0};\n"+case+"\n(void)status;*out=path;return STATUS_SUCCESS; }"
def emit(process,environment,baseline=False):
    out=[function(process,"static NTSTATUS ios_copy_child_debug_environment("),structure,function(file_source,'NTSTATUS get_nt_and_unix_names('),function(process,'static NTSTATUS ios_select_process_image(')]
    for sig in ('static inline const WCHAR *get_params_string(', 'static inline DWORD append_string(', 'static inline void copy_unicode_string(', 'static '+('void' if baseline else 'NTSTATUS')+' copy_dos_path_string(', 'void *create_startup_info('):out.append(function(environment,sig))
    out += [function(loader,'static NTSTATUS open_main_image('),function(loader,'NTSTATUS load_main_exe(')]
    return decoder(process)+'\n'+'\n'.join(out)
with tempfile.TemporaryDirectory(prefix='process-machine-owned-files-') as td:
    t=Path(td);root=t/'bundle';root.mkdir()
    import struct
    for farm,machine in [('aarch64-windows',0xaa64),('arm64ec-windows',0x8664),('i386-windows',0x14c)]:
        (root/farm).mkdir();(root/farm/'regsvr32.exe').write_bytes(struct.pack('6I',machine,int(machine==0x8664),0,1,2,2))
    import hashlib
    frozen=(ROOT/'tests/fixtures/run32-process-path-baseline.h').read_text()
    assert hashlib.sha256(frozen.encode()).hexdigest()=='c13eac9c6de386a93769e553bb43aeee99d0cc897f910a6fee7fd0fa4061cbc0'
    for baseline in (True,False):
        (t/'actual_process_path.h').write_text((decoder(source)+'\n'+structure+'\n'+function(file_source,'NTSTATUS get_nt_and_unix_names(')+'\n'+frozen+'\n'+function(loader,'static NTSTATUS open_main_image(')+'\n'+function(loader,'NTSTATUS load_main_exe(')) if baseline else emit(source,env))
        exe=t/('baseline' if baseline else 'corrected')
        subprocess.run([os.getenv('CC','cc'),'-std=gnu11','-Wall','-Wextra','-Wno-unused-function','-Wno-unused-parameter','-Wno-unused-variable','-Wno-misleading-indentation','-I'+str(ROOT/'build/ntdll-unix'),'-I'+str(t),*(['-DBASELINE'] if baseline else []),str(fixture),'-o',str(exe)],check=True)
        subprocess.run([str(exe),str(root)],check=True)
    # Exact previous producer reproduces MaximumLength=0 before a KEEP launch.
    old_case=(ROOT/"tests/fixtures/run33-image-attribute-baseline.h").read_text()
    assert hashlib.sha256(old_case.encode()).hexdigest()=="11838baf6343167e344ad2dc042a4a20a66c961e887613339c2a4519d67c9d13"
    old="        case PS_ATTRIBUTE_IMAGE_NAME:"+old_case+"            break;"
    (t/"actual_process_path.h").write_text(emit(source,env).replace(decoder(source),decoder(old),1))
    exe=t/"attribute-baseline"
    subprocess.run([os.getenv("CC","cc"),"-std=gnu11","-Wno-unused-function","-Wno-unused-variable","-DATTRIBUTE_BASELINE","-I"+str(ROOT/"build/ntdll-unix"),"-I"+str(t),str(fixture),"-o",str(exe)],check=True)
    subprocess.run([str(exe),str(root)],check=True)
create=function(source,'NTSTATUS WINAPI NtCreateUserProcess(')
assert create.index('get_pe_file_info(')<create.index('ios_select_process_image(')<create.index('create_startup_info(')<create.index('SERVER_START_REQ( new_process )')<create.index('spawn_process(')
assert 'req->machine        = machine;' in create
assert 'status=get_nt_and_unix_names(attr,nt_name,unix_name,FILE_OPEN,FALSE);' in function(source,'static unsigned int get_pe_file_info(')
assert 'ios_path_resolution->resolution_status=status' in source
spawn=function(source,'static NTSTATUS spawn_process(')
assert 'args->effective_machine = effective_machine;' in spawn and 'args->pe_info = *pe_info;' in spawn
entry=function(source,'static void *ios_child_thread_entry(')
assert entry.index('ios_child_main_machine = args->effective_machine;')<entry.index('wine_ios_child_main(')
assert loader.index('int child_is_i386 = ios_child_main_machine')<loader.index('status = virtual_alloc_teb( &teb );',loader.index('int child_is_i386 = ios_child_main_machine'))
assert 'if (machine && machine != nt->FileHeader.Machine)' in (ROOT/'build/ntdll-unix/virtual_ios.c').read_text()
assert 'status=copy_dos_path_string(&src,&dst,&params->ImagePathName,&nt_name,info->imagepath_len)' in env
assert env.index('ios_process_arch_reconstructed(status,&nt_name)')<env.index('status = load_main_exe( &nt_name, machine, &module )')
print('PASS real caller integration and pinned pathname API: selected object name copied before either temporary is freed; serializer -> checked child reconstruction -> loader lookup; final machine check retained')
