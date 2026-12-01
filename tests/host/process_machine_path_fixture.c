/* Ordinary owned files/metadata only; no mapped or executed guest instructions. */
#define _GNU_SOURCE
#define _WIN64 1
#define WINE_IOS 1
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <assert.h>
#include <stdarg.h>
#undef assert
#define assert(x) do {if(!(x)){fprintf(stderr,"fixture check failed at line %d: %s\n",__LINE__,#x);exit(1);}}while(0)
typedef uint16_t WCHAR,WORD,USHORT;typedef uint32_t NTSTATUS,ULONG,UINT,DWORD,obj_handle_t,process_id_t,data_size_t;typedef uintptr_t UINT_PTR;typedef int BOOL;typedef void *HANDLE;
typedef struct {USHORT Length,MaximumLength;WCHAR *Buffer;}UNICODE_STRING;
typedef struct {UNICODE_STRING *ObjectName;HANDLE RootDirectory;}OBJECT_ATTRIBUTES;
struct pe_image_info {unsigned machine,is_hybrid,image_flags,wine_builtin,image_charact,subsystem;};
typedef struct {unsigned Machine,ImageCharacteristics,ComPlusNativeReady;}SECTION_IMAGE_INFORMATION;
typedef struct {UNICODE_STRING DosPath;}CURDIR;
typedef struct {unsigned Flags,DebugFlags,ConsoleFlags,dwFlags,dwX,dwY,dwXSize,dwYSize,dwXCountChars,dwYCountChars,dwFillAttribute,wShowWindow,ProcessGroupId;HANDLE ConsoleHandle,hStdInput,hStdOutput,hStdError;CURDIR CurrentDirectory;UNICODE_STRING DllPath,CommandLine,WindowTitle,Desktop,ShellInfo,RuntimeInfo;}RTL_USER_PROCESS_PARAMETERS;
#define IMAGE_FLAGS_ComPlusNativeReady 1
#define IMAGE_FILE_EXECUTABLE_IMAGE 2
#define IMAGE_FILE_DLL 0x2000
#define IMAGE_SUBSYSTEM_WINDOWS_CUI 3
#define PROCESS_CREATE_FLAGS_INHERIT_HANDLES 4
#define PROCESS_PARAMS_FLAG_NORMALIZED 1
#define STARTF_USESTDHANDLES 0x100
#define STATUS_SUCCESS 0u
#define STATUS_NO_MEMORY 0xc0000017u
#define STATUS_DLL_NOT_FOUND 0xc0000135u
#define STATUS_NOT_SUPPORTED 0xc00000bbu
#define STATUS_INVALID_PARAMETER 0xc000000du
#define STATUS_NO_SUCH_FILE 0xc000000fu
#define STATUS_OBJECT_NAME_NOT_FOUND 0xc0000034u
#define STATUS_INVALID_IMAGE_NOT_MZ 0xc000012fu
#define STATUS_IMAGE_MACHINE_TYPE_MISMATCH 0x4000000eu
#define OBJ_CASE_INSENSITIVE 64
#define FILE_OPEN 1
#define LO_NATIVE_ONLY LO_NATIVE
#define FALSE 0
#define TRUE 1
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
#define NT_SUCCESS(x) ((int32_t)(x)>=0)
#define TRACE(...) ((void)0)
#define dprintf(...) ((void)0)
#define debugstr_us(x) "owned metadata"
#define wine_server_obj_handle(x) ((unsigned)(uintptr_t)(x))
#define InitializeObjectAttributes(a,n,f,h,d) ((a)->ObjectName=(n),(a)->RootDirectory=(h))
static struct {void *pointer;unsigned live;} allocations[2048];static unsigned allocation_count,allocation_calls,fail_at,closed,calls,bad_variant,rewrite_mode,lookup_failure;
static void *owned_malloc(size_t size){allocation_calls++;if(fail_at && allocation_calls==fail_at)return NULL;void *p=malloc(size?size:1);assert(p && allocation_count<ARRAY_SIZE(allocations));allocations[allocation_count++]=(typeof(allocations[0])){p,1};return p;}
static void owned_free(void *p){if(!p)return;for(unsigned i=allocation_count;i-->0;)if(allocations[i].pointer==p && allocations[i].live){allocations[i].live=0;free(p);return;}assert(!"unowned or duplicate free");}
static void *owned_calloc(size_t n,size_t m){void*p=owned_malloc(n*m);if(p)memset(p,0,n*m);return p;}
#define malloc owned_malloc
#define calloc owned_calloc
#define free owned_free
static char *owned_strdup(const char *s){char*p=malloc(strlen(s)+1);if(p)strcpy(p,s);return p;}
#define strdup owned_strdup
static int owned_asprintf(char **out,const char*format,...){char b[1024];va_list a;va_start(a,format);int n=vsnprintf(b,sizeof(b),format,a);va_end(a);assert(n>0 && n<(int)sizeof(b));*out=strdup(b);return *out?n:-1;}
#define asprintf owned_asprintf
static unsigned ulen(const WCHAR*s){unsigned n=0;while(s[n])n++;return n;}
static int uncmp(const WCHAR*a,const WCHAR*b,unsigned n){for(unsigned i=0;i<n;i++){unsigned x=a[i],y=b[i];if(x>='A'&&x<='Z')x+=32;if(y>='A'&&y<='Z')y+=32;if(x!=y)return (int)x-(int)y;if(!x)return 0;}return 0;}
#define wcslen ulen
#define wcsnicmp uncmp
#define wcsncmp uncmp
static void init_unicode_string(UNICODE_STRING*s,const WCHAR*p){s->Buffer=(WCHAR*)p;s->Length=ulen(p)*2;s->MaximumLength=s->Length+2;}
static WCHAR *uclone(const WCHAR*s){unsigned bytes=(ulen(s)+1)*2;WCHAR*p=malloc(bytes);if(p)memcpy(p,s,bytes);return p;}
static WCHAR *from_ascii(const char*s){WCHAR*p=malloc((strlen(s)+1)*2);if(p)for(unsigned i=0;i<=strlen(s);i++)p[i]=(unsigned char)s[i];return p;}
static unsigned ntdll_wcstoumbs(const WCHAR*s,unsigned n,char*out,unsigned cap,BOOL strict){(void)strict;assert(n<=cap);for(unsigned i=0;i<n;i++){assert(s[i]<128);out[i]=s[i];}out[n]=0;return n;}
static char root[1024],original_file[1100];
static const char *ios_process_bundle_root(void){return root;}
static const WCHAR *ios_process_system_directory(WORD m){return m==0x14c?u"\\??\\C:\\windows\\syswow64\\":u"\\??\\C:\\windows\\system32\\";}
static USHORT supported_machines[]={0xaa64,0x8664,0x14c};static unsigned supported_machines_count=3;
enum loadorder {LO_DEFAULT,LO_DISABLED,LO_NATIVE,LO_NATIVE_BUILTIN,LO_BUILTIN,LO_BUILTIN_NATIVE};static enum loadorder order;
static enum loadorder get_load_order(const UNICODE_STRING*n){(void)n;return order;}
#include "process_machine_policy.h"
#include "process_image_path.h"
static _Thread_local struct ios_process_path *ios_path_resolution;
static const WCHAR unix_prefixW[]={'\\','?','?','\\','u','n','i','x'};
static NTSTATUS find_drive_nt_root(char *unix_name,unsigned len,WCHAR **out,unsigned disposition){(void)len;(void)disposition;*out=NULL;if(lookup_failure)return lookup_failure;if(!rewrite_mode)return 0;char b[1400];snprintf(b,sizeof(b),"\\??\\Z:%s",unix_name);for(unsigned i=6;b[i];i++)if(b[i]=='/')b[i]='\\';*out=from_ascii(b);return *out?0:STATUS_NO_MEMORY;}
static NTSTATUS nt_to_unix_file_name(OBJECT_ATTRIBUTES*a,UNICODE_STRING*n,char**out,unsigned d,BOOL r){(void)n;(void)d;(void)r;if(lookup_failure)return lookup_failure;const WCHAR*p=a->ObjectName->Buffer;unsigned len=a->ObjectName->Length/2;if(len>6 && !uncmp(p,u"\\??\\Z:",6)){*out=malloc(len-6+1);if(!*out)return STATUS_NO_MEMORY;for(unsigned i=6;i<len;i++)(*out)[i-6]=p[i]=='\\'?'/':p[i];(*out)[len-6]=0;return 0;}if(len>6 && !uncmp(p,u"\\??\\C:",6)){*out=strdup(original_file);return *out?0:STATUS_NO_MEMORY;}return STATUS_OBJECT_NAME_NOT_FOUND;}
static void remove_trailing_backslash(OBJECT_ATTRIBUTES*a,UNICODE_STRING*n){(void)a;(void)n;}
static NTSTATUS unix_to_nt_file_name(const char*p,WCHAR**out,unsigned d){(void)d;char b[1400];snprintf(b,sizeof(b),"\\??\\unix%s",p);*out=from_ascii(b);return *out?0:STATUS_NO_MEMORY;}
static void NtClose(HANDLE h){assert(h);assert(close((int)(intptr_t)h-1)==0);closed++;}
static NTSTATUS metadata_open(const char*path,HANDLE*h,struct pe_image_info*info){int fd=open(path,O_RDONLY);if(fd<0)return STATUS_DLL_NOT_FOUND;assert(read(fd,info,sizeof(*info))==sizeof(*info));*h=(HANDLE)(intptr_t)(fd+1);return 0;}
static NTSTATUS get_nt_and_unix_names(OBJECT_ATTRIBUTES*,UNICODE_STRING*,char**,UINT,BOOL);
static unsigned get_pe_file_info(OBJECT_ATTRIBUTES*a,UNICODE_STRING*n,char**out,HANDLE*h,struct pe_image_info*info){calls++;*h=0;memset(info,0,sizeof(*info));UNICODE_STRING *input=a->ObjectName;NTSTATUS status=get_nt_and_unix_names(a,n,out,FILE_OPEN,FALSE);if(ios_path_resolution){ios_path_resolution->resolution_known=1;ios_path_resolution->resolution_status=status;ios_path_resolution->resolution_scope=1;ios_path_resolution->rewrite_known=1;ios_path_resolution->rewritten=a->ObjectName!=input;}if(status)return status;status=metadata_open(*out,h,info);if(bad_variant)info->wine_builtin=0;return status;}
static BOOL is_console_handle(HANDLE h){(void)h;return 0;}
static void ios_dump_runtime_info(const char*w,const void*b,unsigned n){(void)w;(void)b;(void)n;}
static unsigned child_resolution_status;
static void ios_process_arch_lookup(unsigned s,const UNICODE_STRING*i,const UNICODE_STRING*e,const char*u){child_resolution_status=s;(void)i;(void)e;(void)u;}
static unsigned native_machine=0xaa64;static SECTION_IMAGE_INFORMATION main_image_info;
static void NtTerminateProcess(HANDLE h,unsigned s){(void)h;(void)s;assert(!"unexpected fixture termination");}
#define GetCurrentProcess() ((HANDLE)-1)
static NTSTATUS open_dll_file(char*path,OBJECT_ATTRIBUTES*a,HANDLE*h){(void)a;struct pe_image_info i;return metadata_open(path,h,&i);}
static NTSTATUS virtual_map_module(HANDLE h,void**module,size_t*size,SECTION_IMAGE_INFORMATION*i,unsigned lo,unsigned hi,unsigned machine){(void)lo;(void)hi;struct pe_image_info p;assert(pread((int)(intptr_t)h-1,&p,sizeof(p),0)==sizeof(p));if(!ios_machine_image_compatible(p.machine,p.is_hybrid,machine,p.image_flags))return STATUS_NOT_SUPPORTED;i->Machine=p.machine;i->ImageCharacteristics=p.image_charact;i->ComPlusNativeReady=p.image_flags;*module=(void*)1;*size=sizeof(p);return 0;}
typedef size_t SIZE_T;
static NTSTATUS open_main_image_so_file(char*u,UNICODE_STRING*n,void**m,SECTION_IMAGE_INFORMATION*i){(void)u;(void)n;(void)m;(void)i;return STATUS_NOT_SUPPORTED;}
static BOOL is_builtin_path(const UNICODE_STRING*n,USHORT*m){(void)n;(void)m;return 0;}
static NTSTATUS find_builtin_dll(UNICODE_STRING*n,void*a,void**m,SIZE_T*s,SECTION_IMAGE_INFORMATION*i,unsigned lo,unsigned hi,USHORT search,USHORT load,BOOL prefer,unsigned off){(void)n;(void)a;(void)m;(void)s;(void)i;(void)lo;(void)hi;(void)search;(void)load;(void)prefer;(void)off;return STATUS_DLL_NOT_FOUND;}
#include "actual_process_path.h"
static void write_metadata(const char*path,unsigned machine){struct pe_image_info i={machine,machine==0x8664,0,1,2,2};int fd=open(path,O_WRONLY|O_CREAT|O_TRUNC,0600);assert(fd>=0 && write(fd,&i,sizeof(i))==sizeof(i));close(fd);}
static void clear_allocations(void){for(unsigned i=0;i<allocation_count;i++)assert(!allocations[i].live);allocation_count=0;}
static unsigned select_image(OBJECT_ATTRIBUTES*a,UNICODE_STRING*n,char**u,HANDLE*h,struct pe_image_info*i,unsigned req,unsigned*b,struct ios_process_path*obs){
#ifdef BASELINE
 (void)obs;return ios_select_process_image(a,n,u,h,i,req,b);
#else
 return ios_select_process_image(a,n,u,h,i,req,b,obs);
#endif
}
static RTL_USER_PROCESS_PARAMETERS ordinary_params(void){
 RTL_USER_PROCESS_PARAMETERS p={.Flags=PROCESS_PARAMS_FLAG_NORMALIZED};
 UNICODE_STRING *strings[]={&p.CurrentDirectory.DosPath,&p.DllPath,&p.CommandLine,&p.WindowTitle,&p.Desktop,&p.ShellInfo,&p.RuntimeInfo};
 for(unsigned i=0;i<ARRAY_SIZE(strings);i++)init_unicode_string(strings[i],u"");
 return p;
}
static void run(unsigned original,unsigned requested,unsigned hybrid,unsigned managed,unsigned builtin,const WCHAR*name,unsigned expected,unsigned wanted){
 struct pe_image_info on_disk={original,hybrid,managed,builtin,2,2};int original_fd=open(original_file,O_WRONLY|O_CREAT|O_TRUNC,0600);assert(original_fd>=0 && write(original_fd,&on_disk,sizeof(on_disk))==sizeof(on_disk));close(original_fd);UNICODE_STRING path,nt;size_t bytes=ulen(name)*sizeof(WCHAR);WCHAR counted[bytes/sizeof(WCHAR)];memcpy(counted,name,bytes);assert(decode_image_attribute(counted,bytes,&path)==STATUS_SUCCESS);init_unicode_string(&nt,uclone(name));
 OBJECT_ATTRIBUTES attr={&path,0};char *unix_name=strdup(original_file);HANDLE handle;struct pe_image_info dummy;assert(metadata_open(original_file,&handle,&dummy)==0);HANDLE old_handle=handle;WCHAR*old_name=nt.Buffer;char*old_unix=unix_name;
 struct pe_image_info info={original,hybrid,managed,builtin,2,2};unsigned branch=99;struct ios_process_path observation={0};unsigned status=select_image(&attr,&nt,&unix_name,&handle,&info,requested,&branch,&observation);assert(status==expected);
 if(status){assert(handle==old_handle && nt.Buffer==old_name && unix_name==old_unix && attr.ObjectName==&path && info.machine==original);}
 else {
  assert(info.machine==wanted);assert(ios_machine_process_identity(info.machine,requested,managed,0xaa64)==(managed?0xaa64:requested?requested:wanted));
#ifdef BASELINE
  assert(!nt.Buffer && attr.ObjectName==&nt && !nt.Length);
  RTL_USER_PROCESS_PARAMETERS params=ordinary_params();DWORD bytes=0;UNICODE_STRING empty={0,2,(WCHAR*)u""};struct startup_info_data*wire=create_startup_info(&empty,0,&params,&info,&bytes);assert(wire && wire->imagepath_len==0);free(wire);
  puts("BASELINE reproduced: successful real Wine no-rewrite lookup loses the only NT name; startup cannot serialize the selected executable (no invalid memory access)");
#else
  assert(ios_process_name_valid(attr.ObjectName));
  RTL_USER_PROCESS_PARAMETERS params=ordinary_params();init_unicode_string(&params.CommandLine,u"original arguments /s unchanged");
  DWORD size;struct startup_info_data*wire=create_startup_info(attr.ObjectName,0,&params,&info,&size);assert(wire && wire->imagepath_len==attr.ObjectName->Length && wire->imagepath_len>0 && wire->cmdline_len==params.CommandLine.Length);
  WCHAR *src=(WCHAR*)(wire+1),storage[2048],*dst=storage;UNICODE_STRING dos={0},child={0};assert(copy_dos_path_string(&src,&dst,&dos,&child,wire->imagepath_len)==0);assert(child.Length==attr.ObjectName->Length && !memcmp(child.Buffer,attr.ObjectName->Buffer,child.Length));assert(!memcmp(src,params.CommandLine.Buffer,wire->cmdline_len));
  void *module=NULL;lookup_failure=STATUS_OBJECT_NAME_NOT_FOUND;assert(load_main_exe(&child,requested?requested:original,&module)==STATUS_DLL_NOT_FOUND && child_resolution_status==STATUS_OBJECT_NAME_NOT_FOUND && !module);lookup_failure=0;assert(load_main_exe(&child,requested?requested:original,&module)==0 && module);assert(main_image_info.Machine==wanted);
  free(child.Buffer);free(wire);
#endif
 }
 NtClose(handle);free(nt.Buffer);free(unix_name);clear_allocations();
}
int main(int argc,char**argv){assert(argc==2);snprintf(root,sizeof(root),"%s",argv[1]);snprintf(original_file,sizeof(original_file),"%s/original.exe",root);const WCHAR*system=u"\\??\\C:\\windows\\system32\\regsvr32.exe";
#ifdef ATTRIBUTE_BASELINE
 run(0xaa64,0xaa64,0,0,1,system,STATUS_INVALID_PARAMETER,0);
 puts("BASELINE c5adaa56: actual PS_ATTRIBUTE_IMAGE_NAME decoder leaves MaximumLength=0; ordinary KEEP launch rejects c000000d");return 0;
#elif defined(BASELINE)
 run(0xaa64,0x8664,0,0,1,system,0,0x8664);return 0;
#else
 for(rewrite_mode=0;rewrite_mode<2;rewrite_mode++){
  run(0xaa64,0x8664,0,0,1,system,0,0x8664);run(0xaa64,0x14c,0,0,1,system,0,0x14c);run(0x8664,0xaa64,1,0,1,system,0,0xaa64);
  run(0xaa64,0xaa64,0,0,1,system,0,0xaa64);
  run(0x14c,0x14c,0,0,0,u"\\??\\C:\\Program Files (x86)\\Steam\\steam.exe",0,0x14c);
  run(0xaa64,0xaa64,0,0,1,u"\\??\\C:\\windows\\system32\\services.exe",0,0xaa64);run(0xaa64,0,0,0,1,system,0,0xaa64);run(0x14c,0x14c,0,0,1,system,0,0x14c);
  run(0xaa64,0x8664,1,0,0,system,0,0xaa64);run(0x14c,0x14c,0,1,0,system,0,0x14c);
  run(0xaa64,0x14c,0,0,0,system,STATUS_NOT_SUPPORTED,0);run(0xaa64,0x14c,0,0,1,u"\\??\\C:\\games\\regsvr32.exe",STATUS_NOT_SUPPORTED,0);run(0xaa64,0x14c,0,0,1,u"\\??\\C:\\windows\\system32\\..\\regsvr32.exe",STATUS_NOT_SUPPORTED,0);
  order=LO_NATIVE;run(0xaa64,0x14c,0,0,1,system,STATUS_NOT_SUPPORTED,0);order=LO_DISABLED;run(0xaa64,0xaa64,0,0,1,system,STATUS_DLL_NOT_FOUND,0);order=LO_BUILTIN_NATIVE;run(0xaa64,0x14c,0,0,1,system,0,0x14c);order=LO_DEFAULT;
  bad_variant=1;run(0xaa64,0x14c,0,0,1,system,STATUS_NOT_SUPPORTED,0);bad_variant=0;
  lookup_failure=STATUS_OBJECT_NAME_NOT_FOUND;run(0xaa64,0x14c,0,0,1,system,STATUS_OBJECT_NAME_NOT_FOUND,0);lookup_failure=0;
  // Every selector allocation is allowed to return NULL as ordinary metadata input.
  allocation_calls=0;run(0xaa64,0x8664,0,0,1,system,0,0x8664);unsigned total=allocation_calls;
  // The first two allocations belong to caller fixture setup; later wire/child allocations are tested separately.
  for(unsigned n=3;n<=(rewrite_mode?7:6);n++){allocation_calls=0;fail_at=n;run(0xaa64,0x8664,0,0,1,system,STATUS_NO_MEMORY,0);fail_at=0;} (void)total;
 }
 char *debug=strdup("WINEDEBUG=err+all");assert(ios_copy_child_debug_environment(debug)==0);free(debug);assert(!strcmp(getenv("WINEDEBUG"),"err+all"));assert(ios_copy_child_debug_environment("OTHER=x")==STATUS_INVALID_PARAMETER && !strcmp(getenv("WINEDEBUG"),"err+all"));unsetenv("WINEDEBUG");clear_allocations();
 UNICODE_STRING attribute={0};WCHAR exact[8]={'\\','?','?','\\','t','e','s','t'};
 assert(decode_image_attribute(exact,sizeof(exact),&attribute)==0 && attribute.MaximumLength==sizeof(exact) && attribute.Length==sizeof(exact));
 UNICODE_STRING unchanged=attribute;
 size_t invalid_sizes[]={0,1,7,9,65534,65535,65536,(size_t)-1};
 for(unsigned n=0;n<ARRAY_SIZE(invalid_sizes);n++)assert(decode_image_attribute(exact,invalid_sizes[n],&attribute)==STATUS_INVALID_PARAMETER && !memcmp(&attribute,&unchanged,sizeof(attribute)));
 assert(decode_image_attribute(NULL,sizeof(exact),&attribute)==STATUS_INVALID_PARAMETER);
 WCHAR embedded[8]={'\\','?','?',0,'t','e','s','t'};assert(decode_image_attribute(embedded,sizeof(embedded),&attribute)==STATUS_INVALID_PARAMETER);
 // Real Wine name lookup may leave the borrowed counted view or publish an owned rewrite.
 for(rewrite_mode=0;rewrite_mode<2;rewrite_mode++){
  WCHAR *owned=NULL;assert(unix_to_nt_file_name(original_file,&owned,FILE_OPEN)==0);
  size_t n=ulen(owned)*sizeof(WCHAR);WCHAR counted[n/sizeof(WCHAR)];memcpy(counted,owned,n);free(owned);
  assert(decode_image_attribute(counted,n,&attribute)==0);OBJECT_ATTRIBUTES a={&attribute,0};UNICODE_STRING replacement={0};char *u=NULL;
  assert(get_nt_and_unix_names(&a,&replacement,&u,FILE_OPEN,FALSE)==0);
  assert((rewrite_mode && a.ObjectName==&replacement && replacement.Buffer) || (!rewrite_mode && a.ObjectName==&attribute && !replacement.Buffer));
  UNICODE_STRING saved={0};assert(ios_copy_process_name(a.ObjectName,&saved)==0 && saved.MaximumLength==saved.Length+sizeof(WCHAR) && !saved.Buffer[saved.Length/sizeof(WCHAR)]);
  free(saved.Buffer);free(replacement.Buffer);free(u);clear_allocations();
 }
 rewrite_mode=0;
 RTL_USER_PROCESS_PARAMETERS params=ordinary_params();struct pe_image_info pe={0};UNICODE_STRING valid;init_unicode_string(&valid,system);DWORD wire_size=0;allocation_calls=0;fail_at=1;assert(!create_startup_info(&valid,0,&params,&pe,&wire_size));fail_at=0;clear_allocations();
 WCHAR *src=(WCHAR*)system,buffer[128],*dst=buffer;UNICODE_STRING child={0},dos={0};allocation_calls=0;fail_at=1;assert(copy_dos_path_string(&src,&dst,&dos,&child,24)==STATUS_NO_MEMORY && src==system && dst==buffer && !child.Buffer);fail_at=0;clear_allocations();
 UNICODE_STRING invalid={3,3,(WCHAR*)system};UNICODE_STRING copy={0};assert(ios_copy_process_name(&invalid,&copy)==STATUS_INVALID_PARAMETER && !copy.Buffer);invalid.Length=10;invalid.MaximumLength=8;assert(ios_copy_process_name(&invalid,&copy)==STATUS_INVALID_PARAMETER);invalid.Buffer=NULL;assert(ios_copy_process_name(&invalid,&copy)==STATUS_INVALID_PARAMETER);
 puts("PASS real Wine optional-output resolution -> actual attribute decoder -> actual selector -> actual startup serialization -> actual child NT reconstruction -> actual load_main_exe/open_main_image on owned files; no rewrite/rewrite, every required ABI, transactional allocation/lookup failure and exact cleanup");
#endif
}
