#!/usr/bin/env python3
"""Replay the real staged shutdown using only ordinary owned metadata."""
from pathlib import Path
import importlib.util,re,subprocess,tempfile,os
ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('cleanup',ROOT/'tools/build/stage-loader-thread-cleanup.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
sources={p:(ROOT/'wine'/p).read_text() for p in m.FILES};staged=m.stage(sources)
def function(s):
 a=s.index('void WINAPI LdrShutdownThread(void)');b=s.index('{',a);depth=0
 for t in re.finditer(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|[{}]',s[b:],re.S):
  if t[0]=='{':depth+=1
  elif t[0]=='}':
   depth-=1
   if not depth:return s[a:b+t.end()].replace('#if defined(__aarch64__) || defined(__arm64ec__)', '#if 0 /* existing payload diagnostic excluded from metadata fixture */')
 raise AssertionError('body')
pre=r'''
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define WINAPI
#define TRACE(...) ((void)0)
#define ERR(...) ((void)0)
#define CONTAINING_RECORD(p,t,f) ((t*)((char*)(p)-offsetof(t,f)))
#define LDR_PROCESS_ATTACHED 1
#define LDR_NO_DLL_CALLS 2
#define CHECK(x) do{if(!(x)){fprintf(stderr,"%d:%s\n",__LINE__,#x);exit(3);}}while(0)
typedef unsigned UINT;
typedef struct LIST {struct LIST *Flink,*Blink;} LIST,*PLIST_ENTRY;
typedef struct {LIST InInitializationOrderLinks;unsigned Flags;int TlsIndex;void *DllBase;} LDR_DATA_TABLE_ENTRY;
typedef struct {LDR_DATA_TABLE_ENTRY ldr;} WINE_MODREF;
struct {LIST InInitializationOrderModuleList;} ldr;
struct {void *ImageBaseAddress;void *LdrData;} dummy;
struct PEB {void *ImageBaseAddress;typeof(ldr) *LdrData;} peb;
struct TEB {unsigned SkipThreadAttach;struct PEB *Peb;void **ThreadLocalStoragePointer;void *FlsSlots,*TlsExpansionSlots;void *DbgSsReserved[2];} teb;
#define NtCurrentTeb() (&teb)
#define GetProcessHeap() ((void*)1)
static unsigned process_detaching,tls_module_count=3,loader_section,peb_lock,callbacks,frees,fls_passes,held_frees;
static WINE_MODREF mods[2],exe;
static void *items[3];static int objects[5];
static void madeira_loader_phase(unsigned n){CHECK(n>=1 && n<=6);}
static void RtlEnterCriticalSection(void *c){CHECK(c==&loader_section);++loader_section;}
static void RtlLeaveCriticalSection(void *c){CHECK(c==&loader_section && loader_section);--loader_section;
#if NEW
 CHECK(!teb.ThreadLocalStoragePointer && !teb.FlsSlots && !teb.TlsExpansionSlots);tls_module_count=33;
#endif
}
static void RtlAcquirePebLock(void){++peb_lock;}
static void RtlReleasePebLock(void){CHECK(peb_lock);--peb_lock;}
static WINE_MODREF *get_modref(void *p){(void)p;return &exe;}
static void MODULE_InitDLL(WINE_MODREF *w,unsigned why,void *v){(void)v;CHECK(loader_section && why==3);CHECK(teb.ThreadLocalStoragePointer==items);CHECK(w==&mods[1-callbacks]);++callbacks;}
#define DLL_THREAD_DETACH 3
static void call_tls_callbacks(void *p,unsigned n){(void)p;(void)n;CHECK(0);}
static int RtlFreeHeap(void *h,unsigned flags,void *p){(void)h;(void)flags;if(!p)return 1;
 if(loader_section||peb_lock)++held_frees;
#if NEW
 CHECK(!loader_section && !peb_lock && !teb.ThreadLocalStoragePointer);
#endif
 ++frees;return 1;}
static void RtlProcessFlsData(void *p,unsigned f){CHECK(p==&objects[3]);if(f==1){CHECK(!loader_section);fls_passes|=1;}else{CHECK(f==2);fls_passes|=2;RtlFreeHeap(0,0,p);}}
static void NtClose(void *p){(void)p;}
static void RtlFreeThreadActivationContextStack(void){CHECK(!loader_section && !peb_lock);}
static void heap_thread_detach(void){CHECK(!loader_section && !peb_lock && callbacks==2);}
'''
post=r'''
int main(void){exe.ldr.TlsIndex=0;peb.LdrData=&ldr;teb.Peb=&peb;
 for(unsigned i=0;i<3;i++)items[i]=objects+i;
 teb.ThreadLocalStoragePointer=items;teb.FlsSlots=objects+3;teb.TlsExpansionSlots=objects+4;
 LIST *head=&ldr.InInitializationOrderModuleList;head->Flink=&mods[0].ldr.InInitializationOrderLinks;head->Blink=&mods[1].ldr.InInitializationOrderLinks;
 mods[1].ldr.InInitializationOrderLinks.Blink=&mods[0].ldr.InInitializationOrderLinks;mods[0].ldr.InInitializationOrderLinks.Blink=head;
 for(unsigned i=0;i<2;i++)mods[i].ldr.Flags=LDR_PROCESS_ATTACHED;
 LdrShutdownThread();CHECK(fls_passes==3 && frees==6 && callbacks==2 && !teb.ThreadLocalStoragePointer && !loader_section && !peb_lock);
#if NEW
 CHECK(!held_frees);puts("PASS actual staged shutdown: callbacks under loader; detached snapshot freed exactly once outside loader/PEB despite concurrent count growth");
#else
 CHECK(held_frees==6);puts("BASELINE: all six owned storage releases occur while loader/PEB locks remain held (no thread hang induced)");
#endif
 return 0;}
'''
with tempfile.TemporaryDirectory(prefix='madeira-loader-normal-') as d:
 d=Path(d)
 for new,src in [(0,sources[m.FILES[0]]),(1,staged[m.FILES[0]])]:
  c=d/f'case{new}.c';c.write_text(pre+'\n'+function(src)+'\n'+post)
  subprocess.run([os.environ.get('CC','cc'),'-std=gnu11','-O1','-DNEW='+str(new),str(c),'-o',str(d/f'case{new}')],check=True)
  subprocess.run([str(d/f'case{new}')],check=True)
 # Parent SCM edits and unrelated source are owned exactly, and restored.
 wine=d/'wine'
 for p,s in sources.items():
  out=wine/p;out.parent.mkdir(parents=True,exist_ok=True);out.write_text(s+'\n/* parent overlay fixture */\n')
 before={p:(wine/p).read_bytes() for p in m.FILES};m.apply(wine,d/'backup');m.restore(wine,d/'backup');assert all((wine/p).read_bytes()==s for p,s in before.items())
 print('PASS nested loader overlay restoration and private ABI export, no pinned Wine edits')
 # Actual fixed observer: recent lifetime isolation, pinned lock context, no file/VM/suspension calls.
 c=d/'watch.c';c.write_text('''#include <stdint.h>\n#include <string.h>\n#include <stdio.h>\n#define assert(x) do{if(!(x)){fprintf(stderr,"metadata check failed\\n");return 2;}}while(0)\n#include "loader_watch.h"\nint main(){struct madeira_loader_observation r={sizeof(r),1,1,3,800,0,800,1,0x1234};struct md_loader_state w[4],p[4];assert(md_loader_record(r,10,5,104,20,100,900));r.kind=2;r.tid=804;r.owner_tid=800;r.waiter_tid=804;assert(md_loader_record(r,10,5,104,24,200,904));assert(md_loader_snapshot(w,p));assert(w[0].lease==5 && p[0].tid==800 && p[0].phase==3 && p[0].native==900);r.kind=1;r.phase=6;r.tid=800;assert(md_loader_record(r,10,6,104,20,300,999));assert(md_loader_snapshot(w,p) && p[0].lease==5 && p[0].native==900);md_loader_gate=1;assert(!md_loader_record(r,10,6,104,20,400,999));md_loader_gate=0;assert(md_loader_drops==1);assert(sizeof(md_loader_states)+sizeof(md_loader_waits)<16384);puts("PASS fixed try-only observer, lease/generation separation, contention/drop accounting and <16KiB storage");}''')
 # Exercise repeated inclusion as happens when native sampler/observer declarations meet.
 c.write_text(c.read_text().replace('#include "loader_watch.h"','#include "loader_watch.h"\n#include "loader_watch.h"'))
 subprocess.run([os.environ.get('CC','cc'),'-std=gnu11','-I'+str(ROOT/'build/ntdll-unix'),str(c),'-o',str(d/'watch')],check=True);subprocess.run([str(d/'watch')],check=True)
server=(ROOT/'build/ntdll-unix/server_ios.c').read_text()
# Compile the actual priority-selection block against a late-thread metadata list.
selection=server[server.index('    unsigned selected[24],selected_n=0;'):server.index('    unsigned selection_scanned=')]
selection=selection.replace('unsigned selected[24],selected_n=0;','unsigned selected[24],selected_n=0;')
with tempfile.TemporaryDirectory(prefix='loader-selection-') as temp:
 d=Path(temp)
 code=r'''#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include "loader_watch.h"
#define pthread_t uintptr_t
typedef struct {void *UniqueProcess,*UniqueThread;} CLIENT_ID;
typedef struct {uint64_t thread_id;} thread_identifier_info_data_t;
typedef unsigned mach_msg_type_number_t;
#define THREAD_IDENTIFIER_INFO_COUNT 1
#define THREAD_IDENTIFIER_INFO 1
#define KERN_SUCCESS 0
#define thread_info_t void *
static uintptr_t pthread_from_mach_thread_np(unsigned p){return p;}
static uint64_t ios_ts_teb(uintptr_t p){return p*4096+0x100000;}
static int ios_ts_read(uint64_t address,void *out,unsigned n){uint64_t off=(address-0x100000)%4096,port=(address-0x100000)/4096;
 if(off==0x40){CLIENT_ID id={(void*)104,(void*)(uintptr_t)(port+600)};memcpy(out,&id,n);return 1;}
 uint64_t owner=10;memcpy(out,&owner,n);return 1;}
static int thread_info(unsigned port,int type,void *out,unsigned *n){(void)type;(void)n;((thread_identifier_info_data_t*)out)->thread_id=port+1000;return 0;}
static unsigned long long ios_thread_process_try_observation_lease(void *p,unsigned pid){return p==(void*)10 && pid==104 ? 5:0;}
static void md_loader_emit(const struct md_loader_state *w,const struct md_loader_state *p){(void)w;(void)p;}
static unsigned md_ui_gate;static uint64_t md_ui_captures;
static struct{struct md_wait_state wait;uint64_t requested;unsigned pending,matched;}md_ui_capture;
static unsigned ui_emissions;
static unsigned md_ui_armed;
static uint64_t ios_evidence_now(void){return 8000000333ull;}
static int ios_ui_wait_request(unsigned pid,unsigned tid){
 if(pid!=104 || md_wait_snapshot(10,5,tid,&md_ui_capture.wait)!=1)return 2;
 md_ui_capture.pending=1;md_ui_capture.requested=333;return 0;
}
static void md_ui_emit(const struct md_wait_state*w,unsigned found,uint64_t ns){if(w->native==1169 && found && ns==333)++ui_emissions;}

int main(void){unsigned tcount=170,k,burst=0,tlist[170];for(k=0;k<tcount;k++)tlist[k]=k+1;
 struct madeira_loader_observation r={sizeof(r),1,1,3,769,0,769,1,0x1234};md_loader_record(r,10,5,104,0x100000+169*4096,100,1169);
 r.kind=2;r.tid=770;r.owner_tid=769;r.waiter_tid=770;md_loader_record(r,10,5,104,0x100000+170*4096,200,1170);
#ifdef NO_OWNER_LIFETIME
 md_loader_states[0].native=0;
#endif
#if defined(UI_MAIN) || defined(PRE_FRAME)
 memset(md_loader_states,0,sizeof(md_loader_states));memset(md_loader_waits,0,sizeof(md_loader_waits));
 md_ui_capture.wait=(struct md_wait_state){.owner=10,.lease=5,.pid=104,.tid=769,.native=1169};md_ui_capture.pending=1;md_ui_capture.requested=333;
 struct madeira_loader_wait_observation uirow={.size=96,.version=1,.event=2,.tid=769,.width=2,.abi=32,.flags=3};
 md_wait_record(uirow,10,5,104,0x100000+169*4096,1169,0x7200000000ull,332);
 md_wait_snapshot(10,5,769,&md_ui_capture.wait);
#ifdef PRE_FRAME
 md_ui_capture.pending=0;md_ui_armed=1;
#endif
#ifdef UI_LIFETIME_CHANGED
 md_ui_capture.wait.native=7777;
#endif
#endif
'''+selection+r'''
#if defined(UI_LIFETIME_CHANGED)
 if(selected_n>24 || ui_emissions!=0 || selected[0]!=169)return 3;
 puts("PASS stale UI native lifetime refuses targeted attribution; no owner guessed from a reused TEB");
#elif defined(UI_MAIN) || defined(PRE_FRAME)
 if(selected_n>24 || selected[0]!=168 || ui_emissions!=1)return 3;
 puts("PASS UI main selected by matching native lifetime and lease without loader ownership; same 64 capture ceiling");
#elif defined(NO_OWNER_LIFETIME)
 if(selected_n>24 || selected[0]!=169)return 3;
#else
 if(selected_n>24 || selected[0]!=168 || selected[1]!=169)return 3;
#endif
 int installer=0;for(unsigned q=0;q<selected_n;q++)if(selected[q]==167)installer=1;
 if(!installer)return 4;
#ifdef NO_OWNER_LIFETIME
 puts("PASS unavailable owner lifetime is not identified as the current lock owner; verified waiter remains first");
#else
 puts("PASS actual sampler selection: late loader owner/waiter first, late installer retained; old first-64 enumeration excludes all three; no suspension performed");
#endif
 return 0;}
'''
 (d/'select.c').write_text(code)
 for flags in [[],['-DNO_OWNER_LIFETIME'],['-DUI_MAIN'],['-DUI_MAIN','-DUI_LIFETIME_CHANGED'],['-DPRE_FRAME']]:
  subprocess.run([os.environ.get('CC','cc'),'-std=gnu11',*flags,'-I'+str(ROOT/'build/ntdll-unix'),str(d/'select.c'),'-o',str(d/'select')],check=True);subprocess.run([str(d/'select')],check=True)
assert 'printed<64' in server and 'k<1024' in server and 'selected_n<8' in server and 'newest_id[16]' in server
assert 'waits[j].native==identity.thread_id' in server and 'phases[j].native==identity.thread_id' in server
assert 'if (burst && !running && !is_game) continue;' in server
print('PASS same sampler ceiling/cadence, native identity and lease checks; no additional suspension loop')
# A file-byte metadata fixture proves the new private initialized capability
# gate accepts its value and refuses the old alias-only baseline.
import ast,struct,runpy
fixture_source=(ROOT/'tests/host/check-fex-subfloor-package.py').read_text()
node=next(x for x in ast.parse(fixture_source).body if isinstance(x,ast.FunctionDef) and x.name=='fex_fixture')
body=ast.get_source_segment(fixture_source,node)
ns={'struct':struct};exec(body,ns);old,_=ns['fex_fixture']()
gate=runpy.run_path(str(ROOT/'tools/check-loader-cleanup-package.py'))['check']
try:gate(bytes(old))
except AssertionError:pass
else:raise AssertionError('old packaged ABI accepted')
ns={'struct':struct};exec(body.replace('MadeiraFEXAliasABIV1','MadeiraLoaderCleanupABIV1').replace('0x4d414c0102a00020','0x4d4c430100000001'),ns)
new,layout=ns['fex_fixture']();gate(bytes(new),require_address=False)
new[layout['raw'](0x2020)]^=1
try:gate(bytes(new))
except AssertionError:pass
else:raise AssertionError('wrong loader ABI accepted')
print('PASS actual initialized DATA export package gate: new capability required, old/wrong bytes rejected; no code execution')

with tempfile.TemporaryDirectory(prefix='prerequisite-normal-') as temp:
 d=Path(temp);obj=d/'obj';obj.mkdir();staged_file=obj/'file_ios.c'
 staged_file.write_text((ROOT/'wine/dlls/ntdll/unix/file.c').read_text())
 subprocess.run(['python3',str(ROOT/'tools/build/stage-prerequisite-source.py'),str(staged_file)],check=True)
 include=next(line for line in staged_file.read_text().splitlines() if line.startswith('#include "') and line.endswith('prerequisite_source.h"'))
 assert Path(include.split('"')[1]).is_file() and Path(include.split('"')[1]).is_absolute()
 c=obj/'source.c';c.write_text(r'''#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#include <time.h>
struct {void *UniqueProcess,*UniqueThread;} cid={(void*)104,(void*)800};
struct fake_teb {void *Peb;typeof(cid) ClientId;} t={(void*)0x10000,{(void*)104,(void*)800}};
#define NtCurrentTeb() (&t)
static unsigned long long ios_thread_process_try_observation_lease(void *p,unsigned pid){return p && pid ? 5 : 0;}
#include "prerequisite_source.h"
int main(){FILE *f=tmpfile();if(!f)return 1;fputs("ordinary log data",f);fflush(f);
 const unsigned char old[]="11/29/26 08:29:40: old installer outcome";
 ios_prerequisite_source(fileno(f),"/private/USER_SECRET/dxinstall.log",old,sizeof(old)-1,17);
 const unsigned char secret[]="XX/YY/ZZ AA:BB:CC";
 ios_prerequisite_source(fileno(f),"/private/USER_SECRET/dxerror.log",secret,sizeof(secret)-1,17);
 fclose(f);return 0;}'''.replace('#include "prerequisite_source.h"',include))
 subprocess.run([os.environ.get('CC','cc'),'-std=gnu11',str(c),'-o',str(d/'source')],check=True)
 result=subprocess.run([str(d/'source')],capture_output=True,text=True,check=True).stderr
 assert 'embedded=11/29/26T08:29:40' in result and 'embedded=unknown' in result and 'USER_SECRET' not in result
 assert result.count('outcome=unverified')==2 and result.count('byte-range=unknown')==2 and 'ino=' in result
 print('PASS prerequisite file identity/write-size/embedded-old-time metadata; no pathname disclosure or invented current-attempt outcome')
