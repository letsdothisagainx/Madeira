#!/usr/bin/env python3
"""Actual common child prefix, window claim/teardown and native retirement.
Kernel/clock/VM inputs are owned metadata. No real fixed mapping, protected
access, guest payload read, fault injection, or captured-code execution.
"""
from pathlib import Path
import ast, os, re, subprocess, tempfile
R=Path(__file__).resolve().parents[2]
v=(R/'build/ntdll-unix/virtual_ios.c').read_text();l=(R/'build/ntdll-unix/loader_ios.c').read_text()
t=(R/'build/ntdll-unix/thread_ios.c').read_text();s=(R/'build/ntdll-unix/signal_arm64_ios.c').read_text()
def body(source, signature):
 start=source.index(signature)
 while source.index(';',start)<source.index('{',start):start=source.index(signature,start+len(signature))
 opening=source.index('{',start);depth=0
 for m in re.finditer(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[{}]',source[opening:],re.S):
  if m.group()=='{':depth+=1
  elif m.group()=='}':
   depth-=1
   if not depth:return source[start:opening+m.end()]+'\n'
 raise AssertionError(signature)
# Owned metadata adapters only; production decisions/functions are extracted below.
prelude,vm=(R/'tests/host/fixtures/wow-common-kernel.c').read_text().split('/* === WINDOW VM ADAPTERS === */',1)
prelude=prelude.replace('unsigned long long max_address;', 'unsigned long long max_address, phys_footprint;')
prelude=prelude.replace('#define TASK_VM_INFO_COUNT 1','#define TASK_VM_INFO_COUNT 1\n#define TASK_VM_INFO_REV1_COUNT 1')
prelude=prelude.replace('->max_address = map_end; return KERN_SUCCESS;', '->max_address = map_end; ((task_vm_info_data_t *)raw)->phys_footprint=512ull<<20; return KERN_SUCCESS;')
prelude=prelude.replace('now += delay->tv_sec;', 'now += delay->tv_sec;') # Legacy wall clock is not the grace clock.
# Record current-thread lock ownership without self-trylock assumptions.
prelude += r'''
static _Thread_local pthread_mutex_t *held_locks[32];static _Thread_local unsigned held_count;
static int tracked_lock(pthread_mutex_t *p){int r=pthread_mutex_lock(p);if(!r){assert(held_count<32);held_locks[held_count++]=p;}return r;}
static int tracked_trylock(pthread_mutex_t *p){int r=pthread_mutex_trylock(p);if(!r){assert(held_count<32);held_locks[held_count++]=p;}return r;}
static int tracked_unlock(pthread_mutex_t *p){unsigned i;for(i=0;i<held_count&&held_locks[i]!=p;i++);assert(i<held_count);held_locks[i]=held_locks[--held_count];return pthread_mutex_unlock(p);}
#define pthread_mutex_lock tracked_lock
#define pthread_mutex_trylock tracked_trylock
#define pthread_mutex_unlock tracked_unlock
static uint64_t ns=100000000000ull, slept;static int clock_available=1, replacement_refused, vprot_available=1;
static void (*wait_hook)(void);static int fixture_sleep(const struct timespec *,struct timespec *);
static int fixture_clock(clockid_t c,struct timespec *out){(void)c;if(!clock_available)return -1;out->tv_sec=ns/1000000000ull;out->tv_nsec=ns%1000000000ull;return 0;}
#undef nanosleep
#define nanosleep fixture_sleep
#define clock_gettime fixture_clock
static int fixture_usleep(unsigned n){(void)n;return 0;}
#define usleep fixture_usleep
static _Thread_local unsigned self_port=1;static unsigned release_refs[64],port_drops,metadata_detaches;
static unsigned mach_thread_self(void){++release_refs[self_port];return self_port;}
static int metadata_detach(pthread_t p){(void)p;++metadata_detaches;return 0;}
#define pthread_detach metadata_detach
static size_t os_proc_available_memory(void){return 400u<<20;}
'''
# Existing mock deallocation is for region-query rights; our release rights are
# tracked separately and retain all unrelated signal-registry references.
prelude=prelude.replace('static kern_return_t mach_port_deallocate(', 'static kern_return_t region_port_deallocate(')
# Locate that function's call sites without rewriting its declaration.
prelude += r'''
static kern_return_t mach_port_deallocate(task_t task,mach_port_t object){
 if(object<64 && release_refs[object]){--release_refs[object];++port_drops;return KERN_SUCCESS;}
 return region_port_deallocate(task,object);
}
'''
# Predicate adapters use the real lock-free registry and Mach-death policy.
registry=s[s.index('#define IOS_MAX_WINE_THREADS'):s.index('/* Exact-match registry probes',s.index('#define IOS_MAX_WINE_THREADS'))]
registry=registry.replace('#include \"fault_retry_episode.h\"', '#include \"'+str(R / 'build/ntdll-unix/fault_retry_episode.h')+'\"')
registry+=''.join(body(s,x) for x in ['int ios_thread_registry_count(void)','int ios_thread_registry_purge_range(', 'static int ios_thread_port_gone(', 'int ios_thread_mach_port_is_dead(', 'int ios_thread_registry_range_busy('])
groups=body(t,'struct ios_thread_group\n{')+';\n'+r'''
static struct ios_thread_group ios_thread_groups[64];
static pthread_mutex_t ios_thread_group_mutex=PTHREAD_MUTEX_INITIALIZER,ios_thread_reapers[64];
static pthread_once_t ios_thread_reapers_once=PTHREAD_ONCE_INIT;
'''+body(t,'static void ios_thread_reapers_init(')+body(t,'unsigned long long ios_thread_process_quiescent_lease(')+body(t,'unsigned long long ios_thread_process_snapshot(')+body(t,'int ios_thread_process_window_retirement(')
vm=vm.replace('static void delete_view(struct file_view *view) { (void)view; assert(!"fixture has no Wine views"); }','static unsigned deleted_views;\nstatic void delete_view(struct file_view *view) { ++deleted_views;wine_rb_remove(&views_tree,&view->entry); }')
vm=vm.replace('return 1; }\nstatic void set_page_vprot', 'return vprot_available; }\nstatic void set_page_vprot')
# Controlled error return is metadata; no host VM syscall is made.
prelude=prelude.replace('static void *anon_mmap_fixed(', 'static void *map_fixed_adapter(')
vm += r'''
static void *anon_mmap_fixed(void *start,size_t size,int prot,int flags){
 if(replacement_refused){errno=ENOMEM;return MAP_FAILED;}
 return map_fixed_adapter(start,size,prot,flags);
}
'''
a=v.index('/* ==== WoW64 guest windows: registry and placement ==== */');b=v.index('/* ==== end of WoW64 guest windows ==== */',a);windows=v[a:b]
x=windows.index('/***********************************************************************\n *           ios_laa_forced');y=windows.index('/* Clamp [*start, *end) off the reserved slot [wb, we).',x);windows=windows[:x]+windows[y:]
x=windows.index('void ios_wow_gl_attach_trace(');windows=windows[:x]+windows[windows.index('\n}\n',x)+3:]
windows=windows.replace(body(v,'void __attribute__((weak)) d3d9_native_window_teardown('),'')
boot=l[l.index('static pthread_mutex_t ios_child_boot_mutex'):l.index('DECLSPEC_EXPORT void wine_ios_child_main(')]
child=body(l,'DECLSPEC_EXPORT void wine_ios_child_main(');child=child[:child.index('    /* Allocate a SEPARATE PEB')]+'''    ios_child_boot_unlock();
}
#undef CHILD_STAGE
#undef CHILD_BOOT_FAIL
'''
base=r'''
#define DECLSPEC_EXPORT
#define STDERR_FILENO 2
typedef unsigned short WORD;static _Thread_local const char *ios_child_boot_stage;
static _Thread_local WORD ios_child_main_machine;static WORD current_machine;
static struct {WORD Machine;} main_image_info;
static int is_arm64ec(void){return 0;}static int is_machine_64bit(WORD m){return m!=0x14c;}
static unsigned teb_calls;static int teb_failure;static TEB dummy_teb;
static NTSTATUS virtual_alloc_teb(TEB **out){++teb_calls;*out=&dummy_teb;return teb_failure?STATUS_NO_MEMORY:0;}
'''
end=r'''
static int fixture_sleep(const struct timespec *delay,struct timespec *rest){
 (void)rest;for(unsigned i=0;i<held_count;i++)assert(held_locks[i]==&ios_child_boot_mutex);
 uint64_t n=(uint64_t)delay->tv_sec*1000000000ull+delay->tv_nsec;assert(n<=3000000000ull);
 if(wait_hook){void(*hook)(void)=wait_hook;wait_hook=NULL;hook();}
 ns+=n;slept+=n;return 0;
}
static int compare_view(const void *key,const struct wine_rb_entry *entry){
 uintptr_t a=(uintptr_t)key,b=(uintptr_t)WINE_RB_ENTRY_VALUE(entry,struct file_view,entry)->base;return(a>b)-(a<b);
}
static void *release_helper(void *opaque){
 struct ios_wow_window *w=opaque;self_port=1+(unsigned)(w-ios_wow_windows);current_peb=w->peb;
 if(w->peb)ios_wow_window_release(w->peb);
 else{w->owner=pthread_self();ios_wow_boot_slot=w;ios_wow_boot_generation=w->generation;ios_wow_window_release_current();}
 return NULL;
}
static ULONG_PTR fixture_dead_base=0x7800000000ull;
static void setup(int bootstrap){
 assert(!held_count);ns=100000000000ull;slept=0;clock_available=1;replacement_refused=0;vprot_available=1;wait_hook=NULL;
 memset(ios_wow_windows,0,sizeof(ios_wow_windows));ios_wow_window_count=2;
 memset(ios_wow_placeholders,0,sizeof(ios_wow_placeholders));ios_wow_placeholder_count=2;
 memset(ios_thread_groups,0,sizeof(ios_thread_groups));memset(ios_thread_registry,0,sizeof(ios_thread_registry));
 memset(port_state,0,sizeof(port_state));memset(release_refs,0,sizeof(release_refs));ios_thread_count=2;port_drops=0;metadata_detaches=0;
 region_count=fresh_maps=replacements=unmaps=reserved_areas=0;deleted_views=d3d_drops=jit_drops=registry_drops=ident_drops=fd_drops=vprot_drops=0;
 ios_main_image_steam=1;map_end=0x8000000000ull;map_floor=0x100000000ull;wine_rb_init(&views_tree,compare_view);list_init(&teb_list);
 const ULONG_PTR dead=fixture_dead_base,live=0x7200000000ull; /* recorded tuple: fixture data only */
 ios_wow_windows[0]=(struct ios_wow_window){.base=dead,.peb=bootstrap?NULL:(void*)(dead+0x310000),.generation=++ios_wow_next_generation,.guard_owned=1};
 ios_wow_windows[1]=(struct ios_wow_window){.base=live,.peb=(void*)(live+0x310000),.generation=++ios_wow_next_generation,.guard_owned=1};
 ios_wow_placeholders[0]=(struct ios_wow_placeholder){.base=dead,.guard_owned=1,.adopted=1};
 ios_wow_placeholders[1]=(struct ios_wow_placeholder){.base=live,.guard_owned=1,.adopted=1};
 add_region(dead,dead+IOS_WOW_WINDOW_SIZE+host_page_size,PROT_NONE,WINDOW);
 add_region(live,live+IOS_WOW_WINDOW_SIZE+host_page_size,PROT_NONE,WINDOW);
 if(!bootstrap)ios_thread_groups[0]=(struct ios_thread_group){.owner=ios_wow_windows[0].peb,.lease=24,.exiting=1,.reclaimed=1};
 ios_thread_groups[1]=(struct ios_thread_group){.owner=ios_wow_windows[1].peb,.lease=7,.count=1};
 ios_thread_registry[0]=(struct ios_thread_entry){1,dead+0x300000,NULL};port_state[1]=1;
 ios_thread_registry[1]=(struct ios_thread_entry){2,live+0x300000,NULL};port_state[2]=1;
 ios_session_peb=(void*)0x100000000ull;peb=bootstrap?ios_session_peb:ios_wow_windows[0].peb;wow_peb=ios_wow_windows[0].peb;user_space_wow_limit=0xffffffff;
 static struct file_view retained;retained=(struct file_view){.base=(void*)(dead+0x7aef8000),.size=0x85c000};
 assert(!wine_rb_put(&views_tree,retained.base,&retained.entry));
 pthread_t worker;assert(!pthread_create(&worker,NULL,release_helper,&ios_wow_windows[0]));assert(!pthread_join(worker,NULL));port_state[1]=2;
 assert(ios_wow_windows[0].dead==1 && release_refs[1]==1);
 ns+=1200000000ull; /* observed 1.2s release-to-CS2 gap */
}
static void *launch(void *machine){self_port=63;ios_child_main_machine=(WORD)(uintptr_t)machine;char *argv[]={"wine","fixture.exe",NULL};wine_ios_child_main(2,argv,-1);return NULL;}
static void child(WORD machine){pthread_t p;assert(!pthread_create(&p,NULL,launch,(void*)(uintptr_t)machine));assert(!pthread_join(p,NULL));}
static void survived(void){assert(ios_wow_windows[1].peb==(void*)0x7200310000ull && !ios_wow_windows[1].dead && port_state[2]==1);assert(!unmaps);}
static void competed(void){child(0x8664);pthread_mutex_lock(&ios_wow_mutex);unsigned g=0;assert(!ios_wow_window_try(0x7800000000ull,&g));pthread_mutex_unlock(&ios_wow_mutex);}
static void lost_gate(void){ios_child_boot_unlock();}
static void reused(void){ios_wow_windows[0].generation++;ios_wow_windows[0].peb=(void*)0x7800990000ull;ios_wow_windows[0].dead=0;}
int main(int argc,char **argv){
 setvbuf(stdout,NULL,_IONBF,0);pthread_once(&ios_thread_reapers_once,ios_thread_reapers_init);assert(argc==2);
 if(!strcmp(argv[1],"disabled")){setenv("MADEIRA_CHILD_BOOT_SERIAL","0",1);setup(0);child(0x8664);assert(!replacements&&!slept&&ios_wow_windows[0].dead==1);survived();puts("PASS disabled boot gate: no cleanup or false completion");return 0;}
 setup(0);
 if(!strcmp(argv[1],"baseline")){child(0x8664);assert(!replacements&&!slept&&ios_wow_windows[0].dead==1);puts("BASELINE actual child prefix: 64-bit launch leaves retired prerequisite window and view retained");return 0;}
 child(0x8664);assert(replacements==1&&deleted_views==1&&slept==1800000000ull&&!ios_wow_windows[0].base);
 assert(!ios_thread_groups[0].owner&&!ios_thread_registry[0].teb&&port_drops==1&&ident_drops==1&&fd_drops==1&&registry_drops==1);
 assert(peb==ios_session_peb&&!wow_peb&&user_space_wow_limit==0xffffffff);survived();
 unsigned done=replacements;child(0x8664);assert(replacements==done&&port_drops==1);
 puts("PASS real 64-bit child prefix -> monotonic remaining grace -> native/Mach/reaper guards -> actual window teardown; retained reservation, guard and live Steam remain intact");
 fixture_dead_base=0x400000000ull;setup(0);unsigned old_generation=ios_wow_windows[0].generation;child(0x14c);
 assert(replacements==1&&ios_wow_windows[0].base==fixture_dead_base&&ios_wow_windows[0].generation!=old_generation&&!ios_wow_windows[0].dead);survived();fixture_dead_base=0x7800000000ull;
 setup(0);ios_thread_groups[0].prev_pthread=pthread_self();ios_thread_groups[0].prev_joinable=0;child(0x8664);assert(replacements==1&&!metadata_detaches);
 setup(0);ios_thread_groups[0].prev_pthread=pthread_self();ios_thread_groups[0].prev_joinable=1;child(0x8664);assert(replacements==1&&metadata_detaches==1);child(0x8664);assert(metadata_detaches==1);
 setup(0);wait_hook=lost_gate;child(0x8664);assert(!replacements&&ios_wow_windows[0].dead==1);child(0x8664);assert(replacements==1);
 setup(0);ios_thread_groups[0].count=1;child(0x8664);assert(!replacements&&ios_wow_windows[0].dead==1);ios_thread_groups[0].count=0;child(0x8664);assert(replacements==1);
 setup(0);ns=100100000000ull;
 ios_wow_windows[2]=(struct ios_wow_window){.base=0x7300000000ull,.peb=(void*)0x7300310000ull,.generation=++ios_wow_next_generation,.guard_owned=1};ios_wow_window_count=3;
 ios_wow_placeholders[2]=(struct ios_wow_placeholder){.base=0x7300000000ull,.guard_owned=1,.adopted=1};ios_wow_placeholder_count=3;
 add_region(0x7300000000ull+host_page_size,0x7400000000ull+host_page_size,PROT_NONE,WINDOW);
 ios_thread_groups[2]=(struct ios_thread_group){.owner=(void*)0x7300310000ull,.lease=21,.exiting=1,.reclaimed=1};
 ios_thread_registry[2]=(struct ios_thread_entry){3,0x7300300000ull,NULL};ios_thread_count=3;port_state[3]=1;
 pthread_t second;assert(!pthread_create(&second,NULL,release_helper,&ios_wow_windows[2]));assert(!pthread_join(second,NULL));port_state[3]=2;ns=101200000000ull;
 child(0x8664);assert(replacements==2&&slept==1900000000ull&&port_drops==2&&!ios_wow_windows[2].base);survived();
 puts("PASS two recorded window tuples share one remaining-grace wait; 32-bit adoption, detached/joinable handoffs, lost gate and native-count guard preserve their contracts");
 setup(0);port_state[1]=1;child(0x8664);assert(!replacements&&ios_wow_windows[0].dead==1);port_state[1]=3;child(0x8664);assert(!replacements);port_state[1]=2;child(0x8664);assert(replacements==1);survived();
 setup(0);pthread_mutex_lock(&ios_thread_reapers[0]);child(0x8664);assert(!replacements&&ios_wow_windows[0].dead==1);pthread_mutex_unlock(&ios_thread_reapers[0]);child(0x8664);assert(replacements==1);
 setup(0);ios_thread_groups[0].lease++;child(0x8664);assert(!replacements&&ios_thread_groups[0].owner&&ios_wow_windows[0].dead==1);
 setup(0);wait_hook=reused;child(0x8664);assert(!replacements&&ios_wow_windows[0].peb==(void*)0x7800990000ull&&!ios_wow_windows[0].dead);
 setup(0);pthread_mutex_lock(&ios_child_boot_mutex);child(0x8664);assert(!replacements&&!slept&&ios_wow_windows[0].dead==1);pthread_mutex_unlock(&ios_child_boot_mutex);child(0x8664);assert(replacements==1);
 setup(0);wait_hook=competed;child(0x8664);assert(replacements==1&&port_drops==1);survived();
 setup(0);vprot_available=0;child(0x8664);assert(!replacements&&!deleted_views&&ios_wow_windows[0].dead==1&&ios_thread_groups[0].owner);vprot_available=1;child(0x8664);assert(replacements==1);
 setup(0);replacement_refused=1;child(0x8664);assert(!replacements&&ios_wow_windows[0].dead==1&&ios_thread_groups[0].owner&&peb==ios_session_peb&&!wow_peb);replacement_refused=0;child(0x8664);assert(replacements==1&&!ios_thread_groups[0].owner&&deleted_views==1&&port_drops==1);
 setup(1);child(0x8664);assert(replacements==1&&port_drops==1);
 setup(0);teb_failure=1;child(0x8664);assert(replacements==1&&!ios_wow_windows[0].base);teb_failure=0;child(0x8664);assert(replacements==1);
 setup(0);clock_available=0;child(0x8664);assert(!replacements&&ios_wow_windows[0].dead==1);clock_available=1;child(0x8664);assert(replacements==1);
 puts("PASS surviving/unknown Mach thread, pending reaper, stale lease/generation, timeout deferral/retry, concurrent launch/adoption, partial mapping error/retry, bootstrap failure, idempotence and clock unavailable; metadata only, no physical-savings claim");
}
'''
# Build the literal adapters with real registry/group/VM cleanup functions.
source=prelude+registry+groups+f'\n#include "{R}/wine/include/wine/list.h"\n#include "{R}/wine/include/wine/rbtree.h"\n'+vm
source+=body(v,'static ULONG_PTR ios_fex_arena_free_va(void)')+windows+body(v,'static int ios_wow_window_teardown( ULONG_PTR base, void *dead_peb, unsigned guard_owned,')
source+=boot+base+child+end
# Fixed macro replacement uses the adapter declaration before any wrapper use.
source=source.replace('typedef struct { unsigned long long max_address; }','typedef struct { unsigned long long max_address, phys_footprint; }')
with tempfile.TemporaryDirectory(prefix='wow-common-child-') as tmp:
 for name,child_source,args in [('baseline',source.replace('    ios_wow_reclaim_dead_windows();','    /* tested 64-bit path had no common reaper */',1),['baseline']),('candidate',source,['normal','disabled'])]:
  c=Path(tmp)/(name+'.c');exe=Path(tmp)/name;c.write_text(child_source)
  subprocess.run([os.environ.get('CC','cc'),'-std=gnu11','-g','-O1','-Werror=implicit-function-declaration','-Wno-unused-function','-pthread','-fsanitize=address,undefined','-fno-sanitize-recover=all',str(c),'-o',str(exe)],check=True)
  for arg in args:subprocess.run([str(exe),arg],check=True,timeout=40,env=dict(os.environ,ASAN_OPTIONS='detect_leaks=0'))
