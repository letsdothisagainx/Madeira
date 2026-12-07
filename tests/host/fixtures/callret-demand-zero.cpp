#include <algorithm>
#include <array>
#include <atomic>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <sys/mman.h>
#include <sys/resource.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/task_info.h>
#endif
#define FEX_IOS_HOST 1
using UINT_PTR=uintptr_t; using NTSTATUS=int; using SIZE_T=size_t;using ULONG=unsigned;using BYTE=unsigned char;
constexpr unsigned MEM_RESERVE=0x2000,MEM_COMMIT=0x1000,MEM_RELEASE=0x8000,MEM_DECOMMIT=0x4000,MEM_TOP_DOWN=0x100000;
constexpr unsigned PAGE_NOACCESS=1,PAGE_READWRITE=4;
constexpr unsigned VPROT_COMMITTED=1,VPROT_WRITE=2,VPROT_EXEC=4,VPROT_WRITECOPY=8,VPROT_GUARD=16,VPROT_WRITEWATCH=32;
constexpr unsigned SEC_FILE=64,SEC_IMAGE=128,SEC_RESERVE=256,VPROT_SYSTEM=512,VPROT_PLACEHOLDER=1024,VPROT_FREE_PLACEHOLDER=2048,VPROT_ARM64EC=4096;
constexpr int IOS_SW_PROT=1,IOS_SW_VIEW=2,IOS_SW_FEXJIT=3,IOS_SW_BAND=4,IOS_SW_SMALL=5,IOS_SW_CHURN=6,IOS_SW_BACKED=0,IOS_SW_RECOMMIT=7;
constexpr int STATUS_SUCCESS=0; constexpr size_t Body=0x800000,GuestPage=4096,HostPage=16384,Span=Body+HostPage,Alignment=65536;
static size_t host_page_mask=HostPage-1,page_size=GuestPage,granularity_mask=Alignment-1;static unsigned long scrub_calls=0,release_calls=0,backing_calls=0,protection_calls=0;
static bool occupied=false,reserve_unavailable=false,commit_unavailable=false;
static uintptr_t slot;static void* sandbox;static size_t sandbox_size;static std::array<unsigned,Span/GuestPage> meta;
extern "C" {uintptr_t ios_fex_band_base=0,ios_fex_band_end=0;}
static uintptr_t ios_fex_arena_base_unix,ios_fex_arena_end_unix,ios_jit_rx_base_global,ios_jit_rw_base_global;static size_t ios_jit_pool_size_global;
static int ios_swap_broad=0,ios_swap_wide=1,ios_swap_fd=1;static size_t ios_swap_min=262144;
static bool ios_native_high_jit_intersects(void*,size_t){return false;}static bool ios_jit_low_overlaps(uintptr_t,size_t){return false;}
static void ios_pool_va_warn(const char*,void*,size_t){}static void ios_jit_range_tripwire(const char*,void*,size_t,int,void*){}
#define ERR(...) ((void)0)
struct reserved_area{void* base;size_t size;bool fex_only=true,thin_only=false;};static reserved_area arena;
#define LIST_FOR_EACH_ENTRY(a,l,t,e) for(a=&arena;a;a=nullptr)
#define LIST_FOR_EACH_ENTRY_REV(a,l,t,e) LIST_FOR_EACH_ENTRY(a,l,t,e)
#define max(a,b) std::max(a,b)
#define ROUND_SIZE(z,x,m) (((uintptr_t)(x)+(m))&~uintptr_t(m))
#define ROUND_ADDR(x,m) ((void*)(uintptr_t(x)&~uintptr_t(m)))
static void* find_reserved_free_area_outside_preloader(void* lo,void* hi,size_t n,int,size_t mask){
 if(occupied||reserve_unavailable)return nullptr;uintptr_t p=(uintptr_t(lo)+mask)&~mask;
 return p<=uintptr_t(hi)&&n<=uintptr_t(hi)-p?(void*)p:nullptr;}
struct file_view{void* base;size_t size;unsigned protect;};static file_view view;
static bool is_view_valloc(file_view*){return true;}static bool ios_swap_churny(size_t){return false;}static unsigned ios_swap_churn_skips;
struct ios_swap_fresh_plan{};
static int ios_swap_fresh_plan(file_view*,void*,size_t,unsigned,struct ios_swap_fresh_plan*){return 0;}
static void ios_swap_fresh_apply(file_view*,unsigned,struct ios_swap_fresh_plan*,int){assert(false);}
static void ios_swap_note(int,size_t){}static void ios_swap_init(){}
static unsigned get_page_vprot(const void* p){return meta.at((uintptr_t(p)-slot)/GuestPage);}
static int get_vprot_flags(unsigned p,unsigned* v,int){if(p!=PAGE_READWRITE)return -1;*v=VPROT_WRITE;return 0;}
static int set_protection(file_view* v,void* base,size_t size,unsigned p){
 assert(v==&view&&p==PAGE_READWRITE&&uintptr_t(base)==slot+GuestPage&&size==Body);
 ++protection_calls;if(commit_unavailable)return -1;
 uintptr_t lo=uintptr_t(base)&~(HostPage-1),hi=(uintptr_t(base)+size+HostPage-1)&~(HostPage-1);
 if(mprotect((void*)lo,hi-lo,PROT_READ|PROT_WRITE))return -1;
 for(size_t i=0;i<size;i+=GuestPage)meta.at((uintptr_t(base)+i-slot)/GuestPage)=VPROT_COMMITTED|VPROT_WRITE;
 return 0;}
static int ios_swap_why(const void*,size_t,unsigned,file_view*);
static void ios_swap_commit(void* p,size_t n,unsigned vp,file_view* v,int){assert(ios_swap_why(p,n,vp,v)==IOS_SW_FEXJIT);++backing_calls;}
constexpr int IOS_SWAP_FRESH_SUBCOMMIT=1;
#define IOS_FRESH_ADD(a,b) ((void)0)
/* PRODUCTION_VM_HELPERS */
#undef max
struct MEM_ADDRESS_REQUIREMENTS{void* LowestStartingAddress;void* HighestEndingAddress;};struct MEM_EXTENDED_PARAMETER{unsigned Type;void* Pointer;};constexpr unsigned MemExtendedParameterAddressRequirements=1;
static void* VirtualAlloc2(void*,void* base,size_t size,unsigned type,unsigned protect,MEM_EXTENDED_PARAMETER* param,unsigned count){
 assert(!base&&type==MEM_RESERVE&&protect==PAGE_NOACCESS&&count==1&&param->Type==MemExtendedParameterAddressRequirements);
 auto* req=(MEM_ADDRESS_REQUIREMENTS*)param->Pointer;assert(uintptr_t(req->LowestStartingAddress)==slot&&uintptr_t(req->HighestEndingAddress)==slot+Span);
 size_t rounded=(size+HostPage-1)&~(HostPage-1);assert(rounded==Span);
 auto p=map_reserved_area_inner((void*)slot,(void*)(slot+Span),rounded,0,PROT_NONE,Alignment-1,1);
 if(p){occupied=true;view={p,rounded,0};meta.fill(0);}return p;}
static volatile unsigned native_probe_sink;
static void* VirtualAlloc(void* p,size_t n,unsigned type,unsigned protect){
 assert(type==MEM_COMMIT);if(!occupied||ios_commit_existing_view(&view,p,n,protect))return nullptr;
 // Existing Wine post-commit observer reads 64 bytes. Include its page cost
 // equally in both variants; full zero verification still occurs afterward.
 unsigned char snap[64];
#ifdef __APPLE__
 mach_vm_size_t got=0;assert(mach_vm_read_overwrite(mach_task_self(),(mach_vm_address_t)p,64,(mach_vm_address_t)snap,&got)==KERN_SUCCESS&&got==64);
#else
 std::memcpy(snap,p,64);
#endif
 unsigned aggregate=0;for(unsigned char c:snap)aggregate|=c;native_probe_sink=aggregate;
 return p;}

static bool VirtualFree(void* p,size_t n,unsigned type){
 assert(occupied);
 if(type==MEM_RELEASE){assert(uintptr_t(p)==slot&&n==0);assert(anon_mmap_fixed((void*)slot,Span,PROT_NONE,0)==(void*)slot);occupied=false;release_calls++;meta.fill(0);return true;}
 assert(type==MEM_DECOMMIT&&uintptr_t(p)==slot+GuestPage&&n==Body);
 // Only complete owned host pages are replaced; partial edge guest bytes are zeroed, as Wine decommit does.
 uintptr_t lo=(uintptr_t(p)+HostPage-1)&~(HostPage-1),hi=(uintptr_t(p)+n)&~(HostPage-1);
 std::memset(p,0,lo-uintptr_t(p));std::memset((void*)hi,0,uintptr_t(p)+n-hi);
 assert(anon_mmap_fixed((void*)lo,hi-lo,PROT_NONE,0)==(void*)lo);meta.fill(0);return true;}
struct MEMORY_BASIC_INFORMATION{unsigned Protect;};static size_t VirtualQuery(void*,MEMORY_BASIC_INFORMATION* p,size_t n){p->Protect=PAGE_READWRITE;return n;}
namespace LogMan::Msg{template<class...T>void EFmt(const char*,T...){ }template<class...T>void DFmt(const char*,T...){ }}
namespace FEXCore {namespace X86State {constexpr size_t REG_RSP=4;} namespace Utils{constexpr size_t FEX_PAGE_SIZE=GuestPage;}namespace Core{
struct CPUState{uint64_t rip=0,gregs[32]{},callret_sp=0,callret_sp_base=0,flags=0;};struct Frame{CPUState State;};using CpuStateFrame=Frame;
struct InternalThreadState{static constexpr size_t CALLRET_STACK_SIZE=Body,CALLRET_DEFAULT_OFFSET=0x400000;void* CallRetStackBase=nullptr;Frame* CurrentFrame;};
}namespace Allocator{
enum class THPControl{Disable};static void VirtualName(const char*,const void*,size_t){}static void VirtualTHPControl(const void*,size_t,THPControl){}
/* PRODUCTION_ZERO_SCRUB */
/* PRODUCTION_DONT_NEED */
}}
#include "CALLRET_HEADER"
namespace FEXCore::Core {
/* PRODUCTION_RESET */
}
static void setup(){assert(getenv("MADEIRA_FEX_FAIL_CALLRET")==nullptr);
 sandbox_size=Span+2*HostPage+Alignment;sandbox=mmap(nullptr,sandbox_size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);assert(sandbox!=MAP_FAILED);
 slot=(uintptr_t(sandbox)+HostPage+Alignment-1)&~(Alignment-1);assert(slot+Span+HostPage<=uintptr_t(sandbox)+sandbox_size);
 std::memset((void*)(slot-HostPage),0x36,HostPage);std::memset((void*)(slot+Span),0x63,HostPage);
 ios_fex_band_base=ios_fex_arena_base_unix=slot;ios_fex_band_end=ios_fex_arena_end_unix=slot+Span;arena={(void*)slot,Span};}
static void neighbors(){for(size_t i=0;i<HostPage;i++){assert(((unsigned char*)(slot-HostPage))[i]==0x36);assert(((unsigned char*)(slot+Span))[i]==0x63);}}
static void zeros(void* p){auto q=(volatile uint64_t*)p;for(size_t i=0;i<Body/8;i++)assert(q[i]==0);}
struct Sample{uint64_t footprint=0,resident=0,internal=0,compressed=0,faults=0,pageins=0;};
static Sample sample(){Sample s;struct rusage ru{};getrusage(RUSAGE_SELF,&ru);s.faults=ru.ru_minflt+ru.ru_majflt;
#ifdef __APPLE__
 task_vm_info_data_t vm{};mach_msg_type_number_t n=TASK_VM_INFO_COUNT;assert(task_info(mach_task_self(),TASK_VM_INFO,(task_info_t)&vm,&n)==KERN_SUCCESS);
 s.footprint=vm.phys_footprint;s.resident=vm.resident_size;s.internal=vm.internal;s.compressed=vm.compressed;
 task_events_info_data_t ev{};n=TASK_EVENTS_INFO_COUNT;assert(task_info(mach_task_self(),TASK_EVENTS_INFO,(task_info_t)&ev,&n)==KERN_SUCCESS);s.faults=ev.faults;s.pageins=ev.pageins;
#endif
 return s;}
static size_t residency(){std::array<unsigned char,Span/4096+2> vec{};
 #ifdef __APPLE__
 assert(mincore((void*)slot,Span,(char*)vec.data())==0);
#else
 assert(mincore((void*)slot,Span,vec.data())==0);
#endif
size_t n=0;for(size_t i=0;i<Span/size_t(getpagesize());i++)if(vec[i]&1)n++;return n*getpagesize();}
int main(int argc,char** argv){assert(argc>=2);bool baseline=strcmp(argv[1],"baseline")==0;setup();FEXCore::Core::Frame f;FEXCore::Core::InternalThreadState t;t.CurrentFrame=&f;
 if(argc>2){reserve_unavailable=true;assert(!FEX::Windows::CallRetStack::InitializeThread(&t)&&!occupied&&release_calls==0);reserve_unavailable=false;
 commit_unavailable=true;assert(!FEX::Windows::CallRetStack::InitializeThread(&t)&&!occupied&&release_calls==1&&!t.CallRetStackBase);commit_unavailable=false;
 for(int i=0;i<6;i++){
 assert(FEX::Windows::CallRetStack::InitializeThread(&t));assert(uintptr_t(t.CallRetStackBase)==slot+GuestPage);
 auto info=FEX::Windows::CallRetStack::GetInfoThread(&t);assert(info.AllocationBase==slot&&info.AllocationEnd==slot+GuestPage+Body+GuestPage&&info.DefaultLocation==slot+GuestPage+0x400000);
 assert(f.State.callret_sp==info.DefaultLocation&&f.State.callret_sp_base==slot+GuestPage);assert(!meta[0]&&!meta[1+Body/GuestPage]);zeros(t.CallRetStackBase);neighbors();
 std::memset(t.CallRetStackBase,0xa5,Body);FEXCore::Core::ResetCallRetStack(&t,"owned-fixture");zeros(t.CallRetStackBase);neighbors();
 std::memset(t.CallRetStackBase,0x5a,Body);FEX::Windows::CallRetStack::DestroyThread(&t);assert(!occupied);neighbors();
 }assert(scrub_calls==(baseline?6:0));assert(protection_calls==13&&backing_calls==12);
 puts("PASS owned production initializer/map/commit: failure cleanup, geometry/state, guest guards, poisoned same-address freshness, full-body reset, neighbors, repeated teardown; initialization independent of elision");
 }else{
 // Warm allocation/formatting/measurement overhead before either measured interval.
 assert(FEX::Windows::CallRetStack::InitializeThread(&t));FEX::Windows::CallRetStack::DestroyThread(&t);(void)sample();(void)residency();
 Sample before=sample();auto a=std::chrono::steady_clock::now();assert(FEX::Windows::CallRetStack::InitializeThread(&t));auto b=std::chrono::steady_clock::now();Sample after=sample();size_t resident=residency();
 printf("{\"variant\":\"%s\",\"platform\":\"%s\",\"bodyBytes\":%zu,\"hostPageBytes\":%d,\"deltaFootprint\":%lld,\"deltaResident\":%lld,\"deltaInternal\":%lld,\"deltaCompressed\":%lld,\"deltaFaults\":%lld,\"deltaPageins\":%lld,\"mappedResidentBytesBeforeVerification\":%zu,\"initNS\":%lld}\n",argv[1],
#ifdef __APPLE__
 "Darwin-arm64",
#else
 "Linux-not-Darwin-physical-evidence",
#endif
 Body,getpagesize(),(long long)(after.footprint-before.footprint),(long long)(after.resident-before.resident),(long long)(after.internal-before.internal),(long long)(after.compressed-before.compressed),(long long)(after.faults-before.faults),(long long)(after.pageins-before.pageins),resident,(long long)std::chrono::duration_cast<std::chrono::nanoseconds>(b-a).count());
 // Content verification is deliberately AFTER all memory/fault observations.
 zeros(t.CallRetStackBase);neighbors();FEX::Windows::CallRetStack::DestroyThread(&t);
 }assert(!munmap(sandbox,sandbox_size));return 0;}
