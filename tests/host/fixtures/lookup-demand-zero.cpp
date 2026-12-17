// Owned host adapters for the actual staged FEX class and Wine mapping extracts.
#include <algorithm>
#include <array>
#include <atomic>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <memory_resource>
#include <mutex>
#include <optional>
#include <ranges>
#include <set>
#include <shared_mutex>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <sys/mman.h>
#include <sys/resource.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach/mach.h>
#include <mach/task_info.h>
#endif
#define FEX_IOS_HOST 1
#define _WIN32 1
#ifndef FALSE
constexpr int FALSE=0,TRUE=1;
#endif
using UINT_PTR=uintptr_t;using ULONG_PTR=uintptr_t;using SIZE_T=size_t;using ULONG=unsigned;using DWORD=unsigned;using NTSTATUS=int;using BOOL=int;using HANDLE=void*;
constexpr unsigned MEM_RESERVE=0x2000,MEM_COMMIT=0x1000,MEM_RELEASE=0x8000,MEM_DECOMMIT=0x4000,MEM_TOP_DOWN=0x100000,MEM_RESET=0x80000,MEM_REPLACE_PLACEHOLDER=0x4000,MEM_WRITE_WATCH=0x200000,MEM_RESERVE_PLACEHOLDER=0x40000;
constexpr unsigned PAGE_READWRITE=4,PAGE_NOACCESS=1,PAGE_NOCACHE=512,PAGE_EXECUTE_READWRITE=64;
constexpr unsigned VPROT_COMMITTED=1,VPROT_WRITE=2,VPROT_EXEC=4,VPROT_WRITECOPY=8,VPROT_GUARD=16,VPROT_WRITEWATCH=32,SEC_FILE=64,SEC_IMAGE=128,SEC_RESERVE=256,VPROT_SYSTEM=512,VPROT_PLACEHOLDER=1024,VPROT_FREE_PLACEHOLDER=2048,VPROT_ARM64EC=4096,SEC_NOCACHE=8192;
constexpr int IOS_SW_PROT=1,IOS_SW_VIEW=2,IOS_SW_FEXJIT=3,IOS_SW_BAND=4,IOS_SW_SMALL=5,IOS_SW_CHURN=6,IOS_SW_BACKED=0;
constexpr int STATUS_SUCCESS=0,STATUS_NO_MEMORY=-1,STATUS_INVALID_PARAMETER=-2,STATUS_WORKING_SET_LIMIT_RANGE=-3,STATUS_INVALID_PAGE_PROTECTION=-4,STATUS_NOT_MAPPED_VIEW=-5,STATUS_ALREADY_COMMITTED=-6,STATUS_CONFLICTING_ADDRESSES=-7;
constexpr unsigned MEM_EXTENDED_PARAMETER_EC_CODE=1,MemExtendedParameterAddressRequirements=1,MemExtendedParameterAttributeFlags=2;
constexpr size_t Body=2*1024*1024,HostPage=16384,Alignment=65536,MaxBody=36*1024*1024;
static size_t host_page_mask=HostPage-1,page_mask=4095,page_size=4096,granularity_mask=Alignment-1;
static uintptr_t slot;static void* sandbox;static size_t sandbox_size;static bool occupied=false,reserve_unavailable=false,metadata_unavailable=false,sentinel_unavailable=false;
static unsigned scrub_calls=0,release_calls=0,backing_calls=0,map_calls=0,marks=0,unmarks=0;
extern "C" {uintptr_t ios_fex_band_base=0,ios_fex_band_end=0,ios_fex_jit_pool_rx=0,ios_fex_jit_pool_end=0;}
static uintptr_t ios_fex_arena_base_unix,ios_fex_arena_end_unix,ios_jit_rx_base_global,ios_jit_rw_base_global;static size_t ios_jit_pool_size_global;
static int ios_swap_broad=0,ios_swap_wide=1,ios_swap_fd=1;static size_t ios_swap_min=262144;
static bool ios_native_high_jit_intersects(void*,size_t){return false;}static bool ios_jit_low_overlaps(uintptr_t,size_t){return false;}
static void ios_pool_va_warn(const char*,void*,size_t){}static void ios_jit_range_tripwire(const char*,void*,size_t,int,void*){}
#define ERR(...) ((void)0)
#define WARN(...) ((void)0)
#define TRACE(...) ((void)0)
struct reserved_area{void* base;size_t size;bool fex_only=true,thin_only=false;};static reserved_area arena;
#define LIST_FOR_EACH_ENTRY(a,l,t,e) for(a=&arena;a;a=nullptr)
#define LIST_FOR_EACH_ENTRY_REV(a,l,t,e) LIST_FOR_EACH_ENTRY(a,l,t,e)
#define max(a,b) std::max(a,b)
#define ROUND_SIZE(z,x,m) (((uintptr_t)(x)+(m))&~uintptr_t(m))
#define ROUND_ADDR(x,m) ((void*)(uintptr_t(x)&~uintptr_t(m)))
static void* find_reserved_free_area_outside_preloader(void* lo,void* hi,size_t n,int,size_t mask){if(occupied||reserve_unavailable)return nullptr;uintptr_t p=(uintptr_t(lo)+mask)&~mask;return p<=uintptr_t(hi)&&n<=uintptr_t(hi)-p?(void*)p:nullptr;}
struct file_view{void* base;size_t size;unsigned protect;uint64_t ios_evidence_id{};};static file_view view;
static bool fex_arena_covers(void* a,void* b){return uintptr_t(a)>=slot&&uintptr_t(b)<=slot+MaxBody;}
static bool is_view_valloc(file_view*){return true;}static bool ios_swap_churny(size_t){return false;}static unsigned ios_swap_churn_skips;
static int get_unix_prot(unsigned p){return (p&VPROT_COMMITTED)?PROT_READ|PROT_WRITE:PROT_NONE;}
static void* map_reserved_area(void*,void*,size_t,int,int,size_t);
static int create_view(file_view** v,void* p,size_t n,unsigned vp){if(metadata_unavailable)return STATUS_NO_MEMORY;assert(!occupied);view={p,n,vp};*v=&view;occupied=true;return 0;}
static void ios_fex_tag_view(file_view*,uintptr_t,uintptr_t){}static void unmap_area(void* p,size_t n){assert(!occupied);assert(mmap(p,n,PROT_NONE,MAP_PRIVATE|MAP_ANON|MAP_FIXED,-1,0)==p);}
static void* working_set_limit=(void*)UINTPTR_MAX;static void* address_space_limit=(void*)UINTPTR_MAX;
static bool is_beyond_limit(void* p,size_t n,void* hi){return n>uintptr_t(hi)-uintptr_t(p);}
static int arm64ec_view=0,ios_alloc_ec_code=0;static std::mutex virtual_mutex;
using sigset_t_adapter=int;
static void server_enter_uninterrupted_section(std::mutex* m,sigset_t*){m->lock();}static void server_leave_uninterrupted_section(std::mutex* m,sigset_t*){m->unlock();}
static int get_vprot_flags(unsigned p,unsigned* out,int){if(p!=PAGE_READWRITE)return STATUS_INVALID_PARAMETER;*out=VPROT_WRITE;return 0;}
static int allocate_dos_memory(file_view**,unsigned){assert(false);return -1;}
#define FORCE_EXEC_AT(p) false
static void mprotect_range(void*,size_t,int,int){assert(false);}
static void ios_place_note_new(void*,size_t){}static void ios_swap_init(){}static bool ios_swap_whole_resv(file_view*,unsigned){return false;}
static int ios_swap_why(const void*,size_t,unsigned,file_view*);
static void ios_swap_commit(void* p,size_t n,unsigned vp,file_view* v,int){assert(ios_swap_why(p,n,vp,v)==IOS_SW_FEXJIT);++backing_calls;}
static void ios_swap_reserve(void*,size_t,unsigned,file_view*){assert(false);}
constexpr int IOS_SWAP_FRESH_VIEW=1;
struct Steer{uint64_t base,size;unsigned tid,freed;};static Steer ios_steer[1];static unsigned ios_steer_n=0;
struct TEB{struct{void* UniqueThread;}ClientId;};static TEB* NtCurrentTeb(){return nullptr;}
static uintptr_t ios_jit_anon_alias_lookup(uintptr_t){return 0;}
static unsigned get_page_vprot(const void*){return VPROT_COMMITTED|VPROT_WRITE;}
static file_view* find_view(void*,size_t){return nullptr;}
static int ios_private_recommit(file_view*,void*,size_t,unsigned){assert(false);return -1;}
static int ios_commit_existing_view(file_view*,void*,size_t,unsigned){assert(false);return -1;}
// This fixture exercises combined fresh FEX reserve/commit only. The complete
// production allocator also contains an unrelated CS2 MEM_RESET callback.
static void md_churn_zero_begin(uintptr_t,size_t,uint64_t){assert(false && "MEM_RESET outside lookup fixture route");}
struct FakeReq{void* base;size_t offset,size;};
#define SERVER_START_REQ(n) {FakeReq req_store;FakeReq* req=&req_store;
#define SERVER_END_REQ }
static void* wine_server_client_ptr(void* p){return p;}static void wine_server_call(FakeReq*){assert(false);}
static void ios_verify_commit_zero(void*,size_t,unsigned,int){assert(false);}static void commit_arm64ec_map(file_view*){assert(false);}static void set_arm64ec_range(void*,size_t){assert(false);}
#define VIRTUAL_DEBUG_DUMP_VIEW(v) ((void)0)
/* PRODUCTION_VM */
static void* map_reserved_area(void* lo,void* hi,size_t n,int top,int prot,size_t mask){++map_calls;return map_reserved_area_inner(lo,hi,n,top,prot,mask,fex_arena_covers(lo,hi));}
#undef max
struct MEM_ADDRESS_REQUIREMENTS{void* LowestStartingAddress;void* HighestEndingAddress;size_t Alignment;};
struct MEM_EXTENDED_PARAMETER{unsigned Type;union{void* Pointer;uint64_t ULong64;};};
static bool HasExtendedParameter(MEM_EXTENDED_PARAMETER* p,unsigned n,unsigned type){for(unsigned i=0;i<n;i++)if(p[i].Type==type)return true;return false;}
static MEM_ADDRESS_REQUIREMENTS MakeWOW64AddressReqs(){assert(false);return {};}
static void* NtCurrentProcess(){return nullptr;}static unsigned last_error;static void SetLastError(unsigned e){last_error=e;}static unsigned RtlNtStatusToDosError(int e){return unsigned(-e);}
static int NtAllocateVirtualMemoryEx(void*,void** base,size_t* n,unsigned type,unsigned prot,MEM_EXTENDED_PARAMETER* p,unsigned count){
 assert(!*base&&type==(MEM_RESERVE|MEM_COMMIT)&&prot==PAGE_READWRITE&&count==1&&p->Type==MemExtendedParameterAddressRequirements);
 auto* req=(MEM_ADDRESS_REQUIREMENTS*)p->Pointer;assert(uintptr_t(req->LowestStartingAddress)==slot&&uintptr_t(req->HighestEndingAddress)==slot+MaxBody-1);
 if(sentinel_unavailable){*base=(void*)UINTPTR_MAX;return 0;}
 return allocate_virtual_memory(base,n,type,prot,uintptr_t(req->LowestStartingAddress),uintptr_t(req->HighestEndingAddress),req->Alignment,0);}
#define DLLEXPORT_FUNC(ret,name,args) ret name args
/* PRODUCTION_WINDOWS_ALLOC */
static bool VirtualFree(void* p,size_t n,unsigned type){assert(occupied&&p==view.base&&n==0&&type==MEM_RELEASE);assert(anon_mmap_fixed(p,ROUND_SIZE(0,view.size,host_page_mask),PROT_NONE,0)==p);occupied=false;++release_calls;return true;}
namespace LogMan::Msg{template<class...T>void EFmt(const char*,T...){ }}
namespace FEXCore::Allocator{
/* PRODUCTION_ALLOCATOR */
enum class THPControl{Disable};static void VirtualName(const char*,const void*,size_t){}static void VirtualTHPControl(const void*,size_t,THPControl){}
static void VirtualFree(void* p,size_t){::VirtualFree(p,0,MEM_RELEASE);}
static void VirtualDontNeed(void* p,size_t n,bool){assert(occupied&&uintptr_t(p)>=slot&&n<=view.size-(uintptr_t(p)-slot));assert(!(uintptr_t(p)&host_page_mask)&&!(n&host_page_mask));assert(anon_mmap_fixed(p,n,PROT_READ|PROT_WRITE,0)==p);}
/* PRODUCTION_ZERO_SCRUB */
}
static bool cfg_l2_disabled=true,cfg_dynamic=true;static double cfg_increase=1e30,cfg_decrease=-1e30;
#define DYNAMICL1CACHEINCREASECOUNTHEURISTIC cfg_increase
#define DYNAMICL1CACHEDECREASECOUNTHEURISTIC cfg_decrease
#define DYNAMICL1CACHE cfg_dynamic
#define DISABLEL2CACHE cfg_l2_disabled
#define FEX_CONFIG_OPT(name,key) struct{decltype(key) operator()() const{return key;}}name
#define FEXCORE_PROFILE_INSTANT_INCREMENT(...) ((void)0)
#define LOGMAN_THROW_A_FMT(cond,...) assert(cond)
namespace ankerl::unordered_dense{template<class K,class V,class H,class E,class A>using segmented_map=std::unordered_map<K,V,H,E>;}
namespace fextl{template<class T>using FEXAlloc=std::allocator<T>;
template<class K,class V>using map=std::map<K,V>;template<class K,class V>using robin_map=std::unordered_map<K,V>;template<class T>using vector=std::vector<T>;template<class T>using robin_set=std::unordered_set<T>;template<class T>using set=std::set<T>;template<class T>using unique_ptr=std::unique_ptr<T>;
using std::make_unique;namespace pmr{struct named_monotonic_page_buffer_resource:std::pmr::monotonic_buffer_resource{named_monotonic_page_buffer_resource(const char*){}};}}
namespace FEXCore{
constexpr unsigned ilog2(size_t n){unsigned r=0;while(n>>=1)++r;return r;}
namespace Utils{constexpr size_t FEX_PAGE_SIZE=4096;namespace WritePriorityMutex{using Mutex=std::shared_mutex;}}
namespace SHMStats{template<class T>struct AccumulationBlock{AccumulationBlock(T*){}};}
namespace CPU{struct CodeBuffer{};}
namespace Context{struct ExitFunctionLinkData{};using BlockDelinkerFunc=std::function<void(ExitFunctionLinkData*)>;struct Handler{void MarkOvercommitRange(uintptr_t,size_t){++marks;}void UnmarkOvercommitRange(uintptr_t,size_t){++unmarks;}};struct ContextImpl{struct{size_t VirtualMemSize=4096*64;}Config;Handler* SyscallHandler;};}
namespace Core{struct Stats{uint64_t AccumulatedCacheReadLockTime=0,AccumulatedCacheWriteLockTime=0;};struct Frame{struct{uintptr_t L1Mask=0;}State;};struct InternalThreadState{Stats* ThreadStats=nullptr;Frame* CurrentFrame;};}
}
// Expose heuristic counters to the fixture; no production fields/layout change.
#define private public
/* PRODUCTION_LOOKUP */
#undef private
static void setup(){sandbox_size=MaxBody+2*HostPage+Alignment;sandbox=mmap(nullptr,sandbox_size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);assert(sandbox!=MAP_FAILED);slot=(uintptr_t(sandbox)+HostPage+Alignment-1)&~(Alignment-1);assert(slot+MaxBody+HostPage<=uintptr_t(sandbox)+sandbox_size);std::memset((void*)(slot-HostPage),0x36,HostPage);std::memset((void*)(slot+MaxBody),0x63,HostPage);ios_fex_band_base=ios_fex_arena_base_unix=slot;ios_fex_band_end=slot+MaxBody-1;ios_fex_arena_end_unix=slot+MaxBody;arena={(void*)slot,MaxBody};}
static void neighbors(){for(size_t i=0;i<HostPage;i++){assert(((unsigned char*)(slot-HostPage))[i]==0x36);assert(((unsigned char*)(slot+MaxBody))[i]==0x63);}}
static void zeros(void* p,size_t n){auto q=(volatile uint64_t*)p;for(size_t i=0;i<n/8;i++)assert(q[i]==0);}
struct Sample{uint64_t footprint=0,resident=0,internal=0,compressed=0,faults=0,pageins=0;};
static Sample sample(){Sample s;struct rusage ru{};getrusage(RUSAGE_SELF,&ru);s.faults=ru.ru_minflt+ru.ru_majflt;
#ifdef __APPLE__
 task_vm_info_data_t vm{};mach_msg_type_number_t n=TASK_VM_INFO_COUNT;assert(task_info(mach_task_self(),TASK_VM_INFO,(task_info_t)&vm,&n)==KERN_SUCCESS);s.footprint=vm.phys_footprint;s.resident=vm.resident_size;s.internal=vm.internal;s.compressed=vm.compressed;task_events_info_data_t ev{};n=TASK_EVENTS_INFO_COUNT;assert(task_info(mach_task_self(),TASK_EVENTS_INFO,(task_info_t)&ev,&n)==KERN_SUCCESS);s.faults=ev.faults;s.pageins=ev.pageins;
#endif
 return s;}
static size_t residency(size_t n){std::array<unsigned char,MaxBody/4096+2> vec{};
#ifdef __APPLE__
 assert(mincore((void*)slot,n,(char*)vec.data())==0);
#else
 assert(mincore((void*)slot,n,vec.data())==0);
#endif
 size_t count=0;for(size_t i=0;i<n/size_t(getpagesize());i++)if(vec[i]&1)++count;return count*getpagesize();}
int main(int argc,char** argv){assert(argc>=2);bool baseline=!strcmp(argv[1],"baseline");setup();FEXCore::Context::Handler handler;FEXCore::Context::ContextImpl ctx;ctx.SyscallHandler=&handler;
 if(argc>2){
 for(auto* failure:{&reserve_unavailable,&metadata_unavailable,&sentinel_unavailable}){*failure=true;unsigned released=release_calls;{FEXCore::LookupCache cache(&ctx);assert(cache.GetL1Pointer()==0);}assert(!occupied&&release_calls==released);*failure=false;}
 for(int pass=0;pass<4;pass++){
  unsigned before=scrub_calls;FEXCore::GuestToHostMap shared;{
   FEXCore::LookupCache cache(&ctx);cache.Shared=&shared;assert(cache.GetL1Pointer()==slot&&cache.AllocationSize==Body&&!cache.GetPagePointer());assert(scrub_calls-before==(baseline?1:0));zeros((void*)slot,Body);neighbors();
   FEXCore::Core::Frame frame;FEXCore::Core::InternalThreadState thread;thread.CurrentFrame=&frame;
   constexpr uint64_t address=0x123450;assert(cache.FindBlock(&thread,address)==0);
   cache.AddBlockMapping(&thread,address,{address},(void*)0x12345678);assert(cache.FindBlock(&thread,address)==0x12345678);assert(cache.InvalidateCacheRange(address,1));{auto lk=shared.AcquireWriteLock();assert(shared.Erase(address,lk));}assert(cache.FindBlock(&thread,address)==0);
   cfg_increase=0;cache.L2L3CacheHits=255;cache.LastPeriod={};cache.UpdateDynamicL1Stats(&thread);assert(cache.CurrentL1Entries==16384);assert(frame.State.L1Mask==cache.GetScaledL1PointerMask());
   cfg_increase=1e30;cfg_decrease=1e30;cache.L2L3CacheHits=255;cache.LastPeriod={};cache.UpdateDynamicL1Stats(&thread);assert(cache.CurrentL1Entries==8192);cfg_decrease=-1e30;
   std::memset((void*)slot,0xa5,Body);{auto lk=shared.AcquireWriteLock();cache.ClearCache(lk);}zeros((void*)slot,Body);assert(cache.FindBlock(&thread,address)==0);std::memset((void*)slot,0x5a,Body);
  }assert(!occupied);neighbors();
 }
 cfg_l2_disabled=false;{unsigned n=scrub_calls;FEXCore::LookupCache cache(&ctx);assert(cache.GetPagePointer()==slot&&cache.GetL1Pointer()>slot&&scrub_calls==n+2);zeros((void*)cache.GetL1Pointer(),Body);}cfg_l2_disabled=true;
 cfg_dynamic=false;{FEXCore::LookupCache cache(&ctx);assert(cache.GetScaledL1PointerMask()==(128*1024-1)*16);}cfg_dynamic=true;
 assert(!occupied&&marks==unmarks&&backing_calls==6&&release_calls==6);neighbors();puts("PASS actual staged lookup: combined fresh commit, no-reuse adoption, failures/rollback, geometry/masks, poisoned same-VA zeros, neighbors, miss/insert/hit/invalidate, growth/shrink, clear, full-L2 scrubs, destruction");
 }else{
 {FEXCore::LookupCache warm(&ctx);}(void)sample();(void)residency(Body);
 // Warm the actual task-query, timer and residency adapters before measuring.
 auto a=std::chrono::steady_clock::now();(void)a;Sample before=sample();a=std::chrono::steady_clock::now();auto* cache=new FEXCore::LookupCache(&ctx);auto b=std::chrono::steady_clock::now();Sample after=sample();size_t resident=residency(Body);
 printf("{\"variant\":\"%s\",\"hostPageBytes\":%d,\"bodyBytes\":%zu,\"deltaFootprint\":%lld,\"deltaResident\":%lld,\"deltaInternal\":%lld,\"deltaCompressed\":%lld,\"deltaFaults\":%lld,\"deltaPageins\":%lld,\"mappedResidentBytesBeforeVerification\":%zu,\"initNS\":%lld}\n",argv[1],getpagesize(),Body,(long long)(after.footprint-before.footprint),(long long)(after.resident-before.resident),(long long)(after.internal-before.internal),(long long)(after.compressed-before.compressed),(long long)(after.faults-before.faults),(long long)(after.pageins-before.pageins),resident,(long long)std::chrono::duration_cast<std::chrono::nanoseconds>(b-a).count());
 assert(cache->GetL1Pointer()==slot);zeros((void*)slot,Body);neighbors();delete cache;
 }assert(!occupied);assert(!munmap(sandbox,sandbox_size));}
