/* Headroom and owner adapters only. The actual native CPU/GPU receipt,
 * admission, rollback and retirement producers are compiled unchanged. Real
 * Darwin measurements in the OTHER translation unit retain real Mach APIs. */
#include <stdint.h>
#include <string.h>
#include <assert.h>
#define mach_task_self fixture_budget_task
#define task_info fixture_budget_task_info
#define os_proc_available_memory fixture_budget_available
#define sysctlbyname fixture_budget_sysctl
#include "winemetal.h"
#ifdef FROZEN
#include "cs2-private-native-fa0e5181.h"
#else
#include "memory_pressure_native.h"
#endif
extern "C" {
extern uint64_t native_available, native_floor, query_calls;
extern int budget_valid;
static uint64_t fixture_anchor_settled;
// The two task samples can straddle a charge change. Replay their actual
// sum when available rather than rounding a recorded decision to 6 GiB.
static uint64_t fixture_task_limit = UINT64_C(6144) << 20;
static uint64_t fixture_settled(void) {
#ifdef FROZEN
 return 0;
#else
 const uint64_t logical=madeira_private_commit_reserved(),future=madeira_private_commit_unmaterialized();
 assert(future<=logical);return logical-future;
#endif
}
/* Models task charge, not a second admission controller. Native admission drains
 * completed materialization credit BEFORE querying this OS adapter. Nominal
 * headroom includes the settled charge at the last explicit input change; any
 * newly materialized receipt reduces it, and actual retirement refunds it.
 * Ready credit not yet drained remains future debt and conservatively covers
 * that same amount until the next native query drains and resamples it. */
uint64_t fixture_modeled_available(void) {
 const uint64_t now=fixture_settled(),anchor=fixture_anchor_settled,limit=fixture_task_limit;
 if(now>=anchor)return native_available>now-anchor?native_available-(now-anchor):0;
 const uint64_t refund=anchor-now;return refund>limit || native_available>limit-refund?limit:native_available+refund;
}
void fixture_set_available(uint64_t available) {
 uint64_t ignored=0,floor=0;assert(madeira_private_commit_budget(&ignored,&floor));
 fixture_anchor_settled=fixture_settled();native_available=available;
}
uint64_t fixture_future_debt(void) {
#ifdef FROZEN
 return 0;
#else
 return madeira_private_commit_unmaterialized();
#endif
}
uintptr_t fixture_owner(void);uint64_t fixture_lease(void);
void *ios_jit_current_peb(void){return(void*)fixture_owner();}
unsigned long long ios_thread_process_snapshot(void *owner,unsigned *threads,int *exiting,int *reclaimed){
 *threads=1;*exiting=*reclaimed=0;return owner==(void*)fixture_owner()?fixture_lease():0;
}
unsigned long long ios_thread_process_quiescent_lease(void*){return 0;}
int mach_task_self(void){return 1;}
int task_info(int,int,task_info_t out,mach_msg_type_number_t *count){
 __atomic_add_fetch(&query_calls,1,__ATOMIC_RELAXED);
 ((task_vm_info_data_t*)out)->phys_footprint=fixture_task_limit-fixture_modeled_available();*count=TASK_VM_INFO_COUNT;
 return budget_valid?KERN_SUCCESS:1;
}
size_t os_proc_available_memory(void){return fixture_modeled_available();}
int sysctlbyname(const char*,void *p,size_t *size,void*,size_t){*(uint64_t*)p=UINT64_C(7672)<<20;*size=sizeof(uint64_t);return 0;}
void madeira_native_memory_relief_request(uint64_t,uint64_t){}
// The read-only Wine observer is a separate native producer in the app.
// Its metadata hint is irrelevant to this owned budget/mapping fixture.
void madeira_pressure_boundary_request(void*,unsigned long long,uint64_t,uint64_t,uint64_t,uint64_t){}
uint64_t madeira_growth_event_retain(uint64_t,void*,unsigned long long){return 0;}
int madeira_growth_event_value(uint64_t,uint64_t*){return 0;}
void madeira_growth_event_release(uint64_t){}
uint64_t fixture_private_debt(void){
#ifdef FROZEN
 return 0;
#else
 return madeira_private_commit_reserved();
#endif
}
uint64_t fixture_graphics_acquire(uint64_t bytes){struct madeira_ctl_args a={41,0,bytes,0,{0}};md_resource_growth_acquire(&a);return a.ptr;}
void fixture_graphics_release(uint64_t token){struct madeira_ctl_args a={42,0,token,0,{0}};md_resource_growth_release(&a);}
}
