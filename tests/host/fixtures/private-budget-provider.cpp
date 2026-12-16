/* Headroom and owner adapters only. The actual native CPU/GPU receipt,
 * admission, rollback and retirement producers are compiled unchanged. Real
 * Darwin measurements in the OTHER translation unit retain real Mach APIs. */
#include <stdint.h>
#include <string.h>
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
uintptr_t fixture_owner(void);uint64_t fixture_lease(void);
void *ios_jit_current_peb(void){return(void*)fixture_owner();}
unsigned long long ios_thread_process_snapshot(void *owner,unsigned *threads,int *exiting,int *reclaimed){
 *threads=1;*exiting=*reclaimed=0;return owner==(void*)fixture_owner()?fixture_lease():0;
}
unsigned long long ios_thread_process_quiescent_lease(void*){return 0;}
int mach_task_self(void){return 1;}
int task_info(int,int,task_info_t out,mach_msg_type_number_t *count){
 __atomic_add_fetch(&query_calls,1,__ATOMIC_RELAXED);
 ((task_vm_info_data_t*)out)->phys_footprint=(UINT64_C(6144)<<20)-native_available;*count=TASK_VM_INFO_COUNT;
 return budget_valid?KERN_SUCCESS:1;
}
size_t os_proc_available_memory(void){return native_available;}
int sysctlbyname(const char*,void *p,size_t *size,void*,size_t){*(uint64_t*)p=UINT64_C(7672)<<20;*size=sizeof(uint64_t);return 0;}
void madeira_native_memory_relief_request(uint64_t,uint64_t){}
uint64_t madeira_growth_event_retain(uint64_t,void*,unsigned long long){return 0;}
int madeira_growth_event_value(uint64_t,uint64_t*){return 0;}
void madeira_growth_event_release(uint64_t){}
uint64_t fixture_private_debt(void){
#ifdef FROZEN
 return 0;
#else
 return md_private_commit_debt();
#endif
}
uint64_t fixture_graphics_acquire(uint64_t bytes){struct madeira_ctl_args a={41,0,bytes,0,{0}};md_resource_growth_acquire(&a);return a.ptr;}
void fixture_graphics_release(uint64_t token){struct madeira_ctl_args a={42,0,token,0,{0}};md_resource_growth_release(&a);}
}
