/* Owned metadata adapters, never real protected/fixed VM operations. */

#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
typedef uintptr_t ULONG_PTR;
typedef unsigned ULONG;
typedef int BOOL, NTSTATUS;
typedef struct { int unused; } PEB;
typedef unsigned int thread_t, mach_port_t, mach_msg_type_number_t;
typedef uint64_t mach_vm_address_t, mach_vm_size_t;
typedef int kern_return_t, task_t;
typedef int *task_info_t, *thread_info_t;
typedef void *vm_region_info_t;
typedef struct { int protection, max_protection, shared; } vm_region_basic_info_data_64_t;
typedef struct { unsigned long long max_address; } task_vm_info_data_t;
struct thread_basic_info { int words[10]; };
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define min(a,b) ((a) < (b) ? (a) : (b))
#define CONTAINING_RECORD(p,t,f) ((t *)((uintptr_t)(p) - offsetof(t,f)))
#define STATUS_SUCCESS 0
#define STATUS_NO_MEMORY ((NTSTATUS)0xc0000017)
#define PtrToUlong(p) ((ULONG)(ULONG_PTR)(p))
#define KERN_SUCCESS 0
#define KERN_INVALID_ADDRESS 1
#define KERN_INVALID_ARGUMENT 4
#define KERN_FAILURE 5
#define KERN_TERMINATED 37
#define MACH_SEND_INVALID_DEST 0x10000003
#define THREAD_BASIC_INFO 3
#define THREAD_BASIC_INFO_COUNT 10
#define TASK_VM_INFO 22
#define TASK_VM_INFO_COUNT 1
#define VM_REGION_BASIC_INFO_64 9
#define VM_REGION_BASIC_INFO_COUNT_64 1
#define VM_PROT_NONE 0
#define MACH_PORT_NULL 0
#define IOS_WOW_WINDOW_SIZE ((ULONG_PTR)1 << 32)
#define IOS_CAGE_BASE 0x7200000000ULL
#define IOS_CAGE_REAL_SIZE 0x1ffff0000ULL
#define ERR(...) ((void)0)
static void note(int fd, const char *format, ...)
{ (void)format; assert(fd == 2); }
#define dprintf note
static const ULONG_PTR host_page_size = 0x4000;
static ULONG_PTR ios_usable_va_floor = 0x7038000000ULL, ios_furniture_ceiling = 0x73ffff0000ULL;
static void *user_space_limit = (void *)0x7fffffff0000ULL;
static int ios_cage_holdback_live, ios_cage_window_tail_live;
unsigned long long ios_layerkit_lo, ios_layerkit_hi;
static _Thread_local void *current_peb;
static void *ios_jit_current_peb(void) { return current_peb; }
static time_t now = 100;
static time_t test_time(time_t *out) { if (out) *out = now; return now; }
static int test_nanosleep(const struct timespec *delay, struct timespec *remaining)
{ (void)remaining; assert(delay->tv_sec <= 3); now += delay->tv_sec; return 0; }
#define time test_time
#define nanosleep test_nanosleep

/* Kernel VM answers: non-overlapping intervals. All fixed reservations are
 * no-clobber; only production teardown may atomically replace window pages. */
enum region_owner { SYSTEM, POOL_RX, POOL_RW, FEX, FOREIGN, WINDOW };
struct region { ULONG_PTR lo, hi; int prot; enum region_owner owner; };
static struct region map[512];
static unsigned region_count, fresh_maps, replacements, unmaps, reserved_areas;
static ULONG_PTR map_end, map_floor = 0x100000000;
static unsigned vm_issue_object, vm_query_ports, vm_released_ports, vm_query_calls;
enum vm_fault { VM_OK, VM_QUERY_ERROR, VM_ZERO_SIZE, VM_OVERFLOW, VM_NONPROGRESS };
static enum vm_fault vm_fault;
static void add_region(ULONG_PTR lo, ULONG_PTR hi, int prot, enum region_owner owner)
{
    assert(lo < hi && hi <= map_end && region_count < ARRAY_SIZE(map));
    unsigned at = 0;
    while (at < region_count && map[at].lo < lo) at++;
    if (at) assert(map[at - 1].hi <= lo);
    if (at < region_count) assert(hi <= map[at].lo);
    memmove(&map[at + 1], &map[at], (region_count - at) * sizeof(map[0]));
    map[at] = (struct region){lo, hi, prot, owner}; region_count++;
}
static int overlaps(ULONG_PTR lo, ULONG_PTR hi)
{
    for (unsigned i = 0; i < region_count; i++) if (map[i].lo < hi && lo < map[i].hi) return 1;
    return 0;
}
static task_t mach_task_self(void) { return 1; }
static char *ios_query_map_floor(void) { return (char *)map_floor; }
static kern_return_t mach_port_deallocate(task_t task, mach_port_t object)
{ assert(task == 1 && object == 42); vm_released_ports++; return KERN_SUCCESS; }
static kern_return_t task_info(task_t task, int flavor, task_info_t raw, mach_msg_type_number_t *count)
{
    (void)task; (void)count; assert(flavor == TASK_VM_INFO);
    ((task_vm_info_data_t *)raw)->max_address = map_end; return KERN_SUCCESS;
}
static kern_return_t mach_vm_region(task_t task, mach_vm_address_t *addr, mach_vm_size_t *size,
                                    int flavor, vm_region_info_t raw, mach_msg_type_number_t *count, mach_port_t *object)
{
    (void)task; (void)count; assert(flavor == VM_REGION_BASIC_INFO_64); *object = MACH_PORT_NULL; vm_query_calls++;
    if (vm_fault == VM_QUERY_ERROR) return KERN_FAILURE;
    if (vm_fault == VM_ZERO_SIZE) { *size = 0; return KERN_SUCCESS; }
    if (vm_fault == VM_OVERFLOW) { *addr = ~(ULONG_PTR)0 - 0x3fff; *size = 0x8000; return KERN_SUCCESS; }
    if (vm_fault == VM_NONPROGRESS) { *addr = 0x100000000; *size = host_page_size; return KERN_SUCCESS; }
    for (unsigned i = 0; i < region_count; i++) if (map[i].hi > *addr)
    {
        *addr = map[i].lo; *size = map[i].hi - map[i].lo;
        *(vm_region_basic_info_data_64_t *)raw = (vm_region_basic_info_data_64_t){map[i].prot, 7, 0};
        if (vm_issue_object) { *object = 42; vm_query_ports++; }
        return KERN_SUCCESS;
    }
    return KERN_INVALID_ADDRESS;
}
static void *anon_mmap_tryfixed(void *address, size_t size, int prot, int flags)
{
    ULONG_PTR lo = (ULONG_PTR)address;
    assert(prot == PROT_NONE && flags == MAP_NORESERVE);
    if (!size || lo >= map_end || size > map_end - lo || overlaps(lo, lo + size))
    { errno = EEXIST; return MAP_FAILED; }
    add_region(lo, lo + size, prot, WINDOW); fresh_maps++; return address;
}
static void *anon_mmap_fixed(void *address, size_t size, int prot, int flags)
{
    ULONG_PTR lo = (ULONG_PTR)address, hi = lo + size;
    assert(size == IOS_WOW_WINDOW_SIZE && prot == PROT_NONE && flags == MAP_NORESERVE);
    struct region previous[512]; unsigned count = region_count;
    memcpy(previous, map, sizeof previous); region_count = 0;
    for (unsigned i = 0; i < count; i++)
    {
        struct region r = previous[i];
        if (r.lo >= hi || r.hi <= lo) { add_region(r.lo, r.hi, r.prot, r.owner); continue; }
        assert(r.owner == WINDOW);  /* cannot replace FEX, pool aliases or furniture */
        if (r.lo < lo) add_region(r.lo, lo, r.prot, r.owner);
        if (r.hi > hi) add_region(hi, r.hi, r.prot, r.owner);
    }
    add_region(lo, hi, prot, WINDOW); replacements++; return address;
}
static int test_munmap(void *address, size_t size)
{
    assert(size == host_page_size); /* guest-window teardown must never open a hole */
    for (unsigned i = 0; i < region_count; i++) if (map[i].lo == (ULONG_PTR)address && map[i].hi == (ULONG_PTR)address + size)
    {
        assert(map[i].owner == WINDOW);
        memmove(&map[i], &map[i + 1], (--region_count - i) * sizeof(map[0])); unmaps++; return 0;
    }
    assert(!"released a mapping the reservation attempt does not own"); return -1;
}
#define munmap test_munmap
static void mmap_add_reserved_area(void *base, size_t size)
{ assert(base && size); reserved_areas++; }
static void ios_va_describe_range(void *base, ULONG_PTR size, char *text, size_t capacity)
{ (void)base; (void)size; snprintf(text, capacity, "synthetic kernel map"); }

/* Mach thread existence is the only supplied thread-liveness fact. Production
 * registry probes distinguish exited ports from unknown/error answers. */
static unsigned char port_state[64]; /* 1 live, 2 exited, 3 unexpected query error */
static kern_return_t thread_info(thread_t port, int flavor, thread_info_t raw, mach_msg_type_number_t *count)
{
    (void)raw; (void)count; assert(port < ARRAY_SIZE(port_state) && flavor == THREAD_BASIC_INFO);
    if (port_state[port] == 1) return KERN_SUCCESS;
    if (port_state[port] == 3) return KERN_FAILURE;
    return MACH_SEND_INVALID_DEST;
}

/* === WINDOW VM ADAPTERS === */

/* FEX reservations are real Wine tree entries. Their payload and owner state
 * cannot make an existing VAD available. No views belong to guest windows in
 * this focused fixture; their deletion is covered by the arena fixture. */
#undef RB_ENTRY_VALUE
#define RB_ENTRY_VALUE(p,t,f) ((t *)((uintptr_t)(p) - offsetof(t,f)))
struct ntdll_thread_data { struct list entry; };
typedef struct { struct ntdll_thread_data GdiTebBatch; } TEB;
struct file_view { void *base; size_t size; struct wine_rb_entry entry; };
static struct list teb_list = LIST_INIT(teb_list);
static struct wine_rb_tree views_tree;
static struct file_view fex_views[16];
static unsigned fex_view_count;
ULONG_PTR ios_fex_arena_base_unix, ios_fex_arena_end_unix;
static pthread_mutex_t virtual_mutex = PTHREAD_MUTEX_INITIALIZER;
static PEB *peb, *wow_peb;
static ULONG_PTR user_space_wow_limit;
static int ios_wow_laa_synth;
static unsigned d3d_drops, jit_drops, registry_drops, ident_drops, fd_drops, vprot_drops;
static void *last_dead_owner;
static void server_enter_uninterrupted_section(pthread_mutex_t *lock, sigset_t *set)
{ (void)set; pthread_mutex_lock(lock); }
static void server_leave_uninterrupted_section(pthread_mutex_t *lock, sigset_t *set)
{ (void)set; pthread_mutex_unlock(lock); }
static void delete_view(struct file_view *view) { (void)view; assert(!"fixture has no Wine views"); }
static int alloc_pages_vprot(void *base, size_t size) { assert(base && size); return 1; }
static void set_page_vprot(void *base, size_t size, int prot)
{ assert(base && size == IOS_WOW_WINDOW_SIZE && !prot); vprot_drops++; }
static void d3d9_native_window_teardown(unsigned long base) { assert(base); d3d_drops++; }
void ios_jit_reclaim_process(void *owner) { assert(owner); last_dead_owner = owner; jit_drops++; }
static void ios_jit_purge_window(ULONG_PTR base, size_t size) { assert(base && size); registry_drops++; }
void ios_proc_ident_release(void *owner) { assert(owner == last_dead_owner); ident_drops++; }
void ios_fd_cache_release(void *owner) { assert(owner == last_dead_owner); fd_drops++; }
