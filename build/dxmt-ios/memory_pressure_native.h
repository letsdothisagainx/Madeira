#ifndef MADEIRA_MEMORY_PRESSURE_NATIVE_H
#define MADEIRA_MEMORY_PRESSURE_NATIVE_H

#include <errno.h>
#include <stdint.h>
#include <mach/mach.h>
#include <os/proc.h>
#include <pthread.h>
#include <string.h>
#include <sys/sysctl.h>
#include <time.h>

// Volatile read retains the producer's contract marker in the packaged native
// image without logging, file I/O, or changing the pointer-free control ABI.
static const volatile char md_memory_pressure_contract[] = "[madeira-memory-pressure-v1]";

#ifdef __cplusplus
extern "C" {
#endif
void madeira_native_memory_relief_request(uint64_t, uint64_t);
int madeira_private_commit_budget(uint64_t *, uint64_t *);
/* Optional, read-only pressure-boundary observation. The native Wine worker
 * owns the bounded capture; a rejected creator must never walk VM or wait for
 * it while holding the creation-receipt mutex. */
void madeira_pressure_boundary_request(void *, unsigned long long, uint64_t, uint64_t,
                                      uint64_t, uint64_t) __attribute__((weak));
#ifdef __cplusplus
}
#endif

static inline void md_memory_pressure_query_impl(struct madeira_ctl_args *args, int request_relief) {
  const int saved_errno = errno;
  task_vm_info_data_t info = {0};
  mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
  uint64_t installed = 0;
  size_t installed_size = sizeof(installed);
  uint64_t available, footprint;
  (void)md_memory_pressure_contract[0];
  args->ret = 0;
  args->ptr = 0;
  args->len = 0;

  if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&info, &count) != KERN_SUCCESS ||
      count < TASK_VM_INFO_REV1_COUNT)
    goto done;
  footprint = (uint64_t)info.phys_footprint;
  if (sysctlbyname("hw.memsize", &installed, &installed_size, NULL, 0) != 0 ||
      installed_size != sizeof(installed) || !installed || !footprint)
    goto done;
  available = (uint64_t)os_proc_available_memory();
  // os_proc_available_memory() can expose an unknown/sentinel value on an
  // unsupported platform.  A genuine zero, with valid task data, is critical
  // pressure and MUST NOT be treated as an unknown/successfully free budget.
  if (available > installed || footprint > UINT64_MAX - available)
    goto done;
  args->ptr = footprint;
  args->len = available;
  args->ret = 1;
  // Queue only a cheap hint here. The existing background VM monitor performs
  // public native-heap relief after remeasurement and outside graphics locks.
  if (request_relief) madeira_native_memory_relief_request(footprint, available);
done:
  errno = saved_errno;
}
static inline void md_memory_pressure_query(struct madeira_ctl_args *args) {
  md_memory_pressure_query_impl(args,1);
}

/* Admission is shared by all PE/native callers of the one in-process Metal
 * backend. These receipts cover prospective resource backing through CPU creation and
 * real GPU initialization. Completed residency belongs to the OS footprint,
 * not a cumulative allocation ledger. Never retire GPU work by age or CPU exit.
 */
#define MD_RESOURCE_GROWTH_RECEIPTS 256
#ifdef __cplusplus
extern "C" {
#endif
extern void *ios_jit_current_peb(void) __attribute__((weak));
extern unsigned long long ios_thread_process_snapshot(void *, unsigned *, int *, int *) __attribute__((weak));
extern unsigned long long ios_thread_process_quiescent_lease(void *) __attribute__((weak));
extern uint64_t madeira_growth_event_retain(uint64_t, void *, unsigned long long);
extern int madeira_growth_event_value(uint64_t, uint64_t *);
extern void madeira_growth_event_release(uint64_t);
void madeira_resource_growth_retire(void *, unsigned long long) __attribute__((visibility("default")));
#ifdef __cplusplus
}
#endif
#ifdef __cplusplus
extern "C" {
#endif
extern uint64_t madeira_evidence_resource(unsigned,uint64_t,uint64_t,const uint64_t *,uint64_t *) __attribute__((weak));
#ifdef __cplusplus
}
#endif
static inline void md_resource_evidence(struct madeira_ctl_args *a) {
  const int saved=errno;uint64_t metadata[20],stamp=a->len,request=a->ptr;
  memcpy(metadata,a->name,sizeof(metadata));a->ret=0;a->ptr=a->len=0;
  if (madeira_evidence_resource) {
    a->ptr=madeira_evidence_resource(a->op,request,stamp,metadata,&a->len);
    if(a->ptr)a->ret=1;
  }
  errno=saved;
}
static const volatile char md_resource_growth_contract[] = "[texture-growth-budget-v1]";
static const volatile char md_resource_live_contract[] = "[texture-live-budget-v2]";
static pthread_mutex_t md_resource_growth_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t md_resource_growth_condition = PTHREAD_COND_INITIALIZER;
static struct { uint64_t token, bytes, lease, event_handle, event_cookie, target; void *owner; unsigned phase; }
    md_resource_growth_receipts[MD_RESOURCE_GROWTH_RECEIPTS];
static uint64_t md_resource_growth_held, md_resource_growth_next = 1;
static unsigned md_resource_growth_waiters;
static int md_resource_growth_pressure;

/* A passive generation snapshot must not create or relink a Wine thread.
 * Caller owns its registered Wine CPU lifetime; unknown/foreign host contexts
 * cannot acquire a receipt on behalf of the last selected pseudo-process. */
static inline int md_resource_growth_identity(void **owner, uint64_t *lease, int allow_exiting) {
  unsigned threads = 0;
  int exiting = 0, reclaimed = 0;
  if (!ios_jit_current_peb || !ios_thread_process_snapshot || !ios_thread_process_quiescent_lease)
    return -1;
  *owner = ios_jit_current_peb();
  if (!*owner) return 0;
  *lease = ios_thread_process_snapshot(*owner, &threads, &exiting, &reclaimed);
  return *lease && threads && !reclaimed && (allow_exiting || !exiting);
}

static inline uint64_t md_resource_growth_reserve(uint64_t limit) {
  const uint64_t minimum = UINT64_C(128) << 20, maximum = UINT64_C(1024) << 20;
  uint64_t reserve = limit / 8;
  return reserve < minimum ? minimum : reserve > maximum ? maximum : reserve;
}

static inline uint64_t md_resource_growth_floor(uint64_t reserve) {
  const uint64_t minimum = UINT64_C(128) << 20, maximum = UINT64_C(256) << 20;
  uint64_t floor = reserve / 4;
  return floor < minimum ? minimum : floor > maximum ? maximum : floor;
}

#include "private_commit_native.h"

/* Native VM backing choice, not a GPU allocation grant. Never wait for the
 * graphics receipt mutex while Wine holds virtual_mutex. Include outstanding
 * creation credits and the exact existing floor in a fresh, read-only view. */
#ifdef __cplusplus
extern "C"
#endif
__attribute__((visibility("default")))
int madeira_private_commit_budget(uint64_t *available, uint64_t *floor) {
  const int saved=errno;
  int valid=0,cancel_state;
  struct madeira_ctl_args measurement;
  memset(&measurement,0,sizeof(measurement));
  pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&cancel_state);
  if (pthread_mutex_trylock(&md_resource_growth_mutex)) goto done;
  md_private_commit_settle_locked();
  md_memory_pressure_query_impl(&measurement,0);
  if (measurement.ret==1) {
    *available=measurement.len>md_resource_growth_held ? measurement.len-md_resource_growth_held : 0;
    *floor=md_resource_growth_floor(md_resource_growth_reserve(measurement.ptr+measurement.len));
    valid=1;
  }
  pthread_mutex_unlock(&md_resource_growth_mutex);
done:
  pthread_setcancelstate(cancel_state,NULL);
  errno=saved;return valid;
}

/* op46 is a read-only budget view, not an allocation grant. Unknown/busy
 * observations cannot invent spare capacity. No receipt is retired here. */
static inline void md_resource_growth_snapshot(struct madeira_ctl_args *args) {
  const int saved_errno=errno;
  const uint64_t exclude=args->ptr;
  struct madeira_ctl_args measurement;
  memset(&measurement,0,sizeof(measurement));
  uint64_t held, floor, lease=0;void *owner=NULL;
  args->ret=0;args->ptr=args->len=0;memset(args->name,0,sizeof(args->name));
  if (pthread_mutex_trylock(&md_resource_growth_mutex)) goto done;
  held=md_resource_growth_held;
  if (exclude && md_resource_growth_identity(&owner,&lease,0)==1) {
    for (unsigned i=0;i<MD_RESOURCE_GROWTH_RECEIPTS;++i) {
      if (md_resource_growth_receipts[i].token==exclude && md_resource_growth_receipts[i].phase==1 &&
          md_resource_growth_receipts[i].owner==owner && md_resource_growth_receipts[i].lease==lease) {
        held-=md_resource_growth_receipts[i].bytes;break;
      }
    }
  }
  md_private_commit_settle_locked();
  md_memory_pressure_query(&measurement);
  if (measurement.ret==1) {
    floor=md_resource_growth_floor(md_resource_growth_reserve(measurement.ptr+measurement.len));
    const uint64_t details[3]={held,floor,1};
    uint64_t debt=md_private_commit_debt();
    measurement.len=measurement.len>debt?measurement.len-debt:0;
    args->ptr=measurement.ptr;args->len=measurement.len;memcpy(args->name,details,sizeof(details));args->ret=1;
  }
  pthread_mutex_unlock(&md_resource_growth_mutex);
 done:errno=saved_errno;
}

/* The first 32 bytes of the existing pointer-free name payload contain the exact
 * decision's footprint, outstanding credits, floor and denial kind. */
static inline void md_resource_growth_diagnostics(struct madeira_ctl_args *args, uint64_t footprint,
                                                  uint64_t held, uint64_t floor, uint64_t reason) {
  const uint64_t values[4] = {footprint, held, floor, reason};
  memcpy(args->name, values, sizeof(values));
}

static inline void md_resource_growth_notify_locked(void) {
  if (md_resource_growth_waiters) pthread_cond_broadcast(&md_resource_growth_condition);
}

static inline uint64_t md_resource_growth_drop_locked(unsigned slot) {
  const uint64_t cookie = md_resource_growth_receipts[slot].event_cookie;
  if (cookie) {
    // Keep the slot and its credit until the native loan is actually closed.
    // Reusing it sooner can exhaust the equal-size event-loan registry while
    // another queue is still releasing a completed batch outside this lock.
    md_resource_growth_receipts[slot].phase = 4;
    return cookie;
  }
  md_resource_growth_held -= md_resource_growth_receipts[slot].bytes;
  memset(&md_resource_growth_receipts[slot], 0, sizeof(md_resource_growth_receipts[slot]));
  return 0;
}

static inline void md_resource_growth_release_events(const uint64_t *cookies, unsigned count) {
  unsigned i, slot;
  if (!count) return;
  // Objective-C destruction must remain outside the growth mutex. Retiring
  // slots cannot be reused until every loan in this batch has returned.
  for (i = 0; i < count; ++i) madeira_growth_event_release(cookies[i]);
  pthread_mutex_lock(&md_resource_growth_mutex);
  for (slot = 0; slot < MD_RESOURCE_GROWTH_RECEIPTS; ++slot) {
    if (md_resource_growth_receipts[slot].phase != 4) continue;
    for (i = 0; i < count; ++i)
      if (md_resource_growth_receipts[slot].event_cookie == cookies[i]) break;
    if (i == count) continue;
    md_resource_growth_held -= md_resource_growth_receipts[slot].bytes;
    memset(&md_resource_growth_receipts[slot], 0, sizeof(md_resource_growth_receipts[slot]));
  }
  md_resource_growth_notify_locked();
  pthread_mutex_unlock(&md_resource_growth_mutex);
}

/* Initialized resident backing is already counted by the OS. Until its real
 * initialization event completes, retain the prospective credit independently
 * of the producer's CPU/process lifetime. Cache one read per native event in
 * this sweep; several textures commonly share the same private upload event. */
static inline unsigned md_resource_growth_poll_gpu_locked(uint64_t *cookies) {
  struct {uint64_t handle, value; int known;} cache[16];
  unsigned cached = 0, slot, i, count = 0;
  for (slot = 0; slot < MD_RESOURCE_GROWTH_RECEIPTS; ++slot) {
    uint64_t value = 0;
    int known = 0;
    if (md_resource_growth_receipts[slot].phase != 3) continue;
    for (i = 0; i < cached; ++i)
      if (cache[i].handle == md_resource_growth_receipts[slot].event_handle) break;
    if (i < cached) {value = cache[i].value; known = cache[i].known;}
    else {
      known = madeira_growth_event_value(md_resource_growth_receipts[slot].event_cookie, &value);
      if (cached < sizeof(cache)/sizeof(cache[0])) {
        cache[cached].handle = md_resource_growth_receipts[slot].event_handle;
        cache[cached].value = value; cache[cached++].known = known;
      }
    }
    if (!known || value < md_resource_growth_receipts[slot].target) continue;
    cookies[count++] = md_resource_growth_drop_locked(slot);
  }
  return count;
}

static inline uint64_t md_resource_growth_clock_ns(void) {
  struct timespec now;
#ifdef __APPLE__
  if (clock_gettime(CLOCK_MONOTONIC, &now)) return 0;
#else
  /* Non-Darwin hosts only execute policy fixtures. The iOS producer uses a
   * monotonic deadline and Darwin's relative condition wait below. */
  if (timespec_get(&now, TIME_UTC) != TIME_UTC) return 0;
#endif
  if (now.tv_sec < 0 || now.tv_nsec < 0 || now.tv_nsec >= 1000000000L ||
      (uint64_t)now.tv_sec > (UINT64_MAX - (uint64_t)now.tv_nsec) / UINT64_C(1000000000)) return 0;
  return (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
}

static inline int md_resource_growth_condition_wait(uint64_t remaining) {
  struct timespec timeout;
  /* GPU event progress need not produce a CPU-credit notification. Poll only
   * while blocked, in bounded 10ms sleeps, rather than stalling 250ms per batch. */
  if (remaining > UINT64_C(10000000)) remaining = UINT64_C(10000000);
  timeout.tv_sec = remaining / UINT64_C(1000000000);
  timeout.tv_nsec = remaining % UINT64_C(1000000000);
#ifdef __APPLE__
  return pthread_cond_timedwait_relative_np(&md_resource_growth_condition, &md_resource_growth_mutex, &timeout);
#else
  {
    struct timespec now;
    if (timespec_get(&now, TIME_UTC) != TIME_UTC) return EINVAL;
    timeout.tv_sec += now.tv_sec;
    timeout.tv_nsec += now.tv_nsec;
    if (timeout.tv_nsec >= 1000000000L) {++timeout.tv_sec; timeout.tv_nsec -= 1000000000L;}
  }
  return pthread_cond_timedwait(&md_resource_growth_condition, &md_resource_growth_mutex, &timeout);
#endif
}

static void md_resource_growth_wait_canceled(void *unused) {
  (void)unused;
  if (md_resource_growth_waiters) --md_resource_growth_waiters;
  pthread_mutex_unlock(&md_resource_growth_mutex);
}

/* op41 input ptr=prospective destination plus actual NEW upload growth;
 * len0/1 remain accepted for old callers. There is no historical-spend ledger
 * or texture-size exception. Initialized residency is counted by the OS.
 * Output ret0 means measurement unavailable,
 * ret1 granted, ret2 granted/reclaim recommended, ret3 denied measured pressure,
 * ret4 denied counter overflow or invalid/retiring owner.
 * A grant returns ptr=token and
 * len=actual measured physical headroom. No successful allocation is implied.
 */
static void __attribute__((noinline,unused)) md_resource_growth_acquire(struct madeira_ctl_args *args) {
  const int saved_errno = errno;
  const uint64_t bytes = args->ptr, completion_retry = args->len;
  struct madeira_ctl_args measurement = {0, 0, 0, 0, {0}};
  uint64_t available, reserve, floor, effective, recovery, now, private_debt = 0, private_available, deadline = 0;
  uint64_t lease = 0, current_lease = 0;
  uint64_t observe_footprint = 0, observe_available = 0, observe_floor = 0;
  void *owner = NULL, *current_owner = NULL;
  int identity, wait_status, cancel_state;
  uint64_t cookies[MD_RESOURCE_GROWTH_RECEIPTS];
  unsigned slot, occupied, index, cookie_count, private_resample=0;
  (void)md_resource_growth_contract[0];
  (void)md_resource_live_contract[0];
  args->ret = 0; args->ptr = 0; args->len = 0;
  md_resource_growth_diagnostics(args, 0, 0, 0, 0);
  if (completion_retry > 1) {
    md_resource_growth_diagnostics(args, 0, 0, 0, 4); args->ret = 4; goto done;
  }
  if (!bytes) goto done;
  identity = md_resource_growth_identity(&owner, &lease, 0);
  if (identity < 0) goto done;
  if (!identity) {
    md_resource_growth_diagnostics(args, 0, 0, 0, 3); args->ret = 4; goto done;
  }
  pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancel_state);
  pthread_mutex_lock(&md_resource_growth_mutex);
 retry:
  cookie_count = md_resource_growth_poll_gpu_locked(cookies);
  if (cookie_count) {
    pthread_mutex_unlock(&md_resource_growth_mutex);
    md_resource_growth_release_events(cookies, cookie_count);
    pthread_mutex_lock(&md_resource_growth_mutex);
  }
  if (md_resource_growth_identity(&current_owner, &current_lease, 0) != 1 ||
      current_owner != owner || current_lease != lease) {
    md_resource_growth_diagnostics(args, 0, md_resource_growth_held, 0, 3); args->ret = 4; goto unlock;
  }
  /* Every admission samples the real task. A per-thread 100ms cache is not a
   * physical allocation guarantee when several streaming workers grow at once. */
  md_private_commit_settle_locked();
  md_memory_pressure_query(&measurement);
  if (measurement.ret != 1) goto unlock;
  available = measurement.len;
  reserve = md_resource_growth_reserve(measurement.ptr + available);
  floor = md_resource_growth_floor(reserve);
  private_debt=md_private_commit_debt();
  private_available=available>private_debt?available-private_debt:0;
  effective = private_available > md_resource_growth_held ? private_available - md_resource_growth_held : 0;
  recovery = reserve + reserve / 4;
  if (effective >= recovery) {
    md_resource_growth_pressure = 0;
  }
  if (!md_resource_growth_pressure &&
      (effective <= reserve || bytes >= effective - reserve)) {
    md_resource_growth_pressure = 1;
  }
  args->len = available;
  md_resource_growth_diagnostics(args, measurement.ptr, md_resource_growth_held, floor, 0);
  slot = MD_RESOURCE_GROWTH_RECEIPTS;
  occupied = 0;
  for (index = 0; index < MD_RESOURCE_GROWTH_RECEIPTS; ++index) {
    if (md_resource_growth_receipts[index].token) ++occupied;
    else if (slot == MD_RESOURCE_GROWTH_RECEIPTS) slot = index;
  }
  if (available <= floor || bytes > available - floor) {
    md_resource_growth_pressure = 1;
    md_resource_growth_diagnostics(args, measurement.ptr, md_resource_growth_held, floor, 1);
    observe_footprint = measurement.ptr;
    observe_available = available;
    observe_floor = floor;
    args->ret = 3; goto unlock;
  }
  /* A CPU producer can finish materialization after this query's initial
   * debt transfer. If the query already reflects that charge, keeping its
   * verified-ready debt would double count it and spuriously refuse growth.
   * Revisit this actual completion ONCE, without waiting or resetting the GPU
   * deadline. The retry drains ready debt BEFORE a fresh physical measurement.
   * CPU backing admission itself cannot race another materialization writer:
   * both own Wine's global virtual_mutex. Conservative op46 forecasts only
   * choose upload block size; they never replace this final admission. */
  if(private_debt && (effective<=floor || bytes>effective-floor) && !private_resample &&
     __atomic_load_n(&md_private_commit_ready,__ATOMIC_ACQUIRE)) {
    private_resample=1;goto retry;
  }
  /* Private debt covers only still-prospective anonymous physical backing.
   * Do not wait on unrelated GPU completion when their own debt forbids growth. */
  if(private_debt && (private_available<=floor || bytes>private_available-floor)) {
    md_resource_growth_pressure=1;
    md_resource_growth_diagnostics(args,measurement.ptr,md_resource_growth_held,floor,5);
    args->ret=3;goto unlock;
  }
  if (effective <= floor || bytes > effective - floor || slot == MD_RESOURCE_GROWTH_RECEIPTS) {
    md_resource_growth_pressure = 1;
    /* The first request must return to the PE producer so it can submit a
     * private initializer batch. Only its explicit post-flush retry may wait
     * for CPU/GPU receipts; otherwise an unsubmitted batch could deadlock. */
    if (!completion_retry || !md_resource_growth_held) {
      md_resource_growth_diagnostics(args, measurement.ptr, md_resource_growth_held, floor,
                                     md_resource_growth_held ? 2 : 4);
      args->ret = 3; goto unlock;
    }
    /* The request fits genuine physical capacity; another pending creator
     * temporarily owns it. Do not hold the mutex or block unrelated threads
     * while waiting, and revalidate both ownership and physical memory. */
    md_resource_growth_diagnostics(args, measurement.ptr, md_resource_growth_held, floor, 2);
    now = md_resource_growth_clock_ns();
    if (!now || (!deadline && now > UINT64_MAX - UINT64_C(250000000))) {
      args->ret = 3; goto unlock;
    }
    if (!deadline) deadline = now + UINT64_C(250000000);
    if (now >= deadline) {
      md_resource_growth_diagnostics(args, measurement.ptr, md_resource_growth_held, floor, 2);
      args->ret = 3; goto unlock;
    }
    ++md_resource_growth_waiters;
    pthread_cleanup_push(md_resource_growth_wait_canceled, NULL);
    pthread_setcancelstate(cancel_state, NULL);
    /* Darwin's relative_np condition wait is explicitly NOCANCEL. Test at
     * both owned-mutex boundaries while cleanup is registered; a deferred
     * cancellation then retires this waiter within one bounded sleep slice. */
    pthread_testcancel();
    wait_status = md_resource_growth_condition_wait(deadline - now);
    pthread_testcancel();
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);
    --md_resource_growth_waiters;
    pthread_cleanup_pop(0);
    if (wait_status && wait_status != ETIMEDOUT && wait_status != EINTR) {
      args->ret = 3; goto unlock;
    }
    goto retry;
  }
  if (!md_resource_growth_next ||
      bytes > UINT64_MAX - md_resource_growth_held) {
    md_resource_growth_diagnostics(args, measurement.ptr, md_resource_growth_held, floor, 4);
    args->ret = 4;
    goto unlock;
  }
  args->ptr = md_resource_growth_next++;
  md_resource_growth_receipts[slot].token = args->ptr;
  md_resource_growth_receipts[slot].bytes = bytes;
  md_resource_growth_receipts[slot].owner = owner;
  md_resource_growth_receipts[slot].lease = lease;
  md_resource_growth_receipts[slot].phase = 1;
  md_resource_growth_held += bytes;
  // Small healthy batches can otherwise occupy every receipt while remaining
  // unsubmitted in several idle initializers. Request a real private-queue
  // flush before metadata fills; this advisory neither completes GPU work nor
  // changes physical thresholds or evicts any live/reusable allocation.
  args->ret = (md_resource_growth_pressure ||
               occupied + 1 >= MD_RESOURCE_GROWTH_RECEIPTS / 2) ? 2 : 1;
unlock:
  /* Only a measured refusal carries this optional fifth op41 word. Snapshot
   * the exact debt used above, including on a post-completion retry. A new
   * atomic load here could describe a different VM decision. Zero means
   * unavailable (old producer or unrepresentable debt), one means zero debt. */
  if (args->ret == 3) {
    const uint64_t encoded = private_debt < UINT32_MAX ? private_debt + 1 : 0;
    memcpy(args->name + 4 * sizeof(uint64_t), &encoded, sizeof(encoded));
  }
  pthread_mutex_unlock(&md_resource_growth_mutex);
  if (observe_footprint && madeira_pressure_boundary_request)
    madeira_pressure_boundary_request(owner, lease, observe_footprint, observe_available, bytes, observe_floor);
  pthread_setcancelstate(cancel_state, NULL);
done:
  errno = saved_errno;
}

/* op43 begins GPU ownership BEFORE the first initializer operation with the
 * sentinel UINT64_MAX. The same creator finalizes that intent exactly once
 * with its real fence (<UINT64_MAX), or0 for a proven no-work scope. A canceled
 * intent remains conservatively charged; CPU exit cannot guess its GPU fence. */
static inline void md_resource_growth_handoff(struct madeira_ctl_args *args) {
  const int saved_errno = errno;
  const uint64_t token = args->ptr, handle = args->len;
  uint64_t target, lease = 0, cookie = 0, value = 0;
  void *owner = NULL, *current_owner = NULL;
  uint64_t current_lease = 0;
  int identity, cancel_state;
  unsigned slot;
  memcpy(&target, args->name, sizeof(target));
  args->ret = 0; args->ptr = 0; args->len = 0;
  md_resource_growth_diagnostics(args, 0, 0, 0, 0);
  if (!token || !handle) {args->ret = 4; goto done;}
  identity = md_resource_growth_identity(&owner, &lease, 1);
  if (identity < 0) goto done;
  if (!identity) {args->ret = 4; goto done;}
  pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancel_state);
  pthread_mutex_lock(&md_resource_growth_mutex);
  if (md_resource_growth_identity(&current_owner, &current_lease, 1) != 1 ||
      current_owner != owner || current_lease != lease) {args->ret = 4; goto unlock;}
  for (slot = 0; slot < MD_RESOURCE_GROWTH_RECEIPTS; ++slot)
    if (md_resource_growth_receipts[slot].token == token &&
        md_resource_growth_receipts[slot].owner == owner &&
        md_resource_growth_receipts[slot].lease == lease) break;
  if (slot == MD_RESOURCE_GROWTH_RECEIPTS) {args->ret = 4; goto unlock;}
  if (md_resource_growth_receipts[slot].phase == 1) {
    if (target != UINT64_MAX) {args->ret = 4; goto unlock;}
    cookie = madeira_growth_event_retain(handle, owner, lease);
    if (!cookie) {args->ret = 4; goto unlock;}
    md_resource_growth_receipts[slot].event_handle = handle;
    md_resource_growth_receipts[slot].event_cookie = cookie;
    md_resource_growth_receipts[slot].target = UINT64_MAX;
    md_resource_growth_receipts[slot].phase = 2;
    cookie = 0; /* Native loan is now receipt-owned, independent of the CPU. */
    args->ret = 1;
  } else if (md_resource_growth_receipts[slot].phase == 2 && target != UINT64_MAX &&
             md_resource_growth_receipts[slot].event_handle == handle) {
    if (target && !madeira_growth_event_value(md_resource_growth_receipts[slot].event_cookie, &value)) {
      args->ret = 4; goto unlock;
    }
    if (!target || value >= target) {
      cookie = md_resource_growth_drop_locked(slot);
    } else {
      md_resource_growth_receipts[slot].target = target;
      md_resource_growth_receipts[slot].phase = 3;
    }
    args->ret = 1;
  } else args->ret = 4; /* No foreign event, duplicate begin or fence downgrade. */
 unlock:
  pthread_mutex_unlock(&md_resource_growth_mutex);
  if (cookie) md_resource_growth_release_events(&cookie, 1);
  pthread_setcancelstate(cancel_state, NULL);
 done:
  errno = saved_errno;
}

/* op42 releases exactly one live CPU creation receipt. Duplicate/foreign tokens
 * cannot underflow held bytes or release another caller's credit. */
static inline void md_resource_growth_release(struct madeira_ctl_args *args) {
  const int saved_errno = errno;
  const uint64_t token = args->ptr;
  uint64_t lease = 0;
  uint64_t cookies[MD_RESOURCE_GROWTH_RECEIPTS];
  void *owner = NULL;
  unsigned slot, cookie_count;
  int cancel_state;
  args->ret = 0; args->ptr = 0; args->len = 0;
  if (!token) goto done;
  if (md_resource_growth_identity(&owner, &lease, 1) != 1) goto done;
  pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancel_state);
  pthread_mutex_lock(&md_resource_growth_mutex);
  cookie_count = md_resource_growth_poll_gpu_locked(cookies);
  for (slot = 0; slot < MD_RESOURCE_GROWTH_RECEIPTS; ++slot) {
    if (md_resource_growth_receipts[slot].token != token ||
        md_resource_growth_receipts[slot].owner != owner ||
        md_resource_growth_receipts[slot].lease != lease ||
        md_resource_growth_receipts[slot].phase != 1) continue;
    (void)md_resource_growth_drop_locked(slot);
    md_resource_growth_notify_locked();
    args->ret = 1;
    break;
  }
  pthread_mutex_unlock(&md_resource_growth_mutex);
  md_resource_growth_release_events(cookies, cookie_count);
  pthread_setcancelstate(cancel_state, NULL);
done:
  errno = saved_errno;
}

/* Metadata-only cancellation cleanup, invoked by Wine only after its complete
 * native-thread quiescence proof and before the generation/window is recycled.
 * Live GPU/guest allocations are neither freed nor declared physically free.
 */
#ifdef __cplusplus
extern "C"
#endif
void madeira_resource_growth_retire(void *owner, unsigned long long lease) {
  const int saved_errno = errno;
  unsigned slot, cookie_count;
  uint64_t cookies[MD_RESOURCE_GROWTH_RECEIPTS];
  int released = 0, cancel_state;
  if (!owner || !lease || !ios_thread_process_quiescent_lease ||
      ios_thread_process_quiescent_lease(owner) != lease) goto done;
  pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancel_state);
  pthread_mutex_lock(&md_resource_growth_mutex);
  cookie_count = md_resource_growth_poll_gpu_locked(cookies);
  if (ios_thread_process_quiescent_lease(owner) == lease) {
    for (slot = 0; slot < MD_RESOURCE_GROWTH_RECEIPTS; ++slot) {
      if (md_resource_growth_receipts[slot].owner != owner ||
          md_resource_growth_receipts[slot].lease != lease ||
          md_resource_growth_receipts[slot].phase != 1) continue;
      (void)md_resource_growth_drop_locked(slot);
      released = 1;
    }
  }
  if (released) md_resource_growth_notify_locked();
  pthread_mutex_unlock(&md_resource_growth_mutex);
  md_resource_growth_release_events(cookies, cookie_count);
  pthread_setcancelstate(cancel_state, NULL);
done:
  errno = saved_errno;
}

#endif
