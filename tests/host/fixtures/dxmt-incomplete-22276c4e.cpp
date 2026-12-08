#include "dxmt_dynamic.hpp"
#include "dxmt_texture.hpp"
#include "dxmt_mem_census.hpp"
#include "util_env.hpp"
#include "log/log.hpp"
#include <algorithm>
#include <array>
#include <memory>
#include "memory_pressure.hpp"
#include <cstdlib>
#include <string>

namespace dxmt {

/* DXMT_DYN_KEEP = <entries>, default unset/0 = off.
 *
 * Off, a DynamicBuffer keeps at most DYN_KEEP_ELIGIBLE (64) retired names. A constant
 * buffer that the game renames once per draw (Dark Souls III: ~600 draws a frame)
 * retires ~600 names a frame; as soon as the GPU catches up, the trim below frees all
 * but 64, and the next frame mints ~540 brand-new Metal buffers for it again: 15-30k
 * fresh MTLBuffers a second (~1000 a frame, avg 438 bytes), each a newBuffer plus a
 * release on the game's own render threads.
 *
 * On, an instance keeps up to max(64, min(DXMT_DYN_KEEP, DXMT_DYN_KEEP_KB*1024/length))
 * retired names (DXMT_DYN_KEEP_KB default 4096): a 256-byte constant buffer keeps up to
 * DXMT_DYN_KEEP, a 64 KB buffer still 64. The O(depth) census walk (ml681 per-instance
 * statistics) is skipped in this mode -- with ~1000 retained names it would cost more
 * than it measures; [dyn-census] then shows stale per-instance rows, [trim] and
 * "dynamic recycle" totals stay exact. */
static uint32_t
dynKeepFor(uint64_t length) {
  static const uint32_t keep_n = [] {
    const std::string v = env::getEnvVar("DXMT_DYN_KEEP");
    long n = v.empty() ? 0 : std::strtol(v.c_str(), nullptr, 0);
    if (n < 0) n = 0;
    if (n > 65536) n = 65536;
    if (n)
      ERR("[dyn-keep] DXMT_DYN_KEEP=", n, " (retired names kept per dynamic buffer)");
    return (uint32_t)n;
  }();
  static const uint64_t budget = [] {
    const std::string v = env::getEnvVar("DXMT_DYN_KEEP_KB");
    long kb = v.empty() ? 4096 : std::strtol(v.c_str(), nullptr, 0);
    if (kb < 0) kb = 0;
    return (uint64_t)kb * 1024;
  }();
  if (!keep_n)
    return 0;
  uint64_t by_bytes = length ? budget / length : keep_n;
  uint64_t k = std::min<uint64_t>(keep_n, by_bytes);
  return (uint32_t)std::max<uint64_t>(k, 64);
}


/* Queue domains are monotonic identities, never recycled addresses: internal
 * D3D11 references may outlive their parent queue. D3D9 stays unregistered.
 * Registry -> try_lock(instance), unregister BEFORE delete, no strong registry
 * ownership. Credit accounting is protected by the registry mutex. */
namespace {
struct DynamicRegistryState {
  struct SweepCursor {
    DynamicBuffer *next = nullptr;
    SweepCursor *active_next = nullptr;
  };
  struct SweepStamp {
    uint64_t domain = 0, coherent = 0, retirement_epoch = 0, warm_budget = 0;
    bool critical = false, valid = false;
  };
  dxmt::mutex mutex;
  DynamicBuffer *head = nullptr;
  SweepCursor *sweeps = nullptr;
  uint64_t warm_cache_credit = 0;
  std::array<SweepStamp, 4> completed_sweeps{};
  uint64_t sweep_victim = 0;
  // An already-completed name can be recycled after a sweep at the same GPU
  // frontier. Such a push invalidates duplicate-sweep suppression. Normal
  // future retirements only read the frontier and never write a shared counter.
  std::atomic<uint64_t> completed_frontier{0}, retirement_epoch{0};
  MemoryPressureController pressure_controller;
  MemoryPressureSnapshot latest_pressure;
  MemoryPressureDecision pressure_decision = pressure_controller.evaluate(MemoryPressureSnapshot{});
  std::atomic<uint64_t> reports{0};
};
using DynamicSweepCursor = DynamicRegistryState::SweepCursor;

// Copied native images are executable/read-only. Publish one heap owner during
// the same module initialization as the former registry globals; only its
// immutable pointer stays in image data. This preserves their destruction
// order, including resources held by statics populated after initialization.
// Publication/teardown may use existing image-write recovery once; recurring
// state mutations target heap memory. The owner releases this fixed-size
// metadata normally at module teardown; allocation failure follows C++ new.
static const auto g_dynamic_registry = std::make_unique<DynamicRegistryState>();

static DynamicRegistryState &
dynamicRegistryState() {
  return *g_dynamic_registry;
}

// The cursor never pins or resurrects a DynamicBuffer. Its raw next pointer
// is read only with the registry locked; unregister redirects every affected
// cursor before deleting a node. One fixed stack record survives native
// releases between bounded retirement batches, including reentrant sweeps.
class DynamicSweep {
public:
  DynamicSweepCursor cursor;

  DynamicSweep() {
    auto &registry = dynamicRegistryState();
    std::lock_guard<dxmt::mutex> lock(registry.mutex);
    cursor.next = registry.head;
    cursor.active_next = registry.sweeps;
    registry.sweeps = &cursor;
  }

  ~DynamicSweep() {
    auto &registry = dynamicRegistryState();
    std::lock_guard<dxmt::mutex> lock(registry.mutex);
    auto **entry = &registry.sweeps;
    while (*entry != &cursor) entry = &(*entry)->active_next;
    *entry = cursor.active_next;
  }

  DynamicSweep(const DynamicSweep &) = delete;
  DynamicSweep &operator=(const DynamicSweep &) = delete;
};
} // namespace

// All calls hold the registry mutex. An unknown reading grants no new credit,
// but must not erase another thread's last valid emergency decision.
static auto
pressureDecisionLocked(const MemoryPressureSnapshot &pressure, uint64_t upcoming = 0) {
  const auto decision = dynamicRegistryState().pressure_controller.evaluate(pressure, upcoming);
  auto &registry = dynamicRegistryState();
  if (decision.valid) {
    registry.pressure_decision = decision;
    if (!registry.latest_pressure.valid || !pressure.sampled_ns || !registry.latest_pressure.sampled_ns ||
        pressure.sampled_ns > registry.latest_pressure.sampled_ns)
      registry.latest_pressure = pressure;
  }
  return registry.pressure_decision;
}

// Critical pressure is not permission to grow backing. Preserve at most a tiny
// fraction of *existing*, learned-hot completed names so the next frame need
// not destroy/recreate the same storage. Unknown/zero capacity and explicit
// admission-failure drains retain none. Other upload/cache policies are unchanged.
static uint64_t
dynamicWarmBudgetLocked(const MemoryPressureSnapshot &pressure, const MemoryPressureDecision &decision,
                        bool force_drain = false) {
  if (force_drain) return 0;
  if (!decision.critical) return decision.warm_cache_budget;
  if (!pressure.valid || !pressure.reserve) return 0;
  const auto &latest = dynamicRegistryState().latest_pressure;
  const uint64_t available = std::min(pressure.available, latest.available);
  const uint64_t reserve = std::min(pressure.reserve, latest.reserve);
  return std::min({available / 16, reserve / 256, uint64_t{4} << 20});
}

uint64_t
DynamicBuffer::CompletedRetirementEpoch() {
  return dynamicRegistryState().retirement_epoch.load(std::memory_order_acquire);
}

uint64_t
DynamicBuffer::allocationCostLocked() const {
  return name_.ptr() ? name_->census_bytes_ : (buffer ? buffer->length() : 0);
}

void
DynamicBuffer::noteRequestLocked(uint64_t coherent_seq_id) {
  if (!request_count_) {
    request_epoch_ = coherent_seq_id;
    epoch_demand_ = 1;
  } else if (request_epoch_ != coherent_seq_id) {
    const uint64_t gap = coherent_seq_id > request_epoch_ ? std::min<uint64_t>(1024, coherent_seq_id - request_epoch_) : 1;
    request_gap_ = std::max(gap, (request_gap_ * 7 + gap) / 8);
    request_epoch_ = coherent_seq_id;
    epoch_demand_ = 1;
  } else if (epoch_demand_ < 65536) {
    ++epoch_demand_;
  }
  if (request_count_ < 65536) ++request_count_;
  peak_demand_ = std::max(peak_demand_, epoch_demand_);
  // A single upload earns no persistent spare. Learning/growth is occasional;
  // do not acquire a global registry lock or write a global atomic per draw.
  if (queue_domain_ && request_count_ >= 2 && lease_attempt_epoch_ != coherent_seq_id &&
      cache_credit_bytes_ < desiredCacheBytesLocked())
    lease_pending_.store(true, std::memory_order_release);
}

bool
DynamicBuffer::hotAtLocked(uint64_t coherent_seq_id) const {
  if (request_count_ < 2)
    return false;
  const uint64_t age = coherent_seq_id > request_epoch_ ? coherent_seq_id - request_epoch_ : 0;
  const uint64_t gap = std::max(request_gap_, reuse_age_);
  const uint64_t horizon = std::max<uint64_t>(8, std::min<uint64_t>(1024, gap * 4));
  return age <= horizon;
}

uint64_t
DynamicBuffer::desiredCacheBytesLocked() const {
  const uint64_t cost = allocationCostLocked();
  constexpr uint64_t resource_cap = uint64_t{4} << 20;
  if (!cost || cost > resource_cap || request_count_ < 2)
    return 0;
  uint64_t names = 1;
  while (names < peak_demand_ && names < 65536) names <<= 1;
  return std::min(names, resource_cap / cost) * cost;
}

void
DynamicBuffer::updateLeaseLocked(uint64_t coherent_seq_id, uint64_t budget, bool critical, bool allow_new) {
  const bool hot = hotAtLocked(coherent_seq_id);
  // Emergency allowance still describes only names already in this FIFO;
  // no allocation or refill is authorized by a lease.
  uint64_t desired = hot && budget && (!critical || budget <= (uint64_t{4} << 20))
      ? desiredCacheBytesLocked() : 0;
  const uint64_t others = dynamicRegistryState().warm_cache_credit - cache_credit_bytes_;
  const uint64_t capacity = budget > others ? budget - others : 0;
  const uint64_t cost = allocationCostLocked();
  // A small effective budget must cover owned FIFO backing, not absent names
  // from rounded peak demand. Bound before multiplying: no overflow or new walk.
  // Current/in-flight/GPU ownership and completion checks remain unchanged.
  if (budget <= (uint64_t{4} << 20) && cost)
    desired = std::min<uint64_t>(fifo.size(), desired / cost) * cost;
  const uint64_t candidate = std::min(desired, allow_new ? capacity : cache_credit_bytes_);
  const uint64_t grant = cost ? (candidate / cost) * cost : 0;
  dynamicRegistryState().warm_cache_credit = others + grant;
  cache_credit_bytes_ = grant;
  lease_attempt_epoch_ = coherent_seq_id;
  lease_pending_.store(false, std::memory_order_release);
  if (!hot && request_count_ >= 2) {
    request_count_ = 0;
    epoch_demand_ = 0;
    peak_demand_ = 1;
    request_gap_ = 1;
    reuse_age_ = 0;
  }
}

void
DynamicBuffer::EnsureWorkingSetLease(DynamicBuffer *dynamic, uint64_t coherent_seq_id, const MemoryPressureSnapshot &pressure) {
  if (!dynamic->lease_pending_.load(std::memory_order_acquire))
    return;
  std::lock_guard<dxmt::mutex> registry_lock(dynamicRegistryState().mutex);
  const auto decision = pressureDecisionLocked(pressure);
  std::unique_lock<dxmt::mutex> instance_lock(dynamic->mutex_, std::try_to_lock);
  if (instance_lock.owns_lock())
    dynamic->updateLeaseLocked(coherent_seq_id, dynamicWarmBudgetLocked(pressure, decision),
                               decision.critical, pressure.valid && pressure.reserve);
}

void
DynamicBuffer::updateCensusLocked(uint64_t coherent_seq_id) {
  census_coherent_ = coherent_seq_id;
  if (census_id_ >= DYN_CENSUS_SLOTS) return;
  auto &st = g_dyn_stats[census_id_];
  uint64_t en = 0, eb = 0, in = 0, ib = 0, lo = ~0ull, hi = 0;
  for (const auto &entry : fifo) {
    const uint64_t bytes = entry.allocation.ptr() ? entry.allocation->census_bytes_ : 0;
    if (entry.will_free_at <= coherent_seq_id) { ++en; eb += bytes; }
    else { ++in; ib += bytes; }
    lo = std::min(lo, entry.will_free_at);
    hi = std::max(hi, entry.will_free_at);
  }
  st.depth.store(fifo.size(), std::memory_order_relaxed);
  st.eligible_n.store(en, std::memory_order_relaxed);
  st.eligible_bytes.store(eb, std::memory_order_relaxed);
  st.inelig_n.store(in, std::memory_order_relaxed);
  st.inelig_bytes.store(ib, std::memory_order_relaxed);
  st.wfa_min.store(lo == ~0ull ? 0 : lo, std::memory_order_relaxed);
  st.wfa_max.store(hi, std::memory_order_relaxed);
}

void
DynamicBuffer::recordQueuePopLocked(uint64_t bytes, uint64_t will_free_at) {
  if (fifo.empty()) has_cached_names_.store(false, std::memory_order_release);
  if (census_id_ >= DYN_CENSUS_SLOTS) return;
  auto &st = g_dyn_stats[census_id_];
  st.depth.store(fifo.size(), std::memory_order_relaxed);
  if (will_free_at <= census_coherent_) {
    st.eligible_n.fetch_sub(1, std::memory_order_relaxed);
    st.eligible_bytes.fetch_sub(bytes, std::memory_order_relaxed);
  } else {
    st.inelig_n.fetch_sub(1, std::memory_order_relaxed);
    st.inelig_bytes.fetch_sub(bytes, std::memory_order_relaxed);
  }
  st.wfa_min.store(fifo.empty() ? 0 : fifo.front().will_free_at, std::memory_order_relaxed);
  st.wfa_max.store(fifo.empty() ? 0 : fifo.back().will_free_at, std::memory_order_relaxed);
}

void
DynamicBuffer::recordQueuePushLocked() {
  if (fifo.size() == 1) has_cached_names_.store(true, std::memory_order_release);
  auto &registry = dynamicRegistryState();
  if (fifo.back().will_free_at <= registry.completed_frontier.load(std::memory_order_acquire))
    registry.retirement_epoch.fetch_add(1, std::memory_order_release);
  g_mem_census.dyn_fifo_depth.store(fifo.size(), std::memory_order_relaxed);
  uint64_t d = fifo.size(), mx = g_mem_census.dyn_fifo_depth_max.load(std::memory_order_relaxed);
  while (d > mx && !g_mem_census.dyn_fifo_depth_max.compare_exchange_weak(mx, d, std::memory_order_relaxed)) {}
  if (census_id_ >= DYN_CENSUS_SLOTS) return;
  auto &st = g_dyn_stats[census_id_];
  const auto &entry = fifo.back();
  const uint64_t bytes = entry.allocation.ptr() ? entry.allocation->census_bytes_ : 0;
  st.depth.store(fifo.size(), std::memory_order_relaxed);
  if (entry.will_free_at <= census_coherent_) {
    st.eligible_n.fetch_add(1, std::memory_order_relaxed);
    st.eligible_bytes.fetch_add(bytes, std::memory_order_relaxed);
  } else {
    st.inelig_n.fetch_add(1, std::memory_order_relaxed);
    st.inelig_bytes.fetch_add(bytes, std::memory_order_relaxed);
  }
  const uint64_t lo = st.wfa_min.load(std::memory_order_relaxed);
  const uint64_t hi = st.wfa_max.load(std::memory_order_relaxed);
  st.wfa_min.store(fifo.size() == 1 ? entry.will_free_at : std::min(lo, entry.will_free_at), std::memory_order_relaxed);
  st.wfa_max.store(std::max(hi, entry.will_free_at), std::memory_order_relaxed);
}

uint64_t
DynamicBuffer::TrimCompletedForQueue(uint64_t queue_domain, uint64_t coherent_seq_id, bool critical,
                                     const DynamicBuffer *pending_request, uint64_t upcoming_bytes) {
  if (!queue_domain) return 0;
  auto pressure = memoryPressureSnapshot();
  const auto pressure_before = pressure;
  const bool force_critical = critical;
  const uint64_t request_bytes = pending_request && pending_request->buffer ? pending_request->buffer->length() : 0;
  // External texture admission can request a normal cold-cache sweep before
  // growing destination backing. Zero preserves every existing caller.
  const uint64_t upcoming = std::max(upcoming_bytes, request_bytes);
  uint64_t warm_budget = 0;
  {
    std::lock_guard<dxmt::mutex> registry_lock(dynamicRegistryState().mutex);
    // A pending requester reaches this path only after an actual reuse miss.
    // Let the controller compare its latest valid sample, not a stale caller's
    // half-reserve boolean. Explicit critical remains available for forced drain.
    const auto decision = pressureDecisionLocked(pressure, upcoming);
    critical = force_critical || decision.critical;
    if (!decision.reclaim && !critical)
      return 0; // Healthy completion: no per-resource walk or mutex writes.
    warm_budget = dynamicWarmBudgetLocked(pressure, decision, force_critical);
    auto &registry = dynamicRegistryState();
    uint64_t frontier = registry.completed_frontier.load(std::memory_order_relaxed);
    while (frontier < coherent_seq_id && !registry.completed_frontier.compare_exchange_weak(
        frontier, coherent_seq_id, std::memory_order_release, std::memory_order_relaxed)) {}
    const uint64_t epoch = registry.retirement_epoch.load(std::memory_order_acquire);
    auto *stamp = &registry.completed_sweeps[registry.sweep_victim++ % registry.completed_sweeps.size()];
    for (auto &candidate : registry.completed_sweeps)
      if (candidate.valid && candidate.domain == queue_domain) { stamp = &candidate; break; }
    // A completion/admission call always gets its sweep. Multiple allocation
    // threads cannot repeat that same full registry walk after a genuine miss.
    // New completed backing or stronger pressure invalidates the remembered pass.
    if (pending_request && stamp->valid && stamp->domain == queue_domain &&
        stamp->coherent >= coherent_seq_id && stamp->retirement_epoch == epoch &&
        (stamp->critical || !critical) && stamp->warm_budget <= warm_budget)
      return 0;
    *stamp = {queue_domain, coherent_seq_id, epoch, warm_budget, critical, true};
  }
  uint64_t detached_bytes = 0, detached_count = 0;
  bool recovered = false;
  // Return cold/oversized leases before distributing the bounded hot credits.
  for (unsigned phase = 0; !recovered && phase < (warm_budget ? 2u : 1u); ++phase) {
    DynamicSweep sweep;
    bool saw_busy = false, made_progress = false, retried_busy = false;
    for (;;) {
      std::array<Rc<BufferAllocation>, 64> retired;
      size_t count = 0;
      bool finished = false;
      {
        std::lock_guard<dxmt::mutex> registry_lock(dynamicRegistryState().mutex);
        // Another requester may have latched emergency while this sweep released
        // its previous batch. Never grant warm credit from an older normal pass.
        const auto decision = pressureDecisionLocked(pressure, upcoming);
        const bool was_critical = critical;
        const uint64_t previous_budget = warm_budget;
        critical = force_critical || decision.critical;
        warm_budget = dynamicWarmBudgetLocked(pressure, decision, force_critical);
        if (!critical && !decision.reclaim) {
          recovered = true;
          // This was a partial walk, not a completed pressure sweep. Invalidate
          // same-domain suppression conservatively so renewed pressure at the
          // same GPU frontier can visit the names deliberately preserved here.
          for (auto &stamp : dynamicRegistryState().completed_sweeps)
            if (stamp.domain == queue_domain) stamp.valid = false;
          break;
        }
        // An emergency must also visit hot nodes skipped earlier in this
        // normal phase. Hysteresis/sample ordering is still controller-owned.
        if ((critical && !was_critical) || warm_budget < previous_budget) sweep.cursor.next = dynamicRegistryState().head;
        while (sweep.cursor.next && count < retired.size()) {
          auto *dynamic = sweep.cursor.next;
          sweep.cursor.next = dynamic->registry_next_;
          if (dynamic->queue_domain_ != queue_domain) continue;
          // Credit is registry-owned metadata, so this read needs no instance
          // lock. Empty-but-credited cold owners must return their lease; wholly
          // empty, uncredited resources cost no mutex writes on completion.
          if (!dynamic->has_cached_names_.load(std::memory_order_acquire) &&
              !dynamic->cache_credit_bytes_) continue;
          std::unique_lock<dxmt::mutex> instance_lock(dynamic->mutex_, std::try_to_lock);
          if (!instance_lock.owns_lock()) { saw_busy = true; continue; }
          const bool hot = dynamic->hotAtLocked(coherent_seq_id) && dynamic->desiredCacheBytesLocked();
          if (warm_budget && hot != (phase == 1)) continue;
          dynamic->updateLeaseLocked(coherent_seq_id, warm_budget, critical, pressure.valid && pressure.reserve);
          // The requester is about to consume its own genuine reusable backing.
          // Never purge it immediately before allocate checks its FIFO.
          if (dynamic == pending_request) continue;
          const uint64_t cost = dynamic->allocationCostLocked();
          const uint64_t keep_names = cost ? dynamic->cache_credit_bytes_ / cost : 0;
          uint64_t bytes = 0, n = 0;
          while (dynamic->fifo.size() > keep_names && count < retired.size() &&
                 dynamic->fifo.front().will_free_at <= coherent_seq_id) {
            auto &entry = dynamic->fifo.front();
            bytes += entry.allocation.ptr() ? entry.allocation->census_bytes_ : 0;
            retired[count++] = std::move(entry.allocation);
            dynamic->fifo.pop_front();
            ++n;
          }
          if (n) {
            if (dynamic->fifo.empty()) dynamic->has_cached_names_.store(false, std::memory_order_release);
            dynamic->trimmed_last_ = true;
            if (dynamic->census_id_ < DYN_CENSUS_SLOTS) {
              g_dyn_stats[dynamic->census_id_].trimmed_n.fetch_add(n, std::memory_order_relaxed);
              g_dyn_stats[dynamic->census_id_].trimmed_bytes.fetch_add(bytes, std::memory_order_relaxed);
            }
            detached_bytes += bytes;
            detached_count += n;
          }
          if (n || (!dynamic->fifo.empty() && dynamic->census_coherent_ != coherent_seq_id))
            dynamic->updateCensusLocked(coherent_seq_id);
          // A single FIFO can exceed one stack batch. Resume that owner only
          // when it still has completed names beyond its unchanged allowance.
          if (count == retired.size() && dynamic->fifo.size() > keep_names &&
              dynamic->fifo.front().will_free_at <= coherent_seq_id)
            sweep.cursor.next = dynamic;
        }
        made_progress = made_progress || count != 0;
        finished = sweep.cursor.next == nullptr;
        // Busy skips remain nonblocking. After useful work/native releases,
        // retry once so a temporarily held instance can return its completed
        // storage. A persistently busy node cannot induce unbounded rescans.
        if (finished && saw_busy && made_progress && !retried_busy) {
          sweep.cursor.next = dynamicRegistryState().head;
          retried_busy = true;
          saw_busy = false;
          finished = sweep.cursor.next == nullptr;
        }
      }
      // Destroy the retired references after BOTH locks, before sampling. A
      // detached Rc is not physical headroom: other GPU/CPU owners may retain
      // its backing. One fresh sample per nonempty bounded batch feeds the
      // existing ordered controller, including upcoming growth and hysteresis.
      for (size_t i = 0; i < count; ++i) retired[i] = nullptr;
      if (count) pressure = memoryPressureSnapshot(true);
      // Recheck even after the final release batch: a newer emergency restarts
      // the cursor above; measured recovery stops ordinary eviction instead.
      if (finished && !count) break;
    }
  }
  if (detached_count) {
    g_trim_total_n.fetch_add(detached_count, std::memory_order_relaxed);
    g_trim_total_bytes.fetch_add(detached_bytes, std::memory_order_relaxed);
    const uint64_t report = dynamicRegistryState().reports.fetch_add(1, std::memory_order_relaxed);
    if (report < 4 || (report & 63) == 0) {
      const auto after = pressure; // Already sampled after the actual releases.
      ERR("[dynamic-memory-pressure-v1] policy=bounded-hot-v3 credit=constrained-fifo-v1 retention=early-headroom-v1 feedback=post-release-batch-v1 scan=registered-cursor-v2 storage=owner-heap-v1 texture-reclaim=retirement-epoch-v1 cache-detached=", detached_bytes,
          " entries=", detached_count, " coherent=", coherent_seq_id,
          " completed-retirement-epoch=", CompletedRetirementEpoch(),
          " warm-budget=", warm_budget, " available-before=", pressure_before.available,
          " available-after=", after.available, " available-after-valid=", after.valid, " physical-freed=unmeasured");
    }
  }
  return detached_bytes;
}

DynamicBuffer::DynamicBuffer(Buffer *buffer, Flags<BufferAllocationFlag> flags, uint64_t queue_domain) :
    buffer(buffer),
    flags_(flags),
    name_(buffer->current()),
    queue_domain_(queue_domain) {
  /* ml681 */
  g_live_dynbuf.created.fetch_add(1, std::memory_order_relaxed);   /* ml684 */
  census_id_ = g_dyn_next_id.fetch_add(1, std::memory_order_relaxed);
  if (census_id_ < DYN_CENSUS_SLOTS)
    g_dyn_stats[census_id_].length.store(buffer ? buffer->length() : 0, std::memory_order_relaxed);
  if (queue_domain_) {
    std::lock_guard<dxmt::mutex> registry_lock(dynamicRegistryState().mutex);
    registry_next_ = dynamicRegistryState().head;
    if (registry_next_) registry_next_->registry_prev_ = this;
    dynamicRegistryState().head = this;
  }
}

void
DynamicBuffer::incRef() {
  refcount_.fetch_add(1u, std::memory_order_acquire);
};

void
DynamicBuffer::decRef() {
  if (refcount_.fetch_sub(1u, std::memory_order_release) == 1u) {
    std::atomic_thread_fence(std::memory_order_acquire);
    if (queue_domain_) {
      // Remove before destructor begins: the registry pins the object lifetime.
      std::lock_guard<dxmt::mutex> registry_lock(dynamicRegistryState().mutex);
      for (auto *cursor = dynamicRegistryState().sweeps; cursor; cursor = cursor->active_next)
        if (cursor->next == this) cursor->next = registry_next_;
      if (registry_prev_) registry_prev_->registry_next_ = registry_next_;
      else dynamicRegistryState().head = registry_next_;
      if (registry_next_) registry_next_->registry_prev_ = registry_prev_;
      dynamicRegistryState().warm_cache_credit -= cache_credit_bytes_;
      cache_credit_bytes_ = 0;
    }
    if (census_id_ < DYN_CENSUS_SLOTS) {
      auto &st = g_dyn_stats[census_id_];
      st.depth.store(0, std::memory_order_relaxed);
      st.eligible_n.store(0, std::memory_order_relaxed);
      st.eligible_bytes.store(0, std::memory_order_relaxed);
      st.inelig_n.store(0, std::memory_order_relaxed);
      st.inelig_bytes.store(0, std::memory_order_relaxed);
      st.wfa_min.store(0, std::memory_order_relaxed);
      st.wfa_max.store(0, std::memory_order_relaxed);
    }
    g_live_dynbuf.destroyed.fetch_add(1, std::memory_order_relaxed);   /* ml684 */
    delete this;
  }
};

Rc<BufferAllocation>
DynamicBuffer::allocate(uint64_t coherent_seq_id, bool *out_minted_fresh) {
  Rc<BufferAllocation> pressure_reuse;
  std::unique_lock<dxmt::mutex> lock(mutex_, std::defer_lock);
  if (queue_domain_) {
    const auto pressure = memoryPressureSnapshot();
    EnsureWorkingSetLease(this, coherent_seq_id, pressure);
    const uint64_t upcoming = buffer ? buffer->length() : 0;
    if (pressure.needsReclaim(upcoming)) {
      // Reuse first: a completed name is already real backing. Do not purge it
      // and then treat this request as a fresh allocation under pressure.
      lock.lock();
      if (!fifo.empty() && fifo.front().will_free_at <= coherent_seq_id) {
        auto &entry = fifo.front();
        const uint64_t bytes = entry.allocation.ptr() ? entry.allocation->census_bytes_ : 0;
        const uint64_t seq = entry.will_free_at;
        const uint64_t age = std::min<uint64_t>(1024, coherent_seq_id - seq);
        reuse_age_ = std::max(age, (reuse_age_ * 7 + age) / 8);
        pressure_reuse = std::move(entry.allocation);
        fifo.pop_front();
        recordQueuePopLocked(bytes, seq);
      } else {
        lock.unlock();
        // Queue-owned suppression observes all allocation threads and is
        // invalidated by newly completed backing, unlike the former TLS stamp.
        TrimCompletedForQueue(queue_domain_, coherent_seq_id, false, this);
      }
    }
  }
  if (!lock.owns_lock()) lock.lock();
  noteRequestLocked(coherent_seq_id);
  // Keep the optional large rename cache free of per-draw census walks.
  if (dynKeepFor(buffer ? buffer->length() : 0) && census_coherent_ != coherent_seq_id)
    updateCensusLocked(coherent_seq_id);
  /* ml685 TRIM REGRET: did we release something and then immediately have to
   * allocate again? That -- not the raw churn count -- is what says the 64-entry
   * reserve is too tight. Cleared every call, set only by an actual trim. */
  const bool was_trimmed = trimmed_last_;
  trimmed_last_ = false;
  Rc<BufferAllocation> ret = std::move(pressure_reuse);
  for (;;) {
    if (ret.ptr()) break;
    if (fifo.empty()) {
      break;
    }
    auto entry = fifo.front();
    if (entry.will_free_at > coherent_seq_id) {
      break;
    }
    const uint64_t pop_bytes = entry.allocation.ptr() ? entry.allocation->census_bytes_ : 0;
    const uint64_t pop_seq = entry.will_free_at;
    const uint64_t age = coherent_seq_id - pop_seq;
    reuse_age_ = std::max<uint64_t>(std::min<uint64_t>(1024, age), (reuse_age_ * 7 + std::min<uint64_t>(1024, age)) / 8);
    ret = std::move(entry.allocation);
    fifo.pop_front();
    recordQueuePopLocked(pop_bytes, pop_seq);
    break;
  }
  /* ml681: walk the retained set while we already hold the lock. eligible vs
   * ineligible is the discriminator; min/max will_free_at shows whether the
   * tail is fenced by one burst or spread across many sequences. */
  /* ml685 DESIGN BUG, found by accident: this whole block -- INCLUDING THE TRIM
   * -- used to sit behind `census_id_ < DYN_CENSUS_SLOTS`. Allocator behaviour
   * was therefore decided by whether an object happened to fit in a DIAGNOSTIC
   * table. With the table at 512 the trim only ever saw tiny constant buffers,
   * freed nothing, and I read that as "nothing to free". Raising the table to
   * 8192 for observability silently switched the trim on for the instances that
   * held ~1GB, which is the entire reason memory dropped.
   *
   * The walk and the trim now run for EVERY instance; only the statistics are
   * gated. Behaviour must never depend on diagnostic capacity. */
  if (const uint32_t keep = dynKeepFor(buffer ? buffer->length() : 0)) {
    /* DXMT_DYN_KEEP: fifo is in non-decreasing will_free_at order, so
     * dropping from the front while the front is GPU-complete never touches a fenced
     * entry; O(dropped), no walk. */
    uint64_t freed = 0, freed_n = 0;
    while (fifo.size() > keep && fifo.front().will_free_at <= coherent_seq_id) {
      const QueueEntry &f = fifo.front();
      freed += f.allocation.ptr() ? f.allocation->census_bytes_ : 0;
      freed_n++;
      const uint64_t pop_bytes = f.allocation.ptr() ? f.allocation->census_bytes_ : 0;
      const uint64_t pop_seq = f.will_free_at;
      fifo.pop_front();
      recordQueuePopLocked(pop_bytes, pop_seq);
    }
    if (freed_n) {
      trimmed_last_ = true;
      g_trim_total_n.fetch_add(freed_n, std::memory_order_relaxed);
      g_trim_total_bytes.fetch_add(freed, std::memory_order_relaxed);
    }
    if (census_id_ < DYN_CENSUS_SLOTS)
      g_dyn_stats[census_id_].depth.store(fifo.size(), std::memory_order_relaxed);
  } else
  {
    census_coherent_ = coherent_seq_id;
    const bool stats = census_id_ < DYN_CENSUS_SLOTS;
    uint64_t en = 0, eb = 0, in_n = 0, in_b = 0, lo = ~0ull, hi = 0, dup = 0;
    const void *prev_seen[8] = {nullptr};
    unsigned pi = 0;
    for (const auto &e : fifo) {
      uint64_t bytes = e.allocation.ptr() ? e.allocation->census_bytes_ : 0;
      if (e.will_free_at <= coherent_seq_id) { en++; eb += bytes; }
      else                                   { in_n++; in_b += bytes; }
      if (e.will_free_at < lo) lo = e.will_free_at;
      if (e.will_free_at > hi) hi = e.will_free_at;
      for (unsigned k = 0; k < 8; k++)
        if (prev_seen[k] && prev_seen[k] == (const void *)e.allocation.ptr()) { dup++; break; }
      prev_seen[pi++ & 7] = (const void *)e.allocation.ptr();
    }
    if (stats) {
      DynStat &st = g_dyn_stats[census_id_];
      st.depth.store(fifo.size(), std::memory_order_relaxed);
      st.eligible_n.store(en, std::memory_order_relaxed);
      st.eligible_bytes.store(eb, std::memory_order_relaxed);
      st.inelig_n.store(in_n, std::memory_order_relaxed);
      st.inelig_bytes.store(in_b, std::memory_order_relaxed);
      st.wfa_min.store(lo == ~0ull ? 0 : lo, std::memory_order_relaxed);
      st.wfa_max.store(hi, std::memory_order_relaxed);
      if (dup) st.dup_ptrs.fetch_add(dup, std::memory_order_relaxed);
    }

    /* ml681 SAFE TRIM. Release only entries the GPU has demonstrably finished
     * with (will_free_at <= coherent_seq_id), and only the surplus beyond a
     * working reserve. Entries are pushed in non-decreasing will_free_at order,
     * so the eligible ones are exactly the front run -- stopping at the first
     * ineligible entry is what makes this safe.
     *
     * A blanket depth cap would be a use-after-free: an entry whose
     * will_free_at still exceeds coherent_seq_id can be in GPU use right now. */
    const uint64_t DYN_KEEP_ELIGIBLE = std::max<uint64_t>(64, allocationCostLocked() ? cache_credit_bytes_ / allocationCostLocked() : 0);
    if (en > DYN_KEEP_ELIGIBLE) {
      uint64_t drop = en - DYN_KEEP_ELIGIBLE, freed = 0, freed_n = 0;
      while (drop && !fifo.empty()) {
        const QueueEntry &f = fifo.front();
        if (f.will_free_at > coherent_seq_id) break;   /* never touch fenced */
        freed += f.allocation.ptr() ? f.allocation->census_bytes_ : 0;
        freed_n++;
        const uint64_t pop_bytes = f.allocation.ptr() ? f.allocation->census_bytes_ : 0;
        const uint64_t pop_seq = f.will_free_at;
        fifo.pop_front();
        recordQueuePopLocked(pop_bytes, pop_seq);
        drop--;
      }
      if (freed_n) {
        trimmed_last_ = true;                  /* ml685: for trim-regret */
        g_trim_total_n.fetch_add(freed_n, std::memory_order_relaxed);
        g_trim_total_bytes.fetch_add(freed, std::memory_order_relaxed);
        if (stats) {
          DynStat &st = g_dyn_stats[census_id_];
          st.trimmed_n.fetch_add(freed_n, std::memory_order_relaxed);
          st.trimmed_bytes.fetch_add(freed, std::memory_order_relaxed);
        }
      }
    }
  }

  /* ml684: report on SEQUENCE ADVANCEMENT, not only on memory high-water marks.
   * Every prior census fired on a rising HWM, so once the footprint plateaued
   * near jetsam the reports stopped -- exactly when the retained set was most
   * interesting. Sampling on the fence means the burst is observed while it is
   * happening. */
  {
    static std::atomic<uint64_t> last_reported{0};
    uint64_t lr = last_reported.load(std::memory_order_relaxed);
    if (coherent_seq_id >= lr + 30 &&
        last_reported.compare_exchange_strong(lr, coherent_seq_id, std::memory_order_relaxed))
      mem_census_report("seq");
  }

  /* ml680 */
  g_mem_census.dyn_seq_coherent.store(coherent_seq_id, std::memory_order_relaxed);
  g_mem_census.dyn_fifo_depth.store(fifo.size(), std::memory_order_relaxed);
  {
    uint64_t d = fifo.size(), mx = g_mem_census.dyn_fifo_depth_max.load(std::memory_order_relaxed);
    while (d > mx && !g_mem_census.dyn_fifo_depth_max.compare_exchange_weak(mx, d, std::memory_order_relaxed)) {}
    uint64_t cur = g_mem_census.dyn_seq_current.load(std::memory_order_relaxed);
    if (cur > coherent_seq_id) {
      uint64_t lag = cur - coherent_seq_id, lm = g_mem_census.dyn_seq_lag_max.load(std::memory_order_relaxed);
      while (lag > lm && !g_mem_census.dyn_seq_lag_max.compare_exchange_weak(lm, lag, std::memory_order_relaxed)) {}
    }
  }
  if (out_minted_fresh)
    *out_minted_fresh = !ret.ptr();
  if (!ret.ptr()) {
    g_mem_census.dyn_reuse_miss.fetch_add(1, std::memory_order_relaxed);
    if (was_trimmed) g_trim_regret.fetch_add(1, std::memory_order_relaxed);   /* ml685 */
    if (census_id_ < DYN_CENSUS_SLOTS) g_dyn_stats[census_id_].reuse_miss.fetch_add(1, std::memory_order_relaxed);
    ret = buffer->allocate(flags_, "DynamicBuffer::allocate");
  } else {
    g_mem_census.dyn_reuse_hit.fetch_add(1, std::memory_order_relaxed);
    if (census_id_ < DYN_CENSUS_SLOTS) {
      g_dyn_stats[census_id_].reuse_hit.fetch_add(1, std::memory_order_relaxed);
      g_dyn_stats[census_id_].pops.fetch_add(1, std::memory_order_relaxed);
    }
  }
  return ret;
}

void
DynamicBuffer::updateImmediateName(uint64_t current_seq_id, Rc<BufferAllocation> &&allocation, uint32_t suballocation, bool owned_by_command_list) {
  std::lock_guard<dxmt::mutex> lock(mutex_);
  g_mem_census.dyn_seq_current.store(current_seq_id, std::memory_order_relaxed);   /* ml680 */
  if (!owned_by_command_list_ && census_id_ < DYN_CENSUS_SLOTS)
    g_dyn_stats[census_id_].push_update.fetch_add(1, std::memory_order_relaxed);   /* ml681 */
  if (!owned_by_command_list_) {
    fifo.push_back(QueueEntry{.allocation = std::move(name_), .will_free_at = current_seq_id});
    recordQueuePushLocked();
  }
  name_ = std::move(allocation);
  name_suballocation_ = suballocation;
  owned_by_command_list_ = owned_by_command_list;
}

void
DynamicBuffer::recycle(uint64_t current_seq_id, Rc<BufferAllocation> &&allocation) {
  std::lock_guard<dxmt::mutex> lock(mutex_);
  if (owned_by_command_list_) {
    if (name_.ptr() == allocation.ptr()) {
      owned_by_command_list_ = false;
      auto _ = std::move(allocation);
      return;
    }
  }
  if (census_id_ < DYN_CENSUS_SLOTS)
    g_dyn_stats[census_id_].push_recycle.fetch_add(1, std::memory_order_relaxed);   /* ml681 */
  fifo.push_back(QueueEntry{.allocation = std::move(allocation), .will_free_at = current_seq_id});
  recordQueuePushLocked();
}

uint32_t
DynamicBuffer::nextSuballocation() {
  if (name_->hasSuballocatoin(name_suballocation_ + 1)) {
    return ++name_suballocation_;
  }
  return 0;
}

DynamicLinearTexture::DynamicLinearTexture(Texture *texture, Flags<TextureAllocationFlag> flags) :
    texture(texture),
    flags_(flags),
    name_(texture->current()) {}

void
DynamicLinearTexture::incRef() {
  refcount_.fetch_add(1u, std::memory_order_acquire);
};

void
DynamicLinearTexture::decRef() {
  if (refcount_.fetch_sub(1u, std::memory_order_release) == 1u)
    delete this;
};

Rc<TextureAllocation>
DynamicLinearTexture::allocate(uint64_t coherent_seq_id) {
  std::lock_guard<dxmt::mutex> lock(mutex_);
  Rc<TextureAllocation> ret;
  for (;;) {
    if (fifo.empty()) {
      break;
    }
    auto entry = fifo.front();
    if (entry.will_free_at > coherent_seq_id) {
      break;
    }
    ret = std::move(entry.allocation);
    fifo.pop_front();
    break;
  }
  if (!ret.ptr())
    ret = texture->allocate(flags_);
  return ret;
}

void
DynamicLinearTexture::updateImmediateName(uint64_t current_seq_id, Rc<TextureAllocation> &&allocation, bool owned_by_command_list) {
  std::lock_guard<dxmt::mutex> lock(mutex_);
  if (!owned_by_command_list_)
    fifo.push_back(QueueEntry{.allocation = std::move(name_), .will_free_at = current_seq_id});
  name_ = std::move(allocation);
  owned_by_command_list_ = owned_by_command_list;
}

void
DynamicLinearTexture::recycle(uint64_t current_seq_id, Rc<TextureAllocation> &&allocation) {
  std::lock_guard<dxmt::mutex> lock(mutex_);
  if (owned_by_command_list_) {
    if (name_.ptr() == allocation.ptr()) {
      owned_by_command_list_ = false;
      auto _ = std::move(allocation);
      return;
    }
  }
  fifo.push_back(QueueEntry{.allocation = std::move(allocation), .will_free_at = current_seq_id});
}

} // namespace dxmt
