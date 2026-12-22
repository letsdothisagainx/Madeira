#!/usr/bin/env python3
"""Stage queue-scoped, GPU-complete DynamicBuffer cache pressure reclamation."""
import argparse
import hashlib
import json
from pathlib import Path

FILES = (
    'src/dxmt/dxmt_dynamic.hpp',
    'src/dxmt/dxmt_dynamic.cpp',
    'src/d3d11/d3d11_buffer.cpp',
    'src/d3d11/d3d11_texture_dynamic.cpp',
    'src/dxmt/dxmt_buffer.cpp',
)


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError('DXMT dynamic memory input contract changed: ' + repr(old[:100]))
    return text.replace(old, new, 1)


# The overwhelming majority of observed renames fit in three entries.
# Keep the existing unbounded FIFO contract for long command lists.
RENAME_QUEUE = r'''  // Queue metadata only. Never copy a buffer or shorten its GPU lifetime.
  // Retain the oldest entries inline, even after a burst overflows. The
  // ordinary rename path therefore needs no separately allocated deque.
  class RenameQueue {
    static constexpr size_t capacity = 3;
    QueueEntry slots_[capacity]{};
    std::unique_ptr<std::deque<QueueEntry>> tail_;
    size_t head_ = 0;
    size_t count_ = 0;

    QueueEntry &at(size_t index) {
      return index < capacity ? slots_[(head_ + index) % capacity] : (*tail_)[index - capacity];
    }

  public:
    bool empty() const { return !count_; }
    size_t size() const { return count_; }
    QueueEntry &front() { return slots_[head_]; }
    QueueEntry &back() { return at(count_ - 1); }

    __attribute__((noinline)) void push_back(QueueEntry &&entry) {
      if (count_ < capacity) {
        at(count_) = std::move(entry);
      } else {
        if (!tail_) tail_ = std::make_unique<std::deque<QueueEntry>>();
        tail_->push_back(std::move(entry));
      }
      ++count_;
    }

    void pop_front() {
      if (count_ > capacity) {
        // The vacated slot becomes the newest inline entry. Move the
        // reference and its completion sequence together, exactly once.
        front() = std::move(tail_->front());
        tail_->pop_front();
      } else {
        front() = QueueEntry{};
      }
      head_ = (head_ + 1) % capacity;
      // Avoid re-allocating on 3 <-> 4 oscillation. Once drained, even a
      // formerly deep queue owns no dynamic storage.
      if (!--count_) tail_.reset();
    }

    // Census walks run under the existing instance lock in FIFO order.
    struct Iterator {
      RenameQueue *queue;
      size_t index;
      QueueEntry &operator*() const { return queue->at(index); }
      bool operator!=(const Iterator &rhs) const { return index != rhs.index; }
      Iterator &operator++() { ++index; return *this; }
    };
    Iterator begin() { return {this, 0}; }
    Iterator end() { return {this, count_}; }
  };
  RenameQueue fifo;'''


REGISTRY = r'''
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
    uint64_t domain = 0, coherent = 0, retirement_epoch = 0, warm_budget = 0, ticket = 0;
    bool critical = false, valid = false, complete = false, running = false;
  };
  dxmt::mutex mutex;
  DynamicBuffer *head = nullptr;
  SweepCursor *sweeps = nullptr;
  uint64_t warm_cache_credit = 0;
  // Subset of warm_cache_credit, never an additional allocation allowance.
  uint64_t small_credit = 0, small_domain = 0, small_epoch = 0, small_target = 0;
  std::array<SweepStamp, 4> completed_sweeps{};
  uint64_t sweep_victim = 0, sweep_ticket = 0;
  // Non-owning retry links are protected by this same registry mutex and
  // removed before delete. No raw owner pointer escapes a retry's locked phase.
  DynamicBuffer *incomplete_head = nullptr, *incomplete_tail = nullptr, *incomplete_cursor = nullptr;
  std::atomic<uint64_t> incomplete_count{0}, incomplete_reports{0};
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

uint64_t
DynamicBuffer::smallHotCreditLocked(uint64_t coherent_seq_id, uint64_t budget, uint64_t cost,
                                    uint64_t desired, uint64_t capacity) {
  // Under sustained pressure, a set of older medium names can own the entire
  // budget indefinitely. A hot small FIFO that actually misses credit asks
  // for room on the next ordinary pass. Protect only demonstrated demand,
  // capped at a quarter of the same budget. Do not walk or evict other owners.
  auto &registry = dynamicRegistryState();
  const bool same = registry.small_domain == queue_domain_;
  if (same && coherent_seq_id < registry.small_epoch) return capacity;
  const bool recent = same && coherent_seq_id - registry.small_epoch <= 8;
  if (cost <= 4096) {
    if (desired > capacity) {
      const uint64_t own = small_credit_owner_ ? cache_credit_bytes_ : 0;
      const uint64_t target = std::min(budget / 4, registry.small_credit - own + desired);
      registry.small_target = recent ? std::max(registry.small_target, target) : target;
      registry.small_domain = queue_domain_;
      registry.small_epoch = coherent_seq_id;
    }
  } else if (recent && cost <= budget / 4 && registry.small_target > registry.small_credit) {
    // Only medium owners in this queue yield. Never evict a multi-MiB name
    // for a few KiB. Free space and existing small grants count first.
    const uint64_t gap = registry.small_target - registry.small_credit;
    return capacity > gap ? capacity - gap : 0;
  }
  return capacity;
}

void
DynamicBuffer::updateLeaseLocked(uint64_t coherent_seq_id, uint64_t budget, bool critical, bool allow_new) {
  const bool hot = hotAtLocked(coherent_seq_id);
  // Emergency allowance still describes only names already in this FIFO;
  // no allocation or refill is authorized by a lease.
  uint64_t desired = hot && budget && (!critical || budget <= (uint64_t{4} << 20))
      ? desiredCacheBytesLocked() : 0;
  const uint64_t others = dynamicRegistryState().warm_cache_credit - cache_credit_bytes_;
  uint64_t capacity = budget > others ? budget - others : 0;
  const uint64_t cost = allocationCostLocked();
  // A small effective budget must cover owned FIFO backing, not absent names
  // from rounded peak demand. Bound before multiplying: no overflow or new walk.
  // Current/in-flight/GPU ownership and completion checks remain unchanged.
  if (budget <= (uint64_t{4} << 20) && cost)
    desired = std::min<uint64_t>(fifo.size(), desired / cost) * cost;
  if (allow_new && !critical && budget == (uint64_t{4} << 20) && desired)
    capacity = smallHotCreditLocked(coherent_seq_id, budget, cost, desired, capacity);
  const uint64_t candidate = std::min(desired, allow_new ? capacity : cache_credit_bytes_);
  const uint64_t grant = cost ? (candidate / cost) * cost : 0;
  if (small_credit_owner_) dynamicRegistryState().small_credit -= cache_credit_bytes_;
  small_credit_owner_ = grant && cost <= 4096;
  if (small_credit_owner_) dynamicRegistryState().small_credit += grant;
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

void
DynamicBuffer::MarkIncompleteLocked(DynamicBuffer *dynamic) {
  auto &registry = dynamicRegistryState();
  for (auto &stamp : registry.completed_sweeps)
    if (stamp.valid && stamp.domain == dynamic->queue_domain_) stamp.complete = false;
  if (dynamic->incomplete_pending_) return;
  dynamic->incomplete_pending_ = true;
  dynamic->incomplete_prev_ = registry.incomplete_tail;
  dynamic->incomplete_next_ = nullptr;
  if (registry.incomplete_tail) registry.incomplete_tail->incomplete_next_ = dynamic;
  else registry.incomplete_head = dynamic;
  registry.incomplete_tail = dynamic;
  if (!registry.incomplete_cursor) registry.incomplete_cursor = dynamic;
  registry.incomplete_count.fetch_add(1, std::memory_order_release);
}

void
DynamicBuffer::ClearIncompleteLocked(DynamicBuffer *dynamic) {
  if (!dynamic->incomplete_pending_) return;
  auto &registry = dynamicRegistryState();
  if (dynamic->incomplete_prev_) dynamic->incomplete_prev_->incomplete_next_ = dynamic->incomplete_next_;
  else registry.incomplete_head = dynamic->incomplete_next_;
  if (dynamic->incomplete_next_) dynamic->incomplete_next_->incomplete_prev_ = dynamic->incomplete_prev_;
  else registry.incomplete_tail = dynamic->incomplete_prev_;
  if (registry.incomplete_cursor == dynamic)
    registry.incomplete_cursor = dynamic->incomplete_next_ ? dynamic->incomplete_next_ : registry.incomplete_head;
  dynamic->incomplete_pending_ = false;
  dynamic->incomplete_prev_ = dynamic->incomplete_next_ = nullptr;
  if (registry.incomplete_count.fetch_sub(1, std::memory_order_acq_rel) == 1) {
    registry.incomplete_cursor = nullptr;
    for (auto &stamp : registry.completed_sweeps)
      if (stamp.valid && !stamp.running) stamp.complete = true;
  }
}

bool
DynamicBuffer::retireCompletedLocked(uint64_t coherent_seq_id, uint64_t warm_budget, bool critical,
    bool allow_new, const DynamicBuffer *pending_request, Rc<BufferAllocation> *retired,
    size_t &count, size_t capacity, uint64_t &detached_bytes, uint64_t &detached_count, bool refresh_census) {
  updateLeaseLocked(coherent_seq_id, warm_budget, critical, allow_new);
  // The requester is about to consume its own genuine reusable backing.
  // Never purge it immediately before allocate checks its FIFO.
  if (this == pending_request) return false;
  const uint64_t cost = allocationCostLocked();
  const uint64_t keep_names = cost ? cache_credit_bytes_ / cost : 0;
  uint64_t bytes = 0, n = 0;
  while (fifo.size() > keep_names && count < capacity &&
         fifo.front().will_free_at <= coherent_seq_id) {
    auto &entry = fifo.front();
    const uint64_t entry_bytes = entry.allocation.ptr() ? entry.allocation->census_bytes_ : 0;
    const uint64_t retired_at = entry.will_free_at;
    bytes += entry_bytes;
    retired[count++] = std::move(entry.allocation);
    fifo.pop_front();
    // Keep the existing per-owner census reference frontier on bounded
    // retries. Per-pop accounting is constant work; advancing that census
    // would walk the entire remaining FIFO under the instance lock.
    if (!refresh_census) recordQueuePopLocked(entry_bytes, retired_at);
    ++n;
  }
  if (n) {
    if (fifo.empty()) has_cached_names_.store(false, std::memory_order_release);
    trimmed_last_ = true;
    if (census_id_ < DYN_CENSUS_SLOTS) {
      g_dyn_stats[census_id_].trimmed_n.fetch_add(n, std::memory_order_relaxed);
      g_dyn_stats[census_id_].trimmed_bytes.fetch_add(bytes, std::memory_order_relaxed);
    }
    detached_bytes += bytes;
    detached_count += n;
  }
  if (refresh_census && (n || (!fifo.empty() && census_coherent_ != coherent_seq_id)))
    updateCensusLocked(coherent_seq_id);

  return count == capacity && fifo.size() > keep_names && fifo.front().will_free_at <= coherent_seq_id;
}

uint64_t
DynamicBuffer::RetryIncompleteForQueue(uint64_t queue_domain, uint64_t coherent_seq_id, bool critical,
    const DynamicBuffer *pending_request, uint64_t upcoming_bytes) {
  auto &registry = dynamicRegistryState();
  if (!queue_domain || !registry.incomplete_count.load(std::memory_order_acquire)) return 0;
  auto pressure = memoryPressureSnapshot();
  uint64_t detached_bytes = 0, detached_count = 0, remaining = 0;
  size_t probes = 0;
  std::array<Rc<BufferAllocation>, 64> retired;
  size_t count = 0;
  {
    std::lock_guard<dxmt::mutex> registry_lock(registry.mutex);
    const uint64_t request_bytes = pending_request && pending_request->buffer ? pending_request->buffer->length() : 0;
    const auto decision = pressureDecisionLocked(pressure, std::max(upcoming_bytes, request_bytes));
    const bool force_critical = critical;
    critical = critical || decision.critical;
    if (!critical && !decision.reclaim) return 0;
    const uint64_t warm_budget = dynamicWarmBudgetLocked(pressure, decision, force_critical);
    const size_t limit = std::min<uint64_t>(16, registry.incomplete_count.load(std::memory_order_relaxed));
    // Round robin across only incomplete owners. Even foreign owners and busy
    // probes consume the fixed limit. A persistent busy node cannot cause an
    // unrestricted registry walk, a sleep, or a same-call retry loop.
    while (probes < limit && count < retired.size() && registry.incomplete_cursor) {
      auto *dynamic = registry.incomplete_cursor;
      registry.incomplete_cursor = dynamic->incomplete_next_ ? dynamic->incomplete_next_ : registry.incomplete_head;
      ++probes;
      if (dynamic->queue_domain_ != queue_domain) continue;
      std::unique_lock<dxmt::mutex> instance_lock(dynamic->mutex_, std::try_to_lock);
      if (!instance_lock.owns_lock()) continue;
      const bool more = dynamic->retireCompletedLocked(coherent_seq_id, warm_budget, critical,
          pressure.valid && pressure.reserve, pending_request, retired.data(), count, retired.size(),
          detached_bytes, detached_count, false);
      if (!more) ClearIncompleteLocked(dynamic);
    }
    remaining = registry.incomplete_count.load(std::memory_order_relaxed);
  }
  // No owner/cursor pointer is used after the registry lock. Rc destruction,
  // Metal/native finalizers and resampling occur outside BOTH cache locks.
  for (size_t i = 0; i < count; ++i) retired[i] = nullptr;
  if (count) pressure = memoryPressureSnapshot(true);
  if (detached_count) {
    g_trim_total_n.fetch_add(detached_count, std::memory_order_relaxed);
    g_trim_total_bytes.fetch_add(detached_bytes, std::memory_order_relaxed);
  }
  if (probes && registry.incomplete_reports.fetch_add(1, std::memory_order_relaxed) < 8)
    ERR("[incomplete-reclaim-v1] policy=bounded-owner-retry-v1 domain=", queue_domain,
        " coherent=", coherent_seq_id, " probes=", probes, " incomplete-owners=", remaining,
        " detached-capacity=", detached_bytes, " available-after=", pressure.available,
        " available-valid=", pressure.valid, " physical-freed=unmeasured census-frontier=per-owner-preserved");
  return detached_bytes;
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
  uint64_t warm_budget = 0, sweep_ticket = 0;
  bool retry_incomplete = false;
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
        (stamp->critical || !critical) && stamp->warm_budget <= warm_budget) {
      if (stamp->complete || stamp->running) return 0;
      retry_incomplete = true;
    }
    if (!retry_incomplete) {
      sweep_ticket = ++registry.sweep_ticket;
      *stamp = {queue_domain, coherent_seq_id, epoch, warm_budget, sweep_ticket, critical, true, false, true};
    }
  }
  if (retry_incomplete)
    return RetryIncompleteForQueue(queue_domain, coherent_seq_id, force_critical, pending_request, upcoming_bytes);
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
          if (!instance_lock.owns_lock()) { saw_busy = true; MarkIncompleteLocked(dynamic); continue; }
          const bool hot = dynamic->hotAtLocked(coherent_seq_id) && dynamic->desiredCacheBytesLocked();
          if (warm_budget && hot != (phase == 1)) continue;
          const bool more = dynamic->retireCompletedLocked(coherent_seq_id, warm_budget, critical,
              pressure.valid && pressure.reserve, pending_request, retired.data(), count, retired.size(),
              detached_bytes, detached_count);
          if (more) {
            MarkIncompleteLocked(dynamic);
            sweep.cursor.next = dynamic;
          } else ClearIncompleteLocked(dynamic);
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
  {
    auto &registry = dynamicRegistryState();
    std::lock_guard<dxmt::mutex> registry_lock(registry.mutex);
    for (auto &stamp : registry.completed_sweeps) {
      if (stamp.domain != queue_domain || stamp.ticket != sweep_ticket) continue;
      stamp.running = false;
      stamp.complete = !recovered && !registry.incomplete_count.load(std::memory_order_relaxed);
    }
  }
  if (detached_count) {
    g_trim_total_n.fetch_add(detached_count, std::memory_order_relaxed);
    g_trim_total_bytes.fetch_add(detached_bytes, std::memory_order_relaxed);
    const uint64_t report = dynamicRegistryState().reports.fetch_add(1, std::memory_order_relaxed);
    if (report < 4 || (report & 63) == 0) {
      const auto after = pressure; // Already sampled after the actual releases.
      ERR("[dynamic-memory-pressure-v1] policy=bounded-hot-v3 credit=constrained-fifo-v1 retention=early-headroom-v1 feedback=post-release-batch-v1 scan=registered-cursor-v2 storage=owner-heap-v1 texture-reclaim=retirement-epoch-v1 metadata=inline-rename-v1 priority=small-hot-v1 incomplete=bounded-owner-retry-v1 cache-detached=", detached_bytes,
          " entries=", detached_count, " coherent=", coherent_seq_id,
          " completed-retirement-epoch=", CompletedRetirementEpoch(),
          " warm-budget=", warm_budget, " available-before=", pressure_before.available,
          " available-after=", after.available, " available-after-valid=", after.valid, " physical-freed=unmeasured");
    }
  }
  return detached_bytes;
}
'''


def stage_file(path, source):
    if '[dynamic-memory-pressure-v' in source or 'TrimCompletedForQueue' in source:
        raise ValueError('dynamic memory input is already staged')
    if path == FILES[0]:
        source = replace_once(source, '#include <deque>', '#include <deque>\n#include <memory>\n#include <utility>')
        source = replace_once(source, '''  /* ml681: a deque, not a queue, purely so the retained set can be WALKED --
   * eligible vs ineligible cannot be separated without iterating, and that
   * distinction is the whole question. FIFO discipline is unchanged
   * (push_back / pop_front). */
  std::deque<QueueEntry> fifo;''', RENAME_QUEUE)
        source = replace_once(source, 'class DynamicBuffer {', 'struct MemoryPressureSnapshot;\n\nclass DynamicBuffer {')
        source = replace_once(source,
            '  DynamicBuffer(Buffer *buffer, Flags<BufferAllocationFlag> flags);',
            '''  DynamicBuffer(Buffer *buffer, Flags<BufferAllocationFlag> flags, uint64_t queue_domain = 0);

  // Drops only this queue's GPU-complete cached names. Returned bytes are
  // detached cache capacity; other allocation owners can still retain backing.
  // Invalidates a texture caller's duplicate-sweep stamp when already-complete
  // backing is returned at an unchanged GPU frontier. Identity/eligibility and
  // all actual release decisions remain in the queue-owned registry.
  static uint64_t CompletedRetirementEpoch();
  // At most16 owner probes and64 detached references, including foreign skips.
  // A retry never walks the full registry or waits for an instance mutex.
  static uint64_t RetryIncompleteForQueue(uint64_t queue_domain, uint64_t coherent_seq_id, bool critical = false, const DynamicBuffer *pending_request = nullptr, uint64_t upcoming_bytes = 0);
  static uint64_t TrimCompletedForQueue(uint64_t queue_domain, uint64_t coherent_seq_id, bool critical = false, const DynamicBuffer *pending_request = nullptr, uint64_t upcoming_bytes = 0);''')
        source = replace_once(source,
            '  bool trimmed_last_ = false;      /* ml685: trim-regret latch */',
            '''  bool trimmed_last_ = false;      /* ml685: trim-regret latch */
  const uint64_t queue_domain_ = 0;
  DynamicBuffer *registry_prev_ = nullptr;
  DynamicBuffer *registry_next_ = nullptr;
  DynamicBuffer *incomplete_prev_ = nullptr, *incomplete_next_ = nullptr;
  uint64_t census_coherent_ = 0;
  std::atomic<bool> has_cached_names_{false};
  std::atomic<bool> lease_pending_{false};
  bool incomplete_pending_ = false; // share the existing flag padding
  bool small_credit_owner_ = false;
  uint64_t cache_credit_bytes_ = 0;
  uint64_t request_epoch_ = 0, lease_attempt_epoch_ = ~0ull;
  uint64_t request_gap_ = 1, reuse_age_ = 0;
  uint32_t request_count_ = 0, epoch_demand_ = 0, peak_demand_ = 1;
  static void MarkIncompleteLocked(DynamicBuffer *);
  static void ClearIncompleteLocked(DynamicBuffer *);
  bool retireCompletedLocked(uint64_t coherent_seq_id, uint64_t warm_budget, bool critical,
      bool allow_new, const DynamicBuffer *pending_request, Rc<BufferAllocation> *retired,
      size_t &count, size_t capacity, uint64_t &detached_bytes, uint64_t &detached_count, bool refresh_census = true);
  uint64_t allocationCostLocked() const;
  void noteRequestLocked(uint64_t coherent_seq_id);
  bool hotAtLocked(uint64_t coherent_seq_id) const;
  uint64_t desiredCacheBytesLocked() const;
  __attribute__((noinline)) uint64_t smallHotCreditLocked(uint64_t coherent_seq_id, uint64_t budget, uint64_t cost,
                                                        uint64_t desired, uint64_t capacity);
  __attribute__((noinline)) void updateLeaseLocked(uint64_t coherent_seq_id, uint64_t budget, bool critical, bool allow_new);
  static void EnsureWorkingSetLease(DynamicBuffer *, uint64_t coherent_seq_id, const MemoryPressureSnapshot &);
  void updateCensusLocked(uint64_t coherent_seq_id);
  void recordQueuePushLocked();
  void recordQueuePopLocked(uint64_t bytes, uint64_t will_free_at);''')
    elif path == FILES[1]:
        source = replace_once(source, '#include <algorithm>', '#include <algorithm>\n#include <array>\n#include <memory>\n#include "memory_pressure.hpp"')
        source = replace_once(source, '\nDynamicBuffer::DynamicBuffer(', '\n' + REGISTRY + '\nDynamicBuffer::DynamicBuffer(')
        source = replace_once(source,
            'DynamicBuffer::DynamicBuffer(Buffer *buffer, Flags<BufferAllocationFlag> flags) :',
            'DynamicBuffer::DynamicBuffer(Buffer *buffer, Flags<BufferAllocationFlag> flags, uint64_t queue_domain) :')
        source = replace_once(source,
            '    name_(buffer->current()) {',
            '    name_(buffer->current()),\n    queue_domain_(queue_domain) {')
        source = replace_once(source,
            '    g_dyn_stats[census_id_].length.store(buffer ? buffer->length() : 0, std::memory_order_relaxed);\n}',
            '''    g_dyn_stats[census_id_].length.store(buffer ? buffer->length() : 0, std::memory_order_relaxed);
  if (queue_domain_) {
    std::lock_guard<dxmt::mutex> registry_lock(dynamicRegistryState().mutex);
    registry_next_ = dynamicRegistryState().head;
    if (registry_next_) registry_next_->registry_prev_ = this;
    dynamicRegistryState().head = this;
  }
}''')
        source = replace_once(source,
            '    g_live_dynbuf.destroyed.fetch_add(1, std::memory_order_relaxed);   /* ml684 */\n    delete this;',
            '''    std::atomic_thread_fence(std::memory_order_acquire);
    if (queue_domain_) {
      // Remove before destructor begins: the registry pins the object lifetime.
      std::lock_guard<dxmt::mutex> registry_lock(dynamicRegistryState().mutex);
      ClearIncompleteLocked(this);
      for (auto *cursor = dynamicRegistryState().sweeps; cursor; cursor = cursor->active_next)
        if (cursor->next == this) cursor->next = registry_next_;
      if (registry_prev_) registry_prev_->registry_next_ = registry_next_;
      else dynamicRegistryState().head = registry_next_;
      if (registry_next_) registry_next_->registry_prev_ = registry_prev_;
      dynamicRegistryState().warm_cache_credit -= cache_credit_bytes_;
      if (small_credit_owner_) dynamicRegistryState().small_credit -= cache_credit_bytes_;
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
    delete this;''')
        source = replace_once(source,
            'DynamicBuffer::allocate(uint64_t coherent_seq_id, bool *out_minted_fresh) {\n  std::lock_guard<dxmt::mutex> lock(mutex_);',
            '''DynamicBuffer::allocate(uint64_t coherent_seq_id, bool *out_minted_fresh) {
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
    updateCensusLocked(coherent_seq_id);''')
        buffer_source, linear_source = source.split('DynamicLinearTexture::DynamicLinearTexture', 1)
        buffer_source = replace_once(buffer_source,
            '  Rc<BufferAllocation> ret;\n  for (;;) {',
            '  Rc<BufferAllocation> ret = std::move(pressure_reuse);\n  for (;;) {\n    if (ret.ptr()) break;')
        buffer_source = replace_once(buffer_source,
            '    ret = std::move(entry.allocation);\n    fifo.pop_front();\n    break;',
            '''    const uint64_t pop_bytes = entry.allocation.ptr() ? entry.allocation->census_bytes_ : 0;
    const uint64_t pop_seq = entry.will_free_at;
    const uint64_t age = coherent_seq_id - pop_seq;
    reuse_age_ = std::max<uint64_t>(std::min<uint64_t>(1024, age), (reuse_age_ * 7 + std::min<uint64_t>(1024, age)) / 8);
    ret = std::move(entry.allocation);
    fifo.pop_front();
    recordQueuePopLocked(pop_bytes, pop_seq);
    break;''')
        buffer_source = replace_once(buffer_source,
            '    enum { DYN_KEEP_ELIGIBLE = 64 };',
            '    const uint64_t DYN_KEEP_ELIGIBLE = std::max<uint64_t>(64, allocationCostLocked() ? cache_credit_bytes_ / allocationCostLocked() : 0);')
        buffer_source = replace_once(buffer_source,
            '    const bool stats = census_id_ < DYN_CENSUS_SLOTS;',
            '    census_coherent_ = coherent_seq_id;\n    const bool stats = census_id_ < DYN_CENSUS_SLOTS;')
        buffer_source = replace_once(buffer_source,
            '      freed_n++;\n      fifo.pop_front();',
            '''      freed_n++;
      const uint64_t pop_bytes = f.allocation.ptr() ? f.allocation->census_bytes_ : 0;
      const uint64_t pop_seq = f.will_free_at;
      fifo.pop_front();
      recordQueuePopLocked(pop_bytes, pop_seq);''')
        buffer_source = replace_once(buffer_source,
            '        freed_n++;\n        fifo.pop_front();',
            '''        freed_n++;
        const uint64_t pop_bytes = f.allocation.ptr() ? f.allocation->census_bytes_ : 0;
        const uint64_t pop_seq = f.will_free_at;
        fifo.pop_front();
        recordQueuePopLocked(pop_bytes, pop_seq);''')
        buffer_source = replace_once(buffer_source,
            '  if (!owned_by_command_list_)\n    fifo.push_back(QueueEntry{.allocation = std::move(name_), .will_free_at = current_seq_id});',
            '''  if (!owned_by_command_list_) {
    fifo.push_back(QueueEntry{.allocation = std::move(name_), .will_free_at = current_seq_id});
    recordQueuePushLocked();
  }''')
        source = buffer_source + 'DynamicLinearTexture::DynamicLinearTexture' + linear_source
        source = replace_once(source,
            '  fifo.push_back(QueueEntry{.allocation = std::move(allocation), .will_free_at = current_seq_id});\n}\n\nuint32_t\nDynamicBuffer::nextSuballocation',
            '  fifo.push_back(QueueEntry{.allocation = std::move(allocation), .will_free_at = current_seq_id});\n  recordQueuePushLocked();\n}\n\nuint32_t\nDynamicBuffer::nextSuballocation')
    elif path == FILES[2]:
        source = replace_once(source, 'new DynamicBuffer(buffer_.ptr(), flags);',
            'new DynamicBuffer(buffer_.ptr(), flags, device->GetDXMTDevice().queue().memoryDomain());')
    elif path == FILES[3]:
        source = replace_once(source, 'new DynamicBuffer(subresource.buffer.ptr(), buffer_flags);',
            'new DynamicBuffer(subresource.buffer.ptr(), buffer_flags, pDevice->GetDXMTDevice().queue().memoryDomain());')
    elif path == FILES[4]:
        source = replace_once(source,
            '  if (placed_buffer) {\n    wsi::aligned_free(placed_buffer);',
            '''  if (placed_buffer) {
    // Metal references can synchronously drain CPU-placed writes on release.
    // Release derived views and the native buffer before its caller-owned pages.
    cached_view_.clear();
    obj_ = nullptr;
    wsi::aligned_free(placed_buffer);''')
    return source


STAGES = {path: (lambda source, path=path: stage_file(path, source)) for path in FILES}


def stage(source_dir, output_dir):
    rows = []
    for path in FILES:
        data = (source_dir / path).read_bytes()
        staged = stage_file(path, data.decode()).encode()
        target = output_dir / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(staged)
        rows.append({'path': path, 'source_sha256': hashlib.sha256(data).hexdigest(),
                     'output_sha256': hashlib.sha256(staged).hexdigest()})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args()
    if args.source_dir.resolve() == args.output_dir.resolve():
        parser.error('vendor input must remain immutable')
    print(json.dumps({'stage': 'dxmt-dynamic-memory-v1', 'files': stage(args.source_dir, args.output_dir)}))


if __name__ == '__main__':
    main()
