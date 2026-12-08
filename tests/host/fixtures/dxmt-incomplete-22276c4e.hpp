#pragma once
#include "dxmt_buffer.hpp"
#include "dxmt_texture.hpp"
#include <deque>

namespace dxmt {

struct MemoryPressureSnapshot;

class DynamicBuffer {
public:
  void incRef();
  void decRef();

  // out_minted_fresh, when given, reports whether the FIFO had nothing retired
  // to hand back and a new allocation had to be minted. Worth distinguishing
  // because the two outcomes differ in CONTENT, not just in cost: a recycled
  // allocation still holds the bytes it was last written with, while a fresh
  // one comes up zeroed. Anything that reads such a buffer before its upload
  // lands therefore renders last frame's data in the recycled case and nothing
  // at all in the fresh case, so the fresh rate bounds how often that class of
  // mistake can be visible.
  Rc<BufferAllocation> allocate(uint64_t coherent_seq_id, bool *out_minted_fresh = nullptr);
  void updateImmediateName(uint64_t current_seq_id, Rc<BufferAllocation> &&allocation, uint32_t suballocation, bool owned_by_command_list);
  void recycle(uint64_t current_seq_id, Rc<BufferAllocation> &&allocation);
  uint32_t nextSuballocation();

  Rc<BufferAllocation>
  immediateName() {
    return name_;
  }

  uint32_t
  immediateSuballocation() {
    return name_suballocation_;
  }

  void *
  immediateMappedMemory() {
    return name_->mappedMemory(name_suballocation_);
  }

  DynamicBuffer(Buffer *buffer, Flags<BufferAllocationFlag> flags, uint64_t queue_domain = 0);

  // Drops only this queue's GPU-complete cached names. Returned bytes are
  // detached cache capacity; other allocation owners can still retain backing.
  // Invalidates a texture caller's duplicate-sweep stamp when already-complete
  // backing is returned at an unchanged GPU frontier. Identity/eligibility and
  // all actual release decisions remain in the queue-owned registry.
  static uint64_t CompletedRetirementEpoch();
  static uint64_t TrimCompletedForQueue(uint64_t queue_domain, uint64_t coherent_seq_id, bool critical = false, const DynamicBuffer *pending_request = nullptr, uint64_t upcoming_bytes = 0);

  struct QueueEntry {
    Rc<BufferAllocation> allocation;
    uint64_t will_free_at;
  };

  /**
   * readonly
   */
  Buffer *buffer;

private:
  Flags<BufferAllocationFlag> flags_;
  std::atomic<uint32_t> refcount_ = {0u};
  /* ml681: a deque, not a queue, purely so the retained set can be WALKED --
   * eligible vs ineligible cannot be separated without iterating, and that
   * distinction is the whole question. FIFO discipline is unchanged
   * (push_back / pop_front). */
  std::deque<QueueEntry> fifo;
public:
  uint32_t census_id_ = 0;      /* ml681: index into the per-instance stats */
private:
  dxmt::mutex mutex_;
  Rc<BufferAllocation> name_;
  uint32_t name_suballocation_ = 0;
  bool owned_by_command_list_ = false;
  bool trimmed_last_ = false;      /* ml685: trim-regret latch */
  const uint64_t queue_domain_ = 0;
  DynamicBuffer *registry_prev_ = nullptr;
  DynamicBuffer *registry_next_ = nullptr;
  uint64_t census_coherent_ = 0;
  std::atomic<bool> has_cached_names_{false};
  std::atomic<bool> lease_pending_{false};
  uint64_t cache_credit_bytes_ = 0;
  uint64_t request_epoch_ = 0, lease_attempt_epoch_ = ~0ull;
  uint64_t request_gap_ = 1, reuse_age_ = 0;
  uint32_t request_count_ = 0, epoch_demand_ = 0, peak_demand_ = 1;
  uint64_t allocationCostLocked() const;
  void noteRequestLocked(uint64_t coherent_seq_id);
  bool hotAtLocked(uint64_t coherent_seq_id) const;
  uint64_t desiredCacheBytesLocked() const;
  void updateLeaseLocked(uint64_t coherent_seq_id, uint64_t budget, bool critical, bool allow_new);
  static void EnsureWorkingSetLease(DynamicBuffer *, uint64_t coherent_seq_id, const MemoryPressureSnapshot &);
  void updateCensusLocked(uint64_t coherent_seq_id);
  void recordQueuePushLocked();
  void recordQueuePopLocked(uint64_t bytes, uint64_t will_free_at);
};

class DynamicLinearTexture {
public:
  void incRef();
  void decRef();

  Rc<TextureAllocation> allocate(uint64_t coherent_seq_id);
  void updateImmediateName(uint64_t current_seq_id, Rc<TextureAllocation> &&allocation, bool owned_by_command_list);
  void recycle(uint64_t current_seq_id, Rc<TextureAllocation> &&allocation);

  Rc<TextureAllocation>
  immediateName() {
    return name_;
  };

  void *
  mappedMemory() {
    return name_->mappedMemory;
  }

  DynamicLinearTexture(Texture *buffer, Flags<TextureAllocationFlag> flags);

  struct QueueEntry {
    Rc<TextureAllocation> allocation;
    uint64_t will_free_at;
  };
  /**
   * readonly
   */
  Texture *texture;

private:
  Flags<TextureAllocationFlag> flags_;
  std::atomic<uint32_t> refcount_ = {0u};
  std::deque<QueueEntry> fifo;
  dxmt::mutex mutex_;
  Rc<TextureAllocation> name_;
  bool owned_by_command_list_ = false;
};

} // namespace dxmt
