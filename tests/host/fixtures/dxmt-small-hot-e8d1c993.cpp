// Actual staged method from Madeira e8d1c993, before the small-owner demand share.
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
