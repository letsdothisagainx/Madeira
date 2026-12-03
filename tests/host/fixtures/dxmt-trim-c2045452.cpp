// Captured production TrimCompletedForQueue from c20454529f6204db71b641a63afd264b4b99e895.
uint64_t
DynamicBuffer::TrimCompletedForQueue(uint64_t queue_domain, uint64_t coherent_seq_id, bool critical,
                                     const DynamicBuffer *pending_request, uint64_t upcoming_bytes) {
  if (!queue_domain) return 0;
  const auto pressure = memoryPressureSnapshot();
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
  // Return cold/oversized leases before distributing the bounded hot credits.
  for (unsigned phase = 0; phase < (warm_budget ? 2u : 1u); ++phase) {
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
      // All native releases happen after BOTH locks, in a bounded stack batch.
      // Even the final batch can latch a newer emergency during its native
      // releases. Recheck once without revisiting any node; a critical upgrade
      // above restarts the cursor so previously retained hot names are drained.
      if (finished && !count) break;
    }
  }
  if (detached_count) {
    g_trim_total_n.fetch_add(detached_count, std::memory_order_relaxed);
    g_trim_total_bytes.fetch_add(detached_bytes, std::memory_order_relaxed);
    const uint64_t report = dynamicRegistryState().reports.fetch_add(1, std::memory_order_relaxed);
    if (report < 4 || (report & 63) == 0) {
      const auto after = memoryPressureSnapshot(true);
      ERR("[dynamic-memory-pressure-v1] policy=bounded-hot-v3 retention=early-headroom-v1 scan=registered-cursor-v2 storage=owner-heap-v1 cache-detached=", detached_bytes,
          " entries=", detached_count, " coherent=", coherent_seq_id,
          " warm-budget=", warm_budget, " available-before=", pressure.available,
          " available-after=", after.available, " available-after-valid=", after.valid, " physical-freed=unmeasured");
    }
  }
  return detached_bytes;
}
