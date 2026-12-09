bool
ResourceInitializer::prepareUploadLocked(size_t size) {
  // Most initial mip/slice uploads fit backing already owned by this ring.
  // That reuse needs no fresh native pressure or event call: the cached
  // completion frontier is conservative, and appending to the current tail
  // cannot overwrite bytes referenced by an earlier GPU upload. Sampling a
  // Metal shared event for every tiny mip otherwise crosses the PE/native
  // boundary thousands of times even though no new storage can be allocated.
  size_t growth = gpu_command_heap_allocator.allocation_growth(
      cached_coherent_seq_id, size, kResourceInitializerGpuUploadHeapAlignment, texture_upload_minimum_);
  if (!growth)
    return true;
  // Only a genuine capacity miss refreshes GPU completion. Recheck after
  // observing the real event: a formerly pending FIFO block may now be
  // reusable, without a wait, trim, new backing or physical-budget charge.
  cached_coherent_seq_id = std::max(cached_coherent_seq_id, upload_queue_event_.signaledValue());
  growth = gpu_command_heap_allocator.allocation_growth(
      cached_coherent_seq_id, size, kResourceInitializerGpuUploadHeapAlignment, texture_upload_minimum_);
  if (!growth)
    return true;
  const auto pressure = memoryPressureSnapshot();
  if (!texture_upload_limit_ && (!pressure.valid || !pressure.needsReclaim(growth)))
    return true; // Unknown pressure is not an invented limit or GPU completion.
  if (!idle())
    flushInternal();
  const uint64_t submitted = current_seq_id_ - 1;
  if (submitted > cached_coherent_seq_id) {
    // This is ONLY the private upload queue's GPU-signalled event, never the
    // main encoder's CPU fence. A failed GPU command may never signal: one
    // bounded wait avoids a deadlock or an endless memory-pressure loop.
    uint64_t wait_ms=50;
    if (texture_upload_limit_) {
      const auto now=std::chrono::steady_clock::now();
      if (texture_upload_wait_deadline_==std::chrono::steady_clock::time_point{})
        texture_upload_wait_deadline_=now+std::chrono::milliseconds(50);
      if (now>=texture_upload_wait_deadline_) return false;
      wait_ms=std::max<int64_t>(1,std::chrono::duration_cast<std::chrono::milliseconds>(texture_upload_wait_deadline_-now).count());
    }
    upload_queue_event_.waitUntilSignaledValue(submitted, wait_ms);
  }
  refreshCompletedLocked(true);
  if (texture_upload_limit_) {
    growth = gpu_command_heap_allocator.allocation_growth(
        cached_coherent_seq_id, size, kResourceInitializerGpuUploadHeapAlignment, texture_upload_minimum_);
    if (texture_upload_spent_ > texture_upload_budget_ ||
        growth > texture_upload_budget_ - texture_upload_spent_)
      return false; // Real GPU completion did not make the charged block reusable.
  }
  // The ordinary allocator must still provide genuine backing or fail. Live
  // textures are never evicted and unmet pressure never fabricates success.
  return true;
}
