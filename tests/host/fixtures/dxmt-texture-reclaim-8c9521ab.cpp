// Frozen production helper from 8c9521abba34847b7ced013eabee84f4738f3332.
static void
ReclaimTextureGrowth(CommandQueue &queue, uint64_t bytes, bool release_warm = false,
                     bool allocation_denied = false) {
  const auto pressure = memoryPressureSnapshot(true);
  const uint64_t coherent = queue.CoherentSeqId();
  const bool emergency = release_warm || (pressure.valid &&
      (pressure.available <= pressure.reserve / 4 || bytes >= pressure.available));
  struct SweepStamp {
    uint64_t domain = 0, coherent = 0, largest = 0;
    bool valid = false, emergency = false;
  };
  thread_local SweepStamp previous;
  if (release_warm || !previous.valid || previous.domain != queue.memoryDomain() ||
      previous.coherent != coherent || bytes > previous.largest ||
      (emergency && !previous.emergency)) {
    previous = {queue.memoryDomain(), coherent, bytes, pressure.valid, emergency};
    // Only this queue's proven GPU-complete cache entries are eligible.
    // Existing hot leases and high/low-water hysteresis retain control.
    DynamicBuffer::TrimCompletedForQueue(queue.memoryDomain(), coherent, release_warm, nullptr, bytes);
  }
  // The warm-name drain is latched for a pressure episode, but newly completed
  // transient submissions can become reclaimable later in the same episode.
  // The queue claims each completion frontier once; a creator must not keep
  // those blocks solely because an earlier creator already drained warm names.
  if (allocation_denied || release_warm)
    queue.trimCompletedTransientMemory();
  // Uploads have a private GPU event and can finish without a main-queue
  // present. Keep sampling that event rather than inferring its completion
  // from the main queue's unchanged coherence counter.
  queue.initializer.trimMemoryPressure(allocation_denied || release_warm);
}
