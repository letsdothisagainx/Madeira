// Failures are exceptional, bounded and path-free. One non-template counter
// covers all factory instantiations; saturation avoids wraparound log bursts.
static void
ReportTextureFailure(const char *reason, uint64_t bytes, uint64_t available,
                     const ResourceGrowthPermit *permit = nullptr) {
  static std::atomic<uint32_t> reports{0};
  auto count = reports.load(std::memory_order_relaxed);
  while (count < 8 && !reports.compare_exchange_weak(
      count, count + 1, std::memory_order_relaxed)) {}
  if (count < 8)
    ERR("[texture-admission-v1] result=E_OUTOFMEMORY reason=", reason,
        " bytes=", bytes, " available=", available,
        " charged-bytes=", permit ? permit->requestedBytes() : bytes,
        " temporary-growth=", permit && permit->requestedBytes() >= bytes ? permit->requestedBytes() - bytes : 0,
        " footprint=", permit ? permit->footprint() : 0,
        " pending=", permit ? permit->pending() : 0,
        " safety-floor=", permit ? permit->floor() : 0,
        " budget-reason=", permit ? permit->reason() : 0);
}

// Scope exit publishes a conservative initializer frontier even when ordinary
// exception unwinding interrupts creation. Forced thread termination cannot
// run this destructor; its native intent remains charged instead of inventing
// GPU completion from CPU-thread death.
class TextureInitializationCredit {
  ResourceGrowthPermit &permit_;
  ResourceInitializer &initializer_;
  bool started_ = false, finished_ = false;
public:
  TextureInitializationCredit(ResourceGrowthPermit &permit, ResourceInitializer &initializer)
      : permit_(permit), initializer_(initializer) {
    static const volatile char contract[] = "[texture-gpu-credit-v1]";
    (void)contract[0];
    started_ = permit_.beginGpuInitialization(initializer_.event().handle);
  }
  bool valid() const { return started_; }
  bool finish() {
    if (!started_) return false;
    finished_ = permit_.finishGpuInitialization(initializer_.initializationFence());
    return finished_;
  }
  ~TextureInitializationCredit() {
    if (started_ && !finished_) {
#if defined(__cpp_exceptions)
      try { (void)finish(); } catch (...) { /* Native intent stays conservatively charged. */ }
#else
      (void)finish();
#endif
    }
  }
};

// A normal texture-growth request must not scan every dynamic buffer on
// every mip/resource while the same completion frontier is unchanged. This
// stamp suppresses only redundant reclamation, never native admission checks.
static void
ReclaimTextureGrowth(CommandQueue &queue, uint64_t bytes, bool release_warm = false,
                     bool allocation_denied = false) {
  const auto pressure = memoryPressureSnapshot(true);
  const uint64_t coherent = queue.CoherentSeqId();
  const bool emergency = release_warm || (pressure.valid &&
      (pressure.available <= pressure.reserve / 4 || bytes >= pressure.available));
  // Deferred lists can return completed backing without advancing coherence.
  // Do not let this outer optimization mask the registry's retirement epoch.
  static const volatile char contract[] = "[texture-reclaim-epoch-v1]";
  (void)contract[0];
  const uint64_t retirement = DynamicBuffer::CompletedRetirementEpoch();
  struct SweepStamp {
    uint64_t domain = 0, coherent = 0, largest = 0, retirement = 0;
    bool valid = false, emergency = false;
  };
  thread_local SweepStamp previous;
  if (release_warm || !previous.valid || previous.domain != queue.memoryDomain() ||
      previous.coherent != coherent || previous.retirement != retirement || bytes > previous.largest ||
      (emergency && !previous.emergency)) {
    previous = {queue.memoryDomain(), coherent, bytes, retirement, pressure.valid, emergency};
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

// A creation credit covers destination backing and the complete initial-data
// enqueue window, not the texture's lifetime. The native side serializes fresh
// physical-headroom readings with other outstanding creation credits.
template <typename Forecast>
static bool
PrepareTextureGrowth(MTLD3D11Device *device, ResourceGrowthPermit &permit, uint64_t bytes, Forecast &&forecast) {
  auto &queue = device->GetDXMTDevice().queue();
  const bool release_warm = queue.allocationRecoveryDrain(permit.nativeStatus());
  if (!permit.denied() && !permit.needsReclaim())
    return true;
  ReclaimTextureGrowth(queue, bytes, release_warm, permit.denied());
  if (!permit.denied()) {
    const uint64_t fresh = forecast();
    if (fresh == bytes) return true;
    // Drop the old CPU-only receipt BEFORE acquiring its replacement. RHS
    // construction during move-assignment must not temporarily double-charge
    // this same creator or wait on its own reservation.
    permit = ResourceGrowthPermit(0);
    permit = ResourceGrowthPermit(fresh);
    if (!permit.denied()) return true;
  }

  // No initializer mutex is held while waiting. FlushToWait publishes genuine
  // pending uploads; the event is GPU-signalled, never a CPU recording fence.
  const uint64_t submitted = queue.initializer.flushToWait();
  if (submitted)
    queue.initializer.waitForMemoryPressure(submitted, 50);
  ReclaimTextureGrowth(queue, bytes, release_warm, permit.denied());
  const uint64_t fresh = forecast();
  permit = ResourceGrowthPermit(0);
  permit = ResourceGrowthPermit(fresh, true);
  return !permit.denied();
}

