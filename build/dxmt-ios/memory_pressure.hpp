#pragma once

#include "winemetal.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <limits>

namespace dxmt {

// Process footprint includes more than Metal resources.  This budget therefore
// comes from the native process, rather than texture-capacity counters or a
// device model's advertised RAM.  Unknown readings never invent capacity.
struct MemoryPressureSnapshot {
  uint64_t footprint = 0;
  uint64_t available = 0;
  uint64_t limit = 0;
  uint64_t reserve = 0;
  uint64_t sampled_ns = 0;
  bool valid = false;

  bool needsReclaim(uint64_t upcoming = 0) const {
    return valid && (available <= reserve || upcoming >= available - reserve);
  }
};

struct MemoryPressureDecision {
  bool valid = false;
  bool reclaim = false;
  bool critical = false;
  uint64_t warm_cache_budget = 0;
};

// Caller-serialized (the DynamicBuffer registry already supplies that lock).
// Reading a pressure snapshot does not take a new process-wide lock or write
// shared counters on every Map. Only newer measurements change the watermarks.
class MemoryPressureController {
  bool initialized_ = false;
  bool reclaim_ = false;
  bool critical_ = false;
  bool constrained_ = false;
  uint64_t sampled_ns_ = 0;
  uint64_t available_ = 0;
  uint64_t reserve_ = 0;

public:
  MemoryPressureDecision evaluate(const MemoryPressureSnapshot &snapshot, uint64_t upcoming = 0) {
    if (!snapshot.valid || !snapshot.reserve)
      return {}; // Do not revoke existing ownership or grant new credit on an unknown reading.
    const bool newer = !initialized_ || !snapshot.sampled_ns || !sampled_ns_ ||
        snapshot.sampled_ns > sampled_ns_;
    if (newer) {
      available_ = snapshot.available;
      reserve_ = snapshot.reserve;
      sampled_ns_ = snapshot.sampled_ns;
      initialized_ = true;
      // Reduce optional warm retention well before the physical floor. Restore
      // only after a distinct headroom watermark; never count detached bytes as
      // recovered memory. Existing reuse-first and completion checks still apply.
      const uint64_t enter = reserve_ * 2 / 3;
      const uint64_t leave = reserve_ * 5 / 6;
      if (constrained_) { if (available_ >= leave) constrained_ = false; }
      else if (available_ <= enter) constrained_ = true;
      // A spare is existing backing, not a new allocation. Do not drain hot
      // reuse at the old half-reserve boundary: cache refill could immediately
      // cross it again. Emergency enter/exit are separated by a full cache cap.
      if (critical_) {
        if (available_ >= reserve_ / 2) critical_ = false;
      } else if (available_ <= reserve_ / 4) {
        critical_ = true;
      }
      const uint64_t high = reserve_ > std::numeric_limits<uint64_t>::max() - reserve_ / 4
          ? std::numeric_limits<uint64_t>::max() : reserve_ + reserve_ / 4;
      if (critical_) reclaim_ = true;
      else if (reclaim_) {
        if (available_ >= high) reclaim_ = false;
      } else if (available_ <= reserve_) {
        reclaim_ = true;
      }
    }
    // Callers pass upcoming only after a genuine reuse miss. Reusing already
    // backed memory must not be classified as fresh memory growth.
    if (upcoming && upcoming >= available_) {
      critical_ = true;
      reclaim_ = true;
    }
    const bool growth_pressure = upcoming &&
        (available_ <= reserve_ || upcoming >= available_ - reserve_);
    constexpr uint64_t maximum = uint64_t{128} << 20;
    const uint64_t cache = reserve_ / 8 < maximum ? reserve_ / 8 : maximum;
    return {true, reclaim_ || growth_pressure, critical_, critical_ ? 0 : constrained_ ? std::min<uint64_t>(cache, uint64_t{4} << 20) : cache};
  }
};

namespace memory_pressure_detail {

inline MemoryPressureSnapshot query() {
  struct madeira_ctl_args args = {};
  args.op = 40;
  MadeiraCtl(&args);
  MemoryPressureSnapshot result;
  if (args.ret != 1 || !args.ptr ||
      args.ptr == std::numeric_limits<uint64_t>::max() ||
      args.len == std::numeric_limits<uint64_t>::max() ||
      args.len > std::numeric_limits<uint64_t>::max() - args.ptr)
    return result;

  result.footprint = args.ptr;
  result.available = args.len;
  result.limit = args.ptr + args.len;
  constexpr uint64_t minimum = uint64_t{128} << 20;
  constexpr uint64_t maximum = uint64_t{1024} << 20;
  const uint64_t fraction = result.limit / 8;
  result.reserve = fraction < minimum ? minimum : fraction > maximum ? maximum : fraction;
  result.valid = true;
  return result;
}

} // namespace memory_pressure_detail

// One inexpensive native measurement per calling thread per 100ms.  Resource
// retirement/backpressure can force a fresh measurement after freeing memory.
// No process-global mutex is taken on D3D11 allocation paths.
inline MemoryPressureSnapshot memoryPressureSnapshot(bool refresh = false) {
  using Clock = std::chrono::steady_clock;
  struct Cache {
    MemoryPressureSnapshot snapshot;
    Clock::time_point sampled;
    bool initialized = false;
  };
  thread_local Cache cache;
  const auto now = Clock::now();
  if (refresh || !cache.initialized || now - cache.sampled >= std::chrono::milliseconds(100)) {
    cache.snapshot = memory_pressure_detail::query();
    cache.snapshot.sampled_ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count());
    cache.sampled = now;
    cache.initialized = true;
  }
  return cache.snapshot;
}

// Read-only, versioned admission view. Excluding a receipt is valid only for
// this owner/lease's CPU-only creation credit; the native side validates it.
struct ResourceGrowthBudgetSnapshot {
  uint64_t footprint=0, available=0, pending=0, floor=0;
  bool valid=false;
};
inline ResourceGrowthBudgetSnapshot resourceGrowthBudgetSnapshot(uint64_t own_receipt=0) {
  struct madeira_ctl_args args={};args.op=46;args.ptr=own_receipt;MadeiraCtl(&args);
  uint64_t details[3]={};std::memcpy(details,args.name,sizeof(details));
  if (args.ret!=1 || details[2]!=1) return {};
  return {args.ptr,args.len,details[0],details[1],true};
}

// A shared-native reservation for prospective backing and upload growth. The
// initializer transfers it to its real GPU event before recording work; CPU
// return cannot refund uncompleted GPU commitments. Resident resources are
// subsequently represented by the fresh physical measurement, not a second
// cumulative allocation-history quota.
class ResourceGrowthPermit {
  uint64_t token_ = 0;
  uint64_t available_ = 0;
  uint64_t native_status_ = 0;
  bool known_ = false;
  bool denied_ = false;
  bool reclaim_ = false;
  bool gpu_initialization_ = false;
  uint32_t encoded_debt_ = 0;
  uint64_t gpu_event_ = 0;
  uint64_t footprint_ = 0, pending_ = 0, floor_ = 0, reason_ = 0;
  uint64_t requested_bytes_ = 0;

  void release() noexcept {
    if (!token_) return;
    struct madeira_ctl_args args = {};
    args.op = 42;
    args.ptr = token_;
    MadeiraCtl(&args);
    token_ = 0;
  }

public:
  explicit ResourceGrowthPermit(uint64_t bytes, bool after_emergency_reclaim = false) {
    requested_bytes_ = bytes;
    if (!bytes) return; // An unavailable size estimate is not invented credit.
    struct madeira_ctl_args args = {};
    args.op = 41;
    args.ptr = bytes;
    // Only a post-reclaim retry may wait for existing creators/GPU events.
    args.len = after_emergency_reclaim ? 1 : 0;
    MadeiraCtl(&args);
    native_status_ = args.ret;
    if (!args.ret) return; // Remote/old backend: retain honest allocator behavior.
    available_ = args.len;
    uint64_t details[4] = {};
    std::memcpy(details, args.name, sizeof(details));
    footprint_ = details[0]; pending_ = details[1]; floor_ = details[2]; reason_ = details[3];
    if (args.ret == 3) {
      uint64_t encoded = 0;
      std::memcpy(&encoded, args.name + sizeof(details), sizeof(encoded));
      if (encoded <= UINT32_MAX) encoded_debt_ = uint32_t(encoded);
    }
    known_ = args.ret <= 4;
    reclaim_ = args.ret >= 2;
    if ((args.ret == 1 || args.ret == 2) && args.ptr &&
        args.len != std::numeric_limits<uint64_t>::max())
      token_ = args.ptr;
    else
      denied_ = true;
  }

  ResourceGrowthPermit(const ResourceGrowthPermit &) = delete;
  ResourceGrowthPermit &operator=(const ResourceGrowthPermit &) = delete;
  ResourceGrowthPermit(ResourceGrowthPermit &&other) noexcept {
    *this = static_cast<ResourceGrowthPermit &&>(other);
  }
  ResourceGrowthPermit &operator=(ResourceGrowthPermit &&other) noexcept {
    if (this != &other) {
      release();
      token_ = other.token_; other.token_ = 0;
      available_ = other.available_;
      native_status_ = other.native_status_;
      known_ = other.known_; denied_ = other.denied_; reclaim_ = other.reclaim_;
      gpu_initialization_ = other.gpu_initialization_; other.gpu_initialization_ = false;
      gpu_event_ = other.gpu_event_; other.gpu_event_ = 0;
      encoded_debt_ = other.encoded_debt_;
      footprint_ = other.footprint_; pending_ = other.pending_; floor_ = other.floor_; reason_ = other.reason_;
      requested_bytes_ = other.requested_bytes_;
      other.requested_bytes_ = 0;
    }
    return *this;
  }
  ~ResourceGrowthPermit() { release(); }

  bool known() const { return known_; }
  bool denied() const { return denied_; }
  bool needsReclaim() const { return reclaim_; }
  uint64_t available() const { return available_; }
  uint64_t nativeStatus() const { return native_status_; }
  uint64_t footprint() const { return footprint_; }
  uint64_t pending() const { return pending_; }
  uint64_t floor() const { return floor_; }
  uint64_t reason() const { return reason_; }
  uint32_t encodedPrivateDebt() const { return encoded_debt_; }
  uint64_t requestedBytes() const { return requested_bytes_; }
  uint64_t receiptToken() const { return token_; }

  // Mark GPU intent BEFORE any initializer command can be recorded. A forced
  // CPU-thread exit must never return prospective GPU backing as free credit.
  bool beginGpuInitialization(uint64_t event) {
    if (!token_) return true;
    struct madeira_ctl_args args = {};
    args.op = 43; args.ptr = token_; args.len = event;
    const uint64_t intent = std::numeric_limits<uint64_t>::max();
    std::memcpy(args.name, &intent, sizeof(intent));
    MadeiraCtl(&args);
    if (!args.ret) return true; // An older/remote backend owns its existing semantics.
    if (args.ret != 1) return false;
    gpu_initialization_ = true; gpu_event_ = event;
    return true;
  }

  bool finishGpuInitialization(uint64_t fence) {
    if (!gpu_initialization_) return true;
    struct madeira_ctl_args args = {};
    args.op = 43; args.ptr = token_; args.len = gpu_event_;
    std::memcpy(args.name, &fence, sizeof(fence));
    MadeiraCtl(&args);
    if (args.ret != 1) return false;
    token_ = 0; gpu_initialization_ = false; gpu_event_ = 0;
    return true;
  }
};

// Pointer-free request metadata; no descriptor payload, account data or
// caller stack is read. Native IDs are app-session unique across PE modules.
class ResourceRequestEvidence {
  uint64_t id_=0,start_=0,words_[20]{};
  bool reported_=false;
  void emit() noexcept {
    if (!id_) return;
    struct madeira_ctl_args a={};a.op=45;a.ptr=id_;a.len=start_;
    static_assert(sizeof(words_)<=sizeof(a.name),"resource metadata must fit the versioned pointer-free control ABI");
    std::memcpy(a.name,words_,sizeof(words_));MadeiraCtl(&a);
  }
public:
  explicit ResourceRequestEvidence(bool initial=false,uint32_t kind=1) {
    words_[0]=1;words_[6]=uint64_t(kind)<<32|uint64_t(initial);
    struct madeira_ctl_args a={};a.op=44;MadeiraCtl(&a);
    if(a.ret==1){id_=a.ptr;start_=a.len;}
  }
  template<class Descriptor> void describe(const Descriptor &i,uint64_t bytes) {
    words_[6]|=2; // descriptor copied, not an unavailable all-zero descriptor
    words_[1]=uint64_t(i.width)|(uint64_t(i.height)<<32);
    words_[2]=uint64_t(i.depth)|(uint64_t(i.mipmap_level_count)<<32);
    words_[3]=uint64_t(i.array_length)|(uint64_t(i.sample_count)<<32);
    words_[4]=uint64_t(uint32_t(i.pixel_format))|(uint64_t(i.type)<<32);
    words_[5]=uint64_t(i.usage)|(uint64_t(uint32_t(i.options))<<32);words_[7]=bytes;
  }
  void stage(uint64_t stage) {words_[0]=stage;}
  void resource(uintptr_t pointer) {words_[17]=pointer;}
  void gpu(uint64_t event,uint64_t fence){words_[18]=event;words_[19]=fence;}
  void budget(const ResourceGrowthPermit &p,size_t window) {
    words_[8]=p.requestedBytes()>=words_[7] ? p.requestedBytes()-words_[7] : 0;
    words_[9]=p.requestedBytes();words_[10]=window;words_[11]=p.available();words_[12]=p.footprint();
    words_[13]=p.pending();words_[14]=p.floor();words_[15]=p.reason()|(p.nativeStatus()<<32);
    // Keep all 20 words and the original low 32-bit HRESULT. The unused
    // upper half carries the final refusal's optional private debt + 1.
    words_[16]=uint64_t(p.encodedPrivateDebt())<<32;
  }
  void reclaim(uint64_t before,uint64_t released,uint64_t after,uint64_t before_ns,uint64_t after_ns) {
    uint64_t saved[20];std::memcpy(saved,words_,sizeof(saved));
    words_[0]=8;words_[1]=before;words_[2]=released;words_[3]=after;words_[4]=before_ns;words_[5]=after_ns;
    emit();std::memcpy(words_,saved,sizeof(saved));
  }
  int32_t result(int32_t hr) noexcept {
    if(hr>=0 && words_[6]>>32==1) words_[0]=5;
    words_[16]=(words_[16]&~uint64_t(UINT32_MAX))|uint32_t(hr);reported_=true;emit();return hr;
  }
  ~ResourceRequestEvidence(){if(!reported_){words_[0]=9;words_[16]=UINT32_MAX;emit();}}
};

} // namespace dxmt
