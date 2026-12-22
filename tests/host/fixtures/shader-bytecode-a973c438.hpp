#pragma once
// The cache owns validated DXBC for possible future variant compilation.
// Keep those bytes losslessly, rather than retaining an uncompressed duplicate
// for every shader whose variants were already found in the disk cache.
// No file/cache identity, GPU object, shader instruction or reflection changes.
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <stdexcept>

namespace dxmt {
class ShaderBytecode {
  std::unique_ptr<uint8_t[]> bytes_;
  size_t length_ = 0, stored_ = 0;
  bool packed_ = false;
  struct Counters {
    std::atomic<size_t> logical{0}, stored{0}, workspace{0};
  };
  static Counters &counters() { static Counters value; return value; }
  struct Workspace {
    size_t bytes = 0;
    explicit Workspace(size_t requested) {
      constexpr size_t cap = 4u << 20;
      auto &used = counters().workspace;
      size_t previous = used.load(std::memory_order_relaxed);
      while (requested <= cap && previous <= cap - requested) {
        if (used.compare_exchange_weak(previous, previous + requested, std::memory_order_acq_rel)) {
          bytes = requested; break;
        }
      }
    }
    ~Workspace() { if (bytes) counters().workspace.fetch_sub(bytes, std::memory_order_release); }
  };
  // Bounded one-pass greedy LZ: 16 KiB dictionary, <=64 KiB lookbehind,
  // 4..131-byte matches, 1..128-byte literals. Only internal cache data uses
  // this format. Every decoder input/output boundary is checked regardless.
  static size_t pack(const uint8_t *input, size_t length, uint8_t *output,
                     size_t capacity, uint32_t *history) {
    size_t at = 0, literal = 0, used = 0;
    auto literals = [&](size_t end) {
      while (literal < end) {
        const size_t count = std::min<size_t>(128, end - literal);
        if (used >= capacity || count > capacity - used - 1) return false;
        output[used++] = uint8_t(count - 1);
        std::memcpy(output + used, input + literal, count);
        used += count; literal += count;
      }
      return true;
    };
    while (length - at >= 4) {
      uint32_t word;
      std::memcpy(&word, input + at, sizeof word);
      const uint32_t hash = (word * UINT32_C(2654435761)) >> 20;
      const uint32_t previous = history[hash];
      history[hash] = uint32_t(at + 1);
      if (!previous || previous - 1 >= at || at - (previous - 1) > 65535 ||
          std::memcmp(input + previous - 1, input + at, 4)) { ++at; continue; }
      size_t count = 4, offset = at - (previous - 1);
      while (count < 131 && count < length - at && input[at + count] == input[at + count - offset]) ++count;
      if (!literals(at) || capacity - used < 3) return 0;
      output[used++] = uint8_t(0x80 | (count - 4));
      output[used++] = uint8_t(offset);
      output[used++] = uint8_t(offset >> 8);
      at += count; literal = at;
    }
    return literals(length) ? used : 0;
  }
  static bool unpack(const uint8_t *input, size_t size, uint8_t *output, size_t length) {
    size_t in = 0, out = 0;
    while (in < size) {
      const unsigned tag = input[in++];
      if (!(tag & 0x80)) {
        const size_t count = tag + 1;
        if (count > size - in || count > length - out) return false;
        std::memcpy(output + out, input + in, count); in += count; out += count;
      } else {
        if (size - in < 2) return false;
        const size_t offset = size_t(input[in]) | (size_t(input[in + 1]) << 8);
        const size_t count = (tag & 0x7f) + 4;
        in += 2;
        if (!offset || offset > out || count > length - out) return false;
        // Overlapping matches intentionally repeat earlier decoded bytes.
        for (size_t n = 0; n < count; ++n) { output[out] = output[out - offset]; ++out; }
      }
    }
    return out == length;
  }
public:
  struct View {
    std::unique_ptr<uint8_t[]> restored;
    const uint8_t *data = nullptr;
  };
  ShaderBytecode() = default;
  ~ShaderBytecode() { clear(); }
  ShaderBytecode(const ShaderBytecode &) = delete;
  ShaderBytecode &operator=(const ShaderBytecode &) = delete;
  bool empty() const { return !length_; }
  size_t size() const { return length_; }
  size_t storage_size() const { return stored_; }
  bool packed() const { return packed_; }
  static size_t retainedLogical() { return counters().logical.load(std::memory_order_relaxed); }
  static size_t retainedStorage() { return counters().stored.load(std::memory_order_relaxed); }
  static size_t workspaceBytes() { return counters().workspace.load(std::memory_order_relaxed); }
  void clear() {
    if (length_) counters().logical.fetch_sub(length_, std::memory_order_relaxed);
    if (stored_) counters().stored.fetch_sub(stored_, std::memory_order_relaxed);
    bytes_.reset(); length_ = stored_ = 0; packed_ = false;
  }
  void assign(const uint8_t *begin, const uint8_t *end) {
    const size_t length = size_t(end - begin);
    std::unique_ptr<uint8_t[]> chosen;
    size_t stored = length;
    bool packed = false;
    // Skip tiny/oversized inputs. Dictionary + candidate + final packed copy
    // share a 4 MiB payload cap per DXMT image, once per unique shader, outside
    // the cache-map lock. Unavailable scratch falls back to the original bytes.
    if (length >= 4096 && length <= (2u << 20)) {
      const size_t capacity = length - length / 8;
      Workspace workspace(2 * capacity + 4096 * sizeof(uint32_t));
      if (workspace.bytes) {
        std::unique_ptr<uint8_t[]> scratch(new (std::nothrow) uint8_t[capacity]);
        std::unique_ptr<uint32_t[]> history(new (std::nothrow) uint32_t[4096]{});
        if (scratch && history) {
          const size_t result = pack(begin, length, scratch.get(), capacity, history.get());
          if (result && result <= capacity) {
            chosen.reset(new (std::nothrow) uint8_t[result]);
            if (chosen) { std::memcpy(chosen.get(), scratch.get(), result); stored = result; packed = true; }
          }
        }
      }
    }
    if (!chosen && length) {
      chosen.reset(new uint8_t[length]);
      std::memcpy(chosen.get(), begin, length);
    }
    // Transactional replacement; an allocation failure leaves prior storage.
    clear();
    bytes_ = std::move(chosen); length_ = length; stored_ = stored; packed_ = packed;
    if (length_) counters().logical.fetch_add(length_, std::memory_order_relaxed);
    if (stored_) counters().stored.fetch_add(stored_, std::memory_order_relaxed);
  }
  View view() const {
    View result;
    if (!packed_) { result.data = bytes_.get(); return result; }
    result.restored.reset(new uint8_t[length_]);
    if (!unpack(bytes_.get(), stored_, result.restored.get(), length_))
      throw std::runtime_error("invalid owned shader bytecode encoding");
    result.data = result.restored.get();
    return result;
  }
};
} // namespace dxmt
