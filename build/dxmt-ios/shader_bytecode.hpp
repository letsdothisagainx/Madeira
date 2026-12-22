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
    std::atomic<uint64_t> short_matches{0};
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
  // At an output position p, a reference can reach at most min(p,65535)
  // bytes back. Reserve one lead code for each possible high byte of
  // (distance - 1). The other lead codes can stand alone for nearby matches.
  // Both ends know p, so no dictionary, length or mode flag is added to
  // the stream. This encoding exists only in a ShaderBytecode object's RAM.
  static constexpr size_t shortDistanceCount(size_t produced) {
    if (produced <= 256) return 256;
    return 256 - ((std::min<size_t>(produced, 65535) + 255) >> 8);
  }

  // One-pass LZ, 16 KiB dictionary, <=64 KiB lookbehind. Only RAM owned
  // by this object uses these tags. DXBC contains many short matches
  // separated by changes to a single operand.
  // 00..1f: literal run (1..31, or 32..287 with an extra length byte)
  // 20..3f: copy one or two words from 1..16 words back, no distance byte
  // 40..7f: 1..4 literals followed by a 4..19-byte match, one shared tag
  // 80..ff: 4..131-byte match. Both 40..7f and 80..ff encode the distance
  // at the match position, after consuming any preceding literals.
  __attribute__((noinline)) static size_t packWords(const uint8_t *input, size_t length, uint8_t *output,
                     size_t capacity, uint32_t *history, size_t &short_matches) {
    size_t at = 0, literal = 0, used = 0;
    auto literals = [&](size_t end) {
      while (literal < end) {
        const size_t count = std::min<size_t>(287, end - literal);
        if (capacity - used < count + (count < 32 ? 1u : 2u)) return false;
        output[used++] = uint8_t(std::min<size_t>(count - 1, 31));
        if (count >= 32) output[used++] = uint8_t(count - 32);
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
      if (offset <= 64 && offset % 4 == 0 && (count == 4 || count == 8)) {
        if (!literals(at) || used == capacity) return 0;
        output[used++] = uint8_t(0x20 | (count == 8 ? 16 : 0) | (offset / 4 - 1));
        ++short_matches;
        at += count; literal = at;
        continue;
      }
      const size_t direct = shortDistanceCount(at);
      const bool nearby = offset <= direct;
      const size_t pending = at - literal;
      const size_t match_bytes = nearby ? 2 : 3;
      if (pending && pending <= 4 && count <= 19) {
        if (capacity - used < match_bytes + pending) return 0;
        output[used++] = uint8_t(0x40 | ((pending - 1) << 4) | (count - 4));
        std::memcpy(output + used, input + literal, pending);
        used += pending;
      } else {
        if (!literals(at) || capacity - used < match_bytes) return 0;
        output[used++] = uint8_t(0x80 | (count - 4));
      }
      if (nearby) {
        output[used++] = uint8_t(offset - 1);
        ++short_matches;
      } else {
        output[used++] = uint8_t(direct + ((offset - 1) >> 8));
        output[used++] = uint8_t(offset - 1);
      }
      at += count; literal = at;
    }
    return literals(length) ? used : 0;
  }
  __attribute__((noinline)) static bool unpackWords(const uint8_t *input, size_t size, uint8_t *output, size_t length) {
    size_t in = 0, out = 0;
    while (in < size) {
      const unsigned tag = input[in++];
      const bool fused = tag >= 0x40 && tag < 0x80;
      if (tag < 0x20 || fused) {
        size_t n = fused ? ((tag >> 4) & 3) + 1 : tag + 1;
        if (tag == 0x1f) {
          if (in == size) return false;
          n += input[in++];
        }
        if (n > size - in || n > length - out) return false;
        std::memcpy(output + out, input + in, n); in += n; out += n;
        if (!fused) continue;
      }
      size_t offset, count;
      if (tag < 0x40) {
        offset = 4 * ((tag & 15) + 1);
        count = (tag & 16) ? 8 : 4;
      } else {
        if (in == size) return false;
        const size_t direct = shortDistanceCount(out);
        const size_t lead = input[in++];
        offset = lead + 1;
        if (lead >= direct) {
          if (in == size) return false;
          offset = ((lead - direct) << 8) + size_t(input[in++]) + 1;
          if (offset <= direct || offset > 65535) return false;
        }
        count = (tag & (fused ? 15 : 127)) + 4;
      }
      if (offset > out || count > length - out) return false;
      // Each word copy is disjoint even if the match as a whole overlaps.
      // Shorter offsets and tails repeat earlier decoded bytes in order.
      if (offset >= 4) {
        while (count >= 4) {
          std::memcpy(output + out, output + out - offset, 4);
          out += 4; count -= 4;
        }
      }
      for (size_t n = 0; n < count; ++n) { output[out] = output[out - offset]; ++out; }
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
  static uint64_t shortMatches() { return counters().short_matches.load(std::memory_order_relaxed); }
  static size_t workspaceBytes() { return counters().workspace.load(std::memory_order_relaxed); }
  void clear() {
    if (length_) counters().logical.fetch_sub(length_, std::memory_order_relaxed);
    if (stored_) counters().stored.fetch_sub(stored_, std::memory_order_relaxed);
    bytes_.reset(); length_ = stored_ = 0; packed_ = false;
  }
  __attribute__((noinline)) void assign(const uint8_t *begin, const uint8_t *end) {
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
          size_t short_matches = 0;
          const size_t result = packWords(begin, length, scratch.get(), capacity, history.get(), short_matches);
          if (result && result <= capacity) {
            chosen.reset(new (std::nothrow) uint8_t[result]);
            if (chosen) {
              std::memcpy(chosen.get(), scratch.get(), result);
              stored = result;
              packed = true;
              counters().short_matches.fetch_add(short_matches, std::memory_order_relaxed);
            }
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
  __attribute__((noinline)) View view() const {
    View result;
    if (!packed_) { result.data = bytes_.get(); return result; }
    result.restored.reset(new uint8_t[length_]);
    if (!unpackWords(bytes_.get(), stored_, result.restored.get(), length_))
      throw std::runtime_error("invalid owned shader bytecode encoding");
    result.data = result.restored.get();
    return result;
  }
};
} // namespace dxmt
