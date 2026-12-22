#!/usr/bin/env python3
"""Measure requested FIFO metadata, including the inline container, on the host STL.

Use the pinned DynamicBuffer field and its staged replacement. This is a
controlled comparison, not a count of managers which renamed on the phone.
"""
import hashlib
from pathlib import Path
import runpy
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
H = runpy.run_path(str(Path(__file__).with_name('check-dxmt-dynamic-memory.py')))
D = runpy.run_path(str(ROOT / 'tools/build/stage-dxmt-dynamic-memory.py'))
HEADER = 'src/dxmt/dxmt_dynamic.hpp'
raw = (ROOT / 'dxmt' / HEADER).read_bytes()
assert hashlib.sha256(raw).hexdigest() == '35b524068ccef7295c31e788ccdb3a18f44a754482c9ee28a59c39aad3e0b3de'
installed = H['dynamic_header'](raw.decode())
assert 'std::deque<QueueEntry> fifo;' in installed
candidate = H['dynamic_header'](D['stage_file'](HEADER, raw.decode()))

# Count requested bytes in a single-threaded executable. Payloads and test
# sentinels are outside each measurement interval. No allocator usable-size
# assumptions and no conversion from logical bytes into physical savings.
TEST = r'''
#include <cstddef>
struct alignas(std::max_align_t) Header { size_t bytes; };
static size_t live_bytes, calls;
void *operator new(size_t bytes) {
  if (bytes > SIZE_MAX - sizeof(Header)) throw std::bad_alloc();
  auto *p = static_cast<Header *>(std::malloc(sizeof(Header) + bytes));
  if (!p) throw std::bad_alloc();
  p->bytes = bytes;
  live_bytes += bytes;
  ++calls;
  return p + 1;
}
void operator delete(void *p) noexcept {
  if (p) {
    auto *h = static_cast<Header *>(p) - 1;
    live_bytes -= h->bytes;
    std::free(h);
  }
}
void operator delete(void *p, size_t) noexcept { ::operator delete(p); }
void *operator new[](size_t n) { return ::operator new(n); }
void operator delete[](void *p) noexcept { ::operator delete(p); }
void operator delete[](void *p, size_t) noexcept { ::operator delete(p); }

using namespace dxmt;
using Installed = std::deque<DynamicBuffer::QueueEntry>;
using Candidate = decltype(DynamicBuffer::fifo);
static_assert(!std::is_same_v<Installed, Candidate>);

struct Cost { size_t used, drained, allocations; };
template<class Queue> Cost measure(size_t count, size_t touched) {
  Rc<BufferAllocation> pinned = new BufferAllocation(64);
  pinned->data[11] = 42;
  const auto start = live_bytes, start_calls = calls;
  Cost cost{};
  {
    std::vector<Queue> queues(count);
    for (size_t i = 0; i < touched; ++i)
      for (unsigned depth = 1; depth <= 3; ++depth)
        queues[i].push_back({pinned, depth});
    cost.used = live_bytes - start;
    cost.allocations = calls - start_calls;
    assert(pinned->refs == 1 + 3 * touched);
    for (auto &q : queues) {
      uint64_t next = 1;
      while (!q.empty()) {
        assert(q.front().will_free_at == next++);
        assert(q.front().allocation.ptr() == pinned.ptr());
        q.pop_front();
      }
    }
    cost.drained = live_bytes - start;
    assert(pinned->refs == 1 && pinned->data[11] == 42);
  }
  assert(live_bytes == start);
  return cost;
}

void exercise_overflow() {
  Rc<BufferAllocation> held;
  const auto start = live_bytes;
  {
    Candidate q;
    uint64_t first = 1, end = 1;
    auto check = [&] {
      assert(q.size() == end - first && q.empty() == (end == first));
      if (q.empty()) return;
      assert(q.front().will_free_at == first && q.back().will_free_at == end - 1);
      auto id = first;
      for (const auto &entry : q) {
        assert(entry.allocation && entry.will_free_at == id);
        assert(entry.allocation->data[0] == id % 251);
        ++id;
      }
      assert(id == end);
    };
    auto enqueue = [&] {
      Rc<BufferAllocation> b = new BufferAllocation(64);
      b->data[0] = end % 251;
      if (end == 4) held = b;
      q.push_back({std::move(b), end++});
      assert(!b);
      check();
    };
    auto retire = [&] {
      auto b = std::move(q.front().allocation);
      ++first;
      q.pop_front();
      assert(b->data[0] == (first - 1) % 251);
      check();
    };
    for (int cycle = 0; cycle < 8; ++cycle) {
      for (int i = 0; i < 3; ++i) enqueue();
      for (int i = 0; i < 40; ++i) { enqueue(); retire(); }
      for (int i = 0; i < 320; ++i) enqueue();
      while (!q.empty()) retire();
      if (!cycle) {
        assert(held->refs == 1 && held->data[0] == 4);
        held = nullptr;
      }
      assert(live_bytes == start && backing.bytes == 0);
    }
    for (int i = 0; i < 80; ++i) enqueue(); // destruction with pending entries
  }
  assert(live_bytes == start && backing.allocated == backing.destroyed);
}

int main() {
  exercise_overflow();
  constexpr size_t managers = 13945;
  for (auto touched : {size_t(0), managers/4, managers}) {
    const auto a = measure<Installed>(managers, touched);
    const auto b = measure<Candidate>(managers, touched);
    assert(b.allocations == 1 && b.used == b.drained);
    if (touched) {
      assert(a.allocations > b.allocations);
      assert(a.used > b.used && a.drained > b.drained);
    }
    std::cout << "RENAME_QUEUE managers=" << managers << " touched=" << touched
              << " depth=3 requested-old=" << a.used << " requested-new=" << b.used
              << " drained-old=" << a.drained << " drained-new=" << b.drained
              << " allocations-old=" << a.allocations << " allocations-new=" << b.allocations
              << std::endl;
  }
  assert(backing.allocated == backing.destroyed);
}
'''
with tempfile.TemporaryDirectory(prefix='dxmt-rename-queue-') as tmp:
    cpp = Path(tmp) / 'queue.cpp'
    cpp.write_text(H['prelude']() + H['census_types']() + H['COUNTERS'] + candidate + TEST)
    exe = cpp.with_suffix('')
    subprocess.run(['c++', '-std=c++20', '-O2', '-pthread', '-I', str(ROOT / 'dxmt/src/util'),
                    str(cpp), '-o', str(exe)], check=True)
    subprocess.run([str(exe)], check=True, timeout=60)
print('PASS staged FIFO order, deep spill, drain, external ownership and teardown')
