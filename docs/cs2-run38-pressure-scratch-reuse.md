# Run38: reuse compiler scratch before pressure growth

Input: madeira-log(5).txt, SHA-256
`2c5e0796a1b45557063780303aefbabc1f184c8c7333769c9d15b602b6f0d264`,
tested source `6859b6d5c259240831067ac07b9339d6c62aa1fb`.

Scratch uses PooledAllocatorVirtual/WithGuard -> FEX VirtualFree -> native
MEM_RELEASE -> delete_view/unmap_area -> anonymous PROT_NONE replacement.
It is not an rpmalloc empty-span cache. Its release-request counter is cumulative
per loaded FEX CPU image; repeated records cannot be added or treated as a leak.
The native release chain does not establish a measured physical-headroom gain.

The ordinary claim path can allocate a second buffer while a sufficient buffer
is DISOWNED by another client but younger than five seconds. That delay preserves
locality, not correctness: the existing allocation-failure fallback already
transfers such a buffer with DISOWNED -> FREE compare/exchange.

`pressure-reuse.patch` uses that same transfer before growth under the existing
measured pressure policy. It considers at most 128 candidates, prefers the
smallest sufficient buffer, and permits one bounded fallback pass if reown wins
the first CAS. It never transfers OWNED storage, moves pools, changes guest
contents, or treats scratch capacity as graphics admission credit. Replacement
ownership is published under the pool mutex. The existing retirement and
native-release rules, pressure thresholds, reserve and JIT budgets are unchanged.

The actual PoolBufferWithTimedRetirement caller fixture alternates 1,000 compiler
scopes: baseline retains two 16 MiB buffers; the candidate uses one. Ordinary
owned-allocation tests cover active writers, best fit, resize, stale client
cleanup, pool isolation, concurrent reown and bounded selection. This demonstrates
avoided allocation overlap, not 16 MiB of physical iPhone savings. The pressure
query and rate-limited copied reuse receipt run outside the pool mutex. Counters
are scoped to their owning pool, and released-capacity counters identify their
CPU image. No new per-block log, guest read, fault or synchronization probe is
introduced. Device timing/observer cost remains unmeasured.

The log records texture refusals followed by the identified CS2 renderer null
reads and guest exit c0000005; the host continues. Neither that exact resource
producer nor a sufficiently large safely reclaimable allocation has been proven.
This candidate does not guarantee the 300-500 MiB loading-headroom target.

Teardown remains separate: server cancellation marks/alerts validated native
threads; cooperative exit is observed at delay/alert/server boundaries. GlobPool/1
continues after guest termination, but this log does not establish a matching
cancellation acknowledgement or which checkpoint it reaches. Adding cancellation
to QPC was rejected because compiler/allocator callers may own locks there.
Quarantined memory must remain until actual native-thread quiescence. No forced
free, fabricated completion or speculative teardown bypass is included.

Phone acceptance remains launch -> practice map -> Export Run. Compare actual
reuse exercise, headroom, footprint/compression, texture results and sustained
frame progress. Renderer correctness, earlier kernel-heavy stalls and physical
controller delivery remain unvalidated.
