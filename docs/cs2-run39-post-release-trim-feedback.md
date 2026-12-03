# Run39: fresh feedback after actual graphics-cache release batches

Available input: madeira-log.txt, SHA-256
`28d83a991d016bccd26b9e2f3b35c845d9584179ecc663c1a123e59327f9ac23`.
Its packaged/loaded source is `c20454529f6204db71b641a63afd264b4b99e895`.
The intervening HEAD only changes verified IPA publication. Compiler-pool reuse
is exercised and preserved; its cumulative reused capacity is not physical savings.

The first retained refusal is native line 89662: available 201130800, floor
201326592, destination 1398096, temporary growth 65536, charge 1463632, pending 0.
Later native census totals reach 94401 released entries and 87036 same-instance
post-trim allocations (91% of misses), with 34% overall reuse. Those are
cumulative counters, not independently reclaimable physical memory. Substantial
churn follows the initial refusal and does not establish its original cause.
CS2 subsequently exits after renderer null reads; the host continues.

The tested DynamicBuffer::TrimCompletedForQueue captures a single pressure sample
and reuses it across all 64-entry release batches. Its occasional report only
refreshes after the sweep. Other callers can publish ordered newer measurements,
but this sweep does not refresh after its own actual releases. It can therefore
continue evicting useful completed backing despite measured recovery being
available at the same normal native query boundary.

The correction explicitly resets retired Rc references outside registry and
instance locks, then requests one fresh native sample per nonempty bounded
batch. The existing serialized controller re-evaluates that sample with upcoming
allocation demand and unchanged recovery watermarks. Ordinary eviction stops
once recovery is established. Explicit forced drains continue; persistent or
unknown measurements cannot invent recovery. Another valid newer emergency
still wins. Incomplete GPU work and all outstanding Rc owners remain protected.
No detached-byte total grants physical credit. The unchanged allocate() path
still consumes its own completed FIFO entry before asking for a sweep.

An early stop invalidates same-domain duplicate-sweep suppression conservatively:
a partial walk must not suppress later real pressure at the same GPU frontier.
Registered cursors, queue domains, try-lock/busy retry behavior and global warm
credit bounds remain unchanged. No logging or native query runs under either
cache lock. Existing bounded report cadence includes feedback=post-release-batch-v1.
It reports the original before-sample and the actual post-release sample.

Normal owned-buffer regressions execute the full staged production function,
controller, FIFO and intrusive Rc. The captured c2045452 function releases all
193 entries before refreshing and remints the next 129 requests. After actual
first-batch destruction, the corrected function samples recovery and preserves
129 entries across FIFOs within the unchanged local cap; all 129 requests reuse
those bytes without minting. Other cases cover persistent/invalid pressure,
forced drains, controller emergency recovery, upcoming demand, real last-Rc
versus detached-only ownership, GPU-incomplete work, queue isolation, same-frontier
renewed pressure, ordered concurrent publication, cursor deletion/reentrancy and
reuse-first behavior. No legacy protected-image/UAF experiments are executed.
This is a controlled physical-sample adapter, not measured iPhone memory savings.

Package gates require the compiled feedback policy in native DXMT and every
A64/ARM64EC/i386 D3D11 producer, matching recipe/source hashes and exact IPA copies.
Existing FEX reuse package requirements remain mandatory. Existing cache keys
invalidate DXMT and IPA when the staging recipe changes. No JIT, TSO, recovery,
input, game data, graphics setting or memory-floor change is included.

Incremental observation cost is one forced sample per nonempty batch of up to 64
retired references, replacing the occasional reporting-only refresh. The fixture
observes one refresh for 64-entry recovery and four for a persistent 193-entry
sweep. Native/iPhone latency and gameplay benefit remain unmeasured.

Teardown remains separate: live post-exit workers and their quarantined owner
must not be force-freed. This change neither proves safe worker quiescence nor
repairs that cancellation dependency. Phone test: launch CS2, attempt the same
map/server, then Export Run. Compare actual headroom, trim regret, allocations,
reuse, truthful resource failures and sustained rendered progress. Remote
activation alone is not gameplay acceptance; visuals and controls remain open.
