# Fresh private backing: materialized receipts

The installed `fa0e5181` producer cannot admit more adaptive private memory at
695 MiB of measured headroom with the recorded 219,627,520-byte adaptive and
32,768,000-byte legacy commitments. Its four-floor entry and doubled adaptive
charge require 834.15625 MiB before the next request. These are conservative
policy margins, not measurements of physical ownership. The source also leaves
256/512-KiB and ordinary 4–64-MiB geometry outside the adaptive tier.

The new producer shares creation admission with the existing native graphics
controller. It TRY-locks that controller while the VM mutex is held: busy or
unknown input falls back to the ordinary file policy. It reserves every new
selected byte before mapping, after subtracting outstanding graphics receipts
from a fresh native headroom measurement. Two unchanged safety floors remain
for CPU admission; the graphics floor remains unchanged. Existing aggregate,
lane and per-view logical limits remain authoritative.

A successful new anonymous writable data mapping materializes one zero byte per
16-KiB host page. This is only applied to pre-mutation-proven fresh ranges, and
to retained-zero recommit after another successful fresh anonymous replacement.
It never scans or clears live contents or the file-backed remainder. The
up-front page population has a real footprint and latency cost, included in the
Darwin comparison. It is not physical reclamation.

Logical lifetime ownership and future physical debt are separate. A bounded,
identity-bound native ledger retains the former until actual native removal.
Materialization queues transfer of future debt into OS footprint accounting.
Graphics admission drains that queue while holding its mutex **before** taking
a new OS measurement. A completion racing with a measurement stays reserved
until the next measurement. If this verified completion races with a graphics
budget refusal, that call may remeasure once without waiting or resetting its
existing deadline. A second racing completion cannot create a loop. Retirement
refunds only still-live logical pages
and still-future pages; queued transfers are not refunded twice.

The accounting premise is explicit: XNU charges materialized dirty internal
anonymous pages, including their full logical size while compressed, to task
phys_footprint. See XNU `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`,
`osfmk/kern/task.c` phys_footprint ledger formula and
`osfmk/arm/pmap/pmap.c` / `osfmk/arm64/sptm/pmap/pmap.c` compressor PTE removal
and reinsertion. Compression preserves that charge; it is not free memory.
Before decommit, MEM_RESET, no-access/guard or executable protection transitions
can drop that charge, the VM producer rearms the future reservation. Failed
operations leave it conservatively reserved. Native retirement alone refunds
the logical capacity. The separate signal-side scratch-recovery band cannot
receive new secured receipts; its lifecycle is not moved into this ledger.

This is a bounded policy for eligible CS2-owned private nonexecutable data.
Images, sections, aliases, write-watch, guard, quarantined/unknown lifetimes,
JIT/FEX and unsupported mappings keep their exclusions. New medium views use
bounded fresh intervals through the same producer. Entire committed host pages
remain excluded; no live data migrates. Optional mapping failures roll back the
new receipts and retain normal guest-commit semantics.

`check-cs2-private-receipts.py` compiles hash-frozen installed fa0 producers and
the actual candidate caller/controller/native mapper with owned memory. The
native CPU/GPU ledger is real; task-headroom, view/offset/owner metadata and
completion adapters are explicit. Performance measurements use actual Darwin
Mach/libproc in a different translation unit, never the modeled task APIs.
It covers startup competition, retained views, whole and 256/512-KiB medium
commits, falling modeled headroom, graphics reservations, delayed writes,
poisoned decommit/recommit, full population and retirement. The up-front cost
and full-population footprint are measured separately. A conservative control
also deducts the entire captured startup commitment from the 695/683-MiB inputs.

The linked-code gate requires both CPU and GPU consumers, native retirement,
materialization and rearm providers, pre-query settlement ordering, and the
actual byte-zero/16-KiB loop in the delivered native code. A policy string alone
cannot qualify a package. Existing FEX no-scan, graphics, UDP, WOW64 and package
checks remain required.

The Dec15 tier0 null load is separate. Its live x27/RBX is zero before the load;
saved guest state is stale and the following CASPAL does not prove a CAS bug.
This change neither suppresses that exception nor claims to repair its unknown
producer. Host correctness/performance results do not prove iPhone headroom,
texture success, frame response, connection survival or playable CS2.
