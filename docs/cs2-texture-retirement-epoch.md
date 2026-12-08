# Texture admission: completed returns at an unchanged GPU frontier

Run F233A879 (8c9521ab) retains 232 directly attributed admission refusals,
followed by 1,269 successes. Its first request is short by 1,330,208 bytes
above the unchanged 201,326,592-byte floor. These observations do not identify
which particular allocation could have recovered that headroom, or join a
later success to a refused texture. The later console-only failures and lack
of a captured current CS2 exit retain their separate coverage limits.

Source inspection established a distinct reclaim omission. DynamicBuffer's
recordQueuePushLocked advances retirement_epoch when an already GPU-complete
allocation is returned to its FIFO. Its own duplicate-sweep suppression knows
about that epoch. ReclaimTextureGrowth had a separate thread-local stamp using
only queue domain, completion frontier, request size and emergency state. That
outer stamp could prevent the registry from observing the new completed return.
A deferred command-list return need not advance GPU coherence.

The correction adds the existing registry epoch to that outer stamp. It reads
one acquire atomic only when texture recovery already runs. There is no new
resource walk, wait, memory query, backing allocation or logging stream. A
changed epoch permits the existing bounded cursor sweep; an unchanged stamp
still suppresses duplicates. The epoch grants no ownership or completion right:
queue domain, per-allocation completion, current/in-flight references and native
Metal lifetimes continue to control release. Released references leave both
cache locks before measurement. PrepareTextureGrowth still obtains fresh
headroom and a genuine creation reservation; errors, floor, forecasts and bounded
waits are unchanged. Unrelated-domain epoch changes may cause a conservative
extra sweep but cannot authorize a foreign release.

The production-extract regression combines the actual PrepareTextureGrowth,
ReclaimTextureGrowth, DynamicBuffer methods, intrusive Rc ownership and pressure
controller. The frozen 8c9521ab helper retains a newly completed 2 MiB return and
continues refusing the request at the same frontier. The correction destroys
that otherwise unreferenced backing, remeasures modeled headroom and admits it.
Pending, foreign, current, externally retained and unknown-pressure cases retain
their proper semantics; 100 unchanged calls cause no additional registry walk.
Native memory readings/Metal completion are explicit fixture adapters. This is
not a measured 2 MiB physical saving on an iPhone or a claim that all Run failures
will disappear.

The existing real-Metal GPU/readback/native-lifetime gate passed on standard
xcode-27 before the final build. No paid runner, pool expansion, graphics change,
JIT reclamation, lower floor or extra timeout is part of this candidate.

Next phone validation: install over the existing app, launch/join Dust II using
the normal foreground flow, then Export Run. Compare actual headroom, direct
admission failures, visuals, frame/input progress and survival. The bounded trim
receipt includes texture-reclaim=retirement-epoch-v1 and the completed-return
epoch. Selected/detached capacity must remain distinct from physical footprint.
