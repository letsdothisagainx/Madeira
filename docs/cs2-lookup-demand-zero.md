# Fresh iOS L1-only lookup initialization

The Run 907E8C42 recording is source d7110f9c, CS2 build 27215354 after
Steam's update. Its 278 all-zero L1 scans are cumulative construction events,
not concurrent caches or physical memory savings. The first texture request
missed the unchanged reserve by 7,616,712 bytes; later pressure was worse.

The downstream overlay omits ZeroScrub only for newly constructed iOS L1-only
caches. Allocation remains the full 2 MiB. AllocatorHooks passes a null base,
nonexecutable, Commit=true to the constrained VirtualAlloc2 path; the Windows
wrapper forwards MEM_RESERVE | MEM_COMMIT. Native allocate_virtual_memory takes
the reserve/map_view route, whose owned free placement installs MAP_PRIVATE |
MAP_ANON | MAP_FIXED through anon_mmap_fixed. A recycled address therefore gets
new demand-zero backing, rather than the contents of its previous lifetime.
FEX ranges remain excluded from external file backing. Failure/sentinel checks
and compiler-startup rollback remain in the existing compiler-startup overlay.

Full-L2 construction retains both scrub operations. Cache layout, dynamic masks,
lookup/insertion/invalidation, reset/decommit and destruction are unchanged.
A noinline initialization boundary permits inspection of the emitted branch in
both shipping CPU modules. The L1-only receipt is bounded (first four, then one
per 256 initializations), reports no stale-byte measurement, and touches no cache
payload. It does not govern functional behavior.

The owned host fixture compiles the actual fully staged class/header, allocator
hooks, Windows VirtualAlloc2 wrapper and native allocate_virtual_memory reserve
dispatch. Its map_view extract retains the constrained reserved-placement arm
and common view-publication tail; unrelated fixed/placeholder/kernel-fallback
routes are excluded by assertions. OS/container/config/view-bookkeeping adapters
are explicit. Real mmap performs the fresh anonymous replacement. It checks
poison/release/same-address zero-fill, neighbors, failed allocation/view metadata,
sentinels, empty lookup, insertion, invalidation, growth/shrink, clear, full-L2
scrubs, static masks and destruction. Sanitized runs cover both Windows wrapper
branches. Frozen baseline differs solely by reversing this overlay.

Darwin measurements run five warmed, separate-process intervals per variant.
Task footprint/resident/internal/compressed, faults/page-ins, mincore residency
and initialization time are captured before the separate full content check.
These owned host measurements are not persistent iPhone savings: hot caches can
subsequently touch all their pages. See the matching lookup-demand-zero Darwin
CI job for raw measurements and medians.

The package gate binds original/staged sources and recipe hashes to both PE
image hashes, actual constructor and initializer code hashes. It inspects the
HasL2=false branch and rejects payload-scan cycles in that path and constructor;
full-L2 loops remain allowed in their own branch. Old compiled constructors fail
even with the new marker. The final IPA copies must match the verified binaries
and manifest exactly. Prior callret, FIFO, UDP and native provenance gates remain.

Phone validation remains necessary for headroom, admission failures, frame/input
progress and survival after remote activation. No resource floor, graphics
setting, JIT allocation/protection or live-cache lifetime changes are included.
