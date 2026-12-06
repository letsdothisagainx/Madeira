# Constrained DynamicBuffer cache credit

The installed December 6 build is cffab271 (run A0D454F7), before this change.
The Mach retry reset and retired prerequisite cleanup remain active. This
candidate does not interpret that run as a test of the cache-credit correction.
Its 254 admission refusals are separate from the preceding run's later 726.
The current first charge exceeds usable headroom by 334,216 bytes. Neither the
approximately 309-MiB startup-footprint difference nor post-crash workers are
established as reclaimable cache by this evidence.

`DynamicBuffer::updateLeaseLocked` rounded historical peak demand to four
1-MiB names while A's FIFO owned three. In a 4-MiB effective warm budget this
reserved the whole ledger and denied B credit for its two 4-KiB names, although
actual cached backing was below the cap.

Only for an effective budget at most 4 MiB, desired credit is now capped to
FIFO-owned names using the existing allocation cost. Division precedes the
bounded multiplication; the zero-cost guard is preserved. This is O(1) under
the existing registry/instance locks and adds no allocation, scan, native query
or wait. The normal larger-budget rounded credit is unchanged. No current,
in-flight or externally held allocation is freed by the credit adjustment.
Completion checks, queue domains, reuse-first allocation, explicit drains,
stale/unknown samples and post-release resampling remain authoritative.

The regression uses the actual staged methods, actual MemoryPressureSnapshot
and MemoryPressureController, and real intrusive Rc ownership with owned CPU
backing. A's three renames share one epoch and complete normally, without an
initial forced drain or fabricated OOM. Both registry orders reproduce the
frozen 92d958 method: A credit 4 MiB, B zero, 0 hits/28 misses after two warmup
frames, 32 new allocations and 15 regret events. With the correction: A credit
3 MiB, B 8 KiB, 28 hits/0 misses, 2 allocations, 0 regret events and 3,153,920
FIFO bytes, below the unchanged 4-MiB cap. Single-demand and unconstrained
controls retain identical results. Cost-zero handling is checked separately.

The normal-only harness also checks completion gaps, critical/zero headroom,
explicit drains, external growth/references, pressure changes, ownership and
module lifetime under ASan/UBSan. Historical protected-image and negative UAF
experiments are excluded from this task's execution route. The iPhone and GPU
are not simulated as measured successes.

The existing pressure receipt adds `credit=constrained-fifo-v1`. The DXMT recipe
already hashes the staging script and pressure header; package gates require
the new producer in all three real D3D11 PE DLLs and the native frontend, verify
original/staged recipe hashes and exact app/IPA copies, and reject old payloads.
The release must pin the new successful source/build/artifacts, never cffab271.

This fixes demonstrated credit starvation and unnecessary allocation churn.
Returning phantom credit is not physical RAM freed; keeping B's 8-KiB working
set actually retains that useful backing. Phone allocation cost, memory
headroom, admission failures, renderer faults, sustained gameplay and post-crash
worker cleanup remain device-dependent. No OOM/crash or 309-MiB saving is claimed.
