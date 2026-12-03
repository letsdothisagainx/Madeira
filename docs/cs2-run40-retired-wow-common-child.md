# Run40: retire prerequisite windows at common child boot

Input ZIP SHA-256:
`523b5f24f0bc8370ce325e8cc15cf76a4eeabd0881a6ce82b683858999321f1d`.
Current run `3B871CF0-0FD5-4E95-BA23-55AA921DF2EF`, tested source
`9fbae40fd3e799639ef0607655fa03cb3c11e431`; preserved HEAD's only later
change was IPA publication. Previous run `4DDFA015-4634-4041-B6A3-FAE65A69C0B0`
is excluded from the current measurements.

Current direct counters are 12194 requests, 11297 nonfailure results, 893 OOM
results/admission refusals, no native allocation or initialization failures,
and four view/invalid-argument results. Request 10448 needs 786432 destination
plus 65536 temporary bytes; available 201276600 is already below floor
201326592, pending zero. These are admission failures, not Metal allocation
failures. The identity-bound CS2 exit is c0000005 for owner 0x10f574000,
lease 150, PID 073c. Only local/loopback progress is demonstrated.

Native lines 115410 and 115497 release the final prerequisite windows after
native Wine retirement, but defer teardown until another 32-bit reserve.
Their timeline exits have native monotonic times 732265243761000 (lease 24)
and 732265284981000 (lease 21); the first refusal is 732448066806000, about
182.8 seconds later. Their retained data is not an estimate of total physical
savings; 4 GiB reservations are virtual ranges. Post-release dirty-region
observations are not a measured footprint reduction.

## Runtime correction

wine_ios_child_main invokes ios_wow_reclaim_dead_windows after its boot-lock
attempt and before either machine's furniture/TEB allocation. Cleanup verifies
the actual current-thread boot-gate ownership; disabled/timed-out serialization
safely defers. The old reserve-only invocation is removed, so 64-bit-only
continuation services retired windows and 32-bit setup does not repeat cleanup.

Release records a window generation, the quiescent owner's lease, a monotonic
timestamp and a pinned Mach send reference to the releasing thread. Claiming
uses the existing dead=1 -> dead=2 transition under the window lock. A fixed
eight-entry snapshot waits once for the latest eligible grace deadline, at most
three requested seconds for the whole launch, outside window/VM/group/reaper
locks. Native API/scheduler duration is not promised a hard latency bound.

After the wait, every claim is revalidated. The pinned issuer must be dead;
all registered Mach threads in the range must be dead; unexpected query status
remains busy. A bound owner's matching lease must be exiting, reclaimed and
have no native threads/count. The process's deferred TEB-reaper mutex is only
try-locked. Its lease remains registered through native graphics, VM and
JIT/alias/identity cleanup; generation-checked forgetting occurs afterwards.

Native worker joinability is recorded at the actual joinable start_thread
producer. Detached bootstrap handles are not joined/detached after their native
lifetime ends. The existing reaper handoff retains its owner/lease checks.

Native graphics releases precede VM replacement. Straddling views, unavailable
page-protection metadata or no safe session PEB refuse teardown before
bookkeeping changes. Dead-window PEB/WoW globals are restored before the first
view deletion, including a retryable native replacement failure. The existing retained
PROT_NONE reservation and guard are preserved, with no unmap hole. No JIT pool
discard, decommit, MADV_FREE or executable-policy change is introduced. Failure
restores only the still-matching claimed generation to dead=1; partial VM errors
are retryable. Success alone publishes the unadopted placeholder and releases
our Mach reference. Live Steam/browser windows are not eligible.

## Evidence and validation

Bounded per-window results and a per-call summary use existing native logs and
Export Run. They distinguish completed, stale, gate/grace/native/reaper/lease
busy, and refused outcomes. Before/after footprint/headroom samples are whole
host-app observations, with validity flags and physical-freed=unmeasured; they
are separate from deleted views and virtual reservation sizes.

The new fixture executes the actual pre-TEB wine_ios_child_main prefix, real
boot mutex/TLS handling, release/claim/reserve code, actual teardown, native
retirement helper and Mach range/death predicates. Only kernel/clock/VM inputs
and unrelated callbacks are owned metadata adapters; no real fixed mapping,
protected access, deliberate fault or captured instructions are executed.
The baseline prefix leaves a retired window/view mapped on 64-bit launch.
The candidate services it after the observed 1.2s gap plus remaining 1.8s grace.
Two recorded window tuples share one 1.9s remaining wait in the fixture.

Cases cover 32-bit adoption, native-count/live/unknown Mach retention, busy TEB
reaper, detached/joinable handoff, stale lease/slot/generation, disabled/timeout
and lost gates, competing launch/adoption, ordinary bootstrap failure, mapping
refusal/retry, repeated cleanup and unavailable clocks. Existing lazy/window
capacity and native-process retirement fixtures remain valid with explicit
retired-generation inputs. Package gates require the new compiled native
producers plus actual child-to-cleanup and cleanup-to-gate ARM64 call targets.
Source provenance now includes ios_wow.h, and cache checks bind its native input.

The DXMT post-release feedback correction, compiler reuse/idle scratch, lossless
shader storage, 32 MiB fresh-private candidate, admission reserve/credits,
TSO/STLR/recovery/QoS, launch/input protections and 768/384 MiB JIT split stay
unchanged. CS2's own surviving post-crash workers remain quarantined; this
prerequisite-window fix does not solve their cancellation/quiescence defect.

Phone validation must establish completed cleanup before heavy CS2 loading,
measured host headroom/admission changes, and responsive map interaction.
Compilation, local connection and presentation counters do not prove gameplay.
