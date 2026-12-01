# Run35: fixed-width WoW64 address waits

Evidence: archive8084f3b9606aa9aff15ae6a6ed5e9a91425d0cd4930abc16324365b7c05e0aba,
run64249032-81DC-4F1C-B31E-3B7296B19925, source09aac6089169807be10f003b98fce47ae19c89f6,
native519280BB-75A8-3547-B73D-504EC49502BE, Wine df1c5ea5. HEAD's subsequent
publication-only change is preserved. Current and preceding exports are separate.

The socket policy ran:16 registrations,7 reuses, no failures, peak9. This is not
a >64-lifetime phone test or prerequisite completion. No current GameAction,
DirectX execution or CS2 start is established. The host remained running.

## Source defect and scope of the candidate

The browser main0090 waits on guest79924102, canonical7279924102, in libcef.
The27 native census records read at address&~3, not at the owners halfword.
Word2 therefore means one exclusive waiter and zero owners. It does not prove
a dead holder or name the current caller/waker. Native __ulock_wait2 samples
establish parking; they do not identify which producer lost progress.

Pinned PE ntdll requests private classF00D and caches either the native futex
table or its private array. The actual native ARM64 WoW64 dispatcher rejects
F00D, so i386 uses its local12-byte queues and16-byte nodes. ARM64/ARM64EC use
the shared native24-byte queues and32-byte nodes. A wake on one table cannot
select a node registered on the other. Native cancellation also scans only
the native table. The source contract is incomplete for mixed routes. Run35
does **not** record the CEF waker's PE copy or selected queue; it does not prove
that this particular lock used a mixed route. The AtExit assertion, GL helper
SDL2 result and historical system report do not fill that gap.

The correction forwards the **operation**, not a native pointer. i386's real
RtlWaitOnAddress/RtlWakeAddressSingle/All producers use private classF00E with
a64-byte versioned record. The real ARM64 WoW64 dispatcher validates it,
translates embedded guest addresses once using the current window, and sends
the fixed record to native NtQuerySystemInformation. The native consumer
revalidates the live owner/window and complete access span. It performs the
normal comparison/registration or FIFO wake on the existing native table.
ARM64/ARM64EC's table and wait selection remain in place; all routes can now
select the same canonical-address node. Separate guest windows distinguish
otherwise identical32-bit addresses. No native list pointer crosses the32-bit
ABI. There is no fallback to a divergent private queue when this protocol fails.

The node remains on the native caller's stack until it joins the queue lock,
including after timeout or an unrelated alert. Wake-before-park is handled by
the unchanged native pending-alert word. The existing lease-bound cooperative
cancellation checkpoint removes this current thread's node before exiting.
No owner bits are reset, infinite waits polled, wakes invented, callbacks
skipped or installer results fabricated. Comparisons read only what the real
wait requires, at widths1/2/4/8; timeout and actual NT status are preserved.

## Focused evidence and packaging

The existing sampler can select a producer-recorded stale browser-main wait
during a requested launch before a visible frame. It retains the same64-thread
ceiling and existing first-UI incident file/budget. Owner/lease/native identity
is checked again at capture. Queue and entry addresses are explicitly native
while caller/lock attribution remains guest32. The aligned word comes from
the SRW acquisition's existing CAS observation, with its separate timestamp;
it is not a new payload read or a later live lock snapshot.

A watched tag uses the native node's existing four-byte tail padding; the
32-byte size and offsets stay fixed. Native/EC wakers copy this tag while they
already own the queue lock, then publish only selected metadata after unlock.
Existing native alert observations add actual Darwin/Linux wake return/errno
and issued/known fields, without changing results or issuing another wake.
Busy/dropped or pre-observation events stay unavailable. No extra sampler,
payload probe, filesystem operation or symbol resolution enters the queue lock.
Phone overhead is unmeasured; the bridge adds a syscall to guest32 operations.

Builds force the real i386 sync/loader objects and ARM64 wow64 system/process
objects. Initialized ABI exports identify both ends. Package checks require
those exports and compare actual compiler-object code against final PE wait,
single/all wake and WoW64 forwarding exports, alongside native source hashes
and linked dispatcher symbols. Old cached producers cannot satisfy this gate.

## Verification and remaining questions

Owned fixtures execute the actual staged guest producer, WoW64 conversion,
native queue implementation, native/EC wake bodies and full native NtAlert/
NtWait pending-word logic. The old rejected-query fallback is exercised with
a finite timeout: a native wake misses its private node. The candidate covers
mixed routes, wake before/after park, FIFO single/all, comparison sizes/status,
shared/exclusive release with a queued writer, malformed ABI/window rejection,
and normal native cancellation/unlink. macOS gates use the actual published
Darwin os_sync/ulock wrappers, not a pthread wait substitute. The separate
stack-node lifetime fixture has a normal-only mode; delivery uses that mode
and excludes its historical intentional ASan failure cases.

These are source/host/package contracts, not proof of Steam login or CEF
recovery on iPhone. If the browser still stalls, the precise remaining question
is whether a real release selects this live queue/node and issues an alert,
or whether the object is reset/reused or its signaller never reaches release.
The retained first prelaunch wait, caller/RVA, queue, selected destination,
native alert result and lifetime metadata are intended to distinguish those
cases. This candidate does not establish playable CS2, DirectX completion,
graphics correctness, controller delivery or acceptable phone observer cost.

Preserved: socket reuse, counted-path/architecture selection, owned TLS/env,
loader/WoW64 cleanup, launch/input, recovery/QoS, TSO/STLR, memory/alias and
quarantine safeguards;1152MiB JIT split768/384; installed data and identity.
