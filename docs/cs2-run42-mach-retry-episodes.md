# Run42: resolve retry debt only after verified native write repair

Run 25EF8EB8 (source ecf3f650, native C491A142) shows the DXSETUP thread
repairing the XAudio2_6 cookie store and later immediately dispatching an AV at
the reused tuple while loading XAudio2_7. The earlier protection snapshot is not
an observation of the later mapping. The source defect is definite: the old
16-slot XOR counter has no recovery reset. Its role in that device failure is
strongly supported, not proof that the later DLL will initialize successfully.
CS2's separate null+8 renderer failure and 52 admission refusals remain failures.
No remote activation is established in this recording.

`ios_mach_deliver_guest_exception_inner` now uses one unresolved episode per
supported registered Wine thread. Full keys include registry generation, kernel
thread ID, port, TEB, owner/lease when the existing owned TLS identity is available,
native PC, address, exception class and access. Normal registry registration
copies the identity after server/worker initialization; no guest payload or
foreign TLS pointer is retained. Duplicate registration of the same native
lifetime preserves its generation; purge invalidates it. Unstable/missing
identity, unexpected concurrent Mach ownership, or ticket saturation grants no
transient allowance and follows normal guest delivery, without borrowing another
thread's count. There is no hash eviction. Three unresolved observations still
dispatch. Guard/alignment and alias/SMC ordering remain intact.

The existing POSIX readable-page write repair captures a matching episode ticket
before mprotect. After mprotect it queries native protection, checks returned
region coverage and write access, and revalidates the complete lifetime/key.
Only that verified result may CAS the unchanged ticket to resolved. A concurrent
observation invalidates a stale reset; a reset racing an observer's initial
snapshot makes that observation first, rather than third. No lock is held across
mprotect, query, logging or recovery. Query failure, noncoverage, insufficient
protection or identity change does not reset or claim verified recovery.

Storage is fixed: 512 identity publications and episodes, 81,920 bytes on ARM64,
plus counters. Native registration adds one THREAD_IDENTIFIER_INFO query per
registration, outside exception handling. Fault lookup is at most 512 atomic
port probes; only a candidate's full identity is sampled. Repair adds one
post-mprotect region query and releases the query's object port. No suspension,
page read, page warming, emulation, new protection scope, or background work.
Evidence has independent first-16/per-1024 limits for five event classes; logging
never governs handling. Actual iPhone latency/overhead and memory effect remain
unmeasured. Existing sanitized native logs carry the bounded evidence.

The regression executes the production Mach retry and POSIX repair blocks with
explicit kernel-result adapters, plus the actual identity/ticket helpers. Its
frozen tested counter reproduces stale escalation. It covers verified reset and
image reuse; unresolved third observation; repair/query/protection/coverage
failure; lifetime and full-key collisions; saturation/missing storage; stale
reset and a reset after an observer's snapshot; publication concurrency; and
ordinary near-null fault delivery. Existing FEX replay, per-thread fault-stuck,
WoW32 observer checks run normally. Embedded-signal ownership/pipe checks use
--normal-only: historical SIGSEGV programs compile without execution, and only
signal dispositions and ordinary pipe I/O run. The initial new validation route
mistakenly executed that legacy host child-crash case; this was corrected before
the final delivery gates. Historical protection, guard/alias and cross-page
scenarios are compiled only, never executed. iOS
native compilation/package gates separately check the real platform code.

This is a retry-lifetime repair candidate. DXSETUP completion, startup cost,
physical headroom, CS2 playability, visuals and physical controls require a normal
phone run. It promises neither recovery of the 342-MiB starting-footprint change
nor resolution of the separate renderer or kernel-heavy gameplay failures.

The first final-image gate exposed a package-inspector assumption: the compiler
inlined the stack prefix formatter into instruction immediates, so the emitted
prefix was not a contiguous binary string. Actual emitted prefix/event arrays
now have retained storage, and the bounded evidence producer is out of line.
The final gate requires that defined producer plus direct compiled calls from
both Mach delivery and POSIX bus recovery, not policy text alone. This does not
change retry or repair eligibility; it makes the actual producer verifiable.

The compiled caller gate also follows the normal single-use delivery inlining
into `ios_mach_exception_thread` and cold bus-handler fragments. An archived-image
inspection checks the actual caller names before final delivery; this is static
compiled-image analysis, not another device sampling mechanism.
