# Run30: guest32 loader cleanup and observation bridge

Run `5A869B3E-168D-48BF-B2EF-7FC87F4D8812` tested source
`da0f38a5dacb0e8fd56cb8423310c39bb6a60eb1`, native UUID
`0F497C3C-06C8-3CD3-8090-CEADC306BD31` (build 46324670758).
The supplied ZIP SHA256 is
`83a547766a65faf314373da24e71be7f22b7a13141d5c6ace754333788e3e164`.
This session did not start CS2. Previous-session files are separate evidence.

## Established blocker and limit

The current guest32 Steam helper main thread waits for ntdll's loader_section.
Its identified owner is a recently created thread, observed after alloc_thread_tls,
parked in an address wait within libcef. There is no established shutdown entry
for that owner. The native alert wait is the parking primitive, not the identity
of the guest dependency or its expected waker. Thread attach/TLS callbacks execute
under the loader lock; their original ordering must remain intact. Neither a lost
wake, dead owner nor leaked SRW ownership is established by these observations.

The actual tested IPA has initialized MadeiraLoaderCleanupABIV1 in AArch64 and
ARM64EC ntdll and lacks it in i386 ntdll. The independent guest32 producer only
applied the WaitOnAddress lifetime overlay. The native WOW64 process-information
dispatcher also lacked the private 40-byte loader observation forwarding case.
Those are concrete architecture/bridge omissions; completing them does **not**
establish that Run30's thread-attach dependency is repaired.

## Runtime correction

The existing cleanup overlay now also wraps the independent i386 ntdll build,
after the existing WaitOnAddress lifetime overlay. Both loader.o and sync.o are
invalidated and the final i386 DLL is checked after the cached farm is copied.
As in the native implementations, DLL/TLS detach callbacks retain their original
loader-lock ordering; FLS callback pass 1 remains before that acquisition. After
callbacks, only the exiting thread's TLS/FLS/expansion pointers are detached under
loader/PEB synchronization, with the TLS array count snapshotted. Heap disposal
then occurs after releasing the holds acquired by this routine. Other module
loads skip the published NULL TLS pointer. No lock owner/count is rewritten,
callback skipped or thread completion fabricated. Recursive outer holds, if any,
are not forcibly released. The ordinary before/after fixture demonstrates exactly
once disposal and immunity to subsequent TLS module-count growth.

The actual AArch64 WOW64 producer is rebuilt with two narrowly scoped private
cases: existing v1 class 0x4d4c4701 remains exactly 40 bytes; additional address-wait
metadata uses a separate 96-byte class 0x4d4c4702. Sizes, version, current-process
handle, calling thread identity and guest32 pointer widths are validated. The
dispatcher translates the record buffer once using its existing get_ptr path;
embedded pointer fields are translated once through the live WOW64 window into
a local copy. Numeric comparison values are not pointers. The native consumer
checks the process lease and window again. Actual native status propagates;
the PE producer restores LastError/LastStatus. No other private classes, notably
the architecture-dependent futex-table query, are forwarded.

The original stack-node WaitOnAddress lifetime fix remains. Wait selection,
timeouts, queue ownership, alerts and completion semantics are unchanged. No
second runtime change is claimed for the unresolved libcef wait.

## Focused bounded evidence

Existing producer phases now distinguish attach from shutdown. A loader-owned
RtlWaitOnAddress captures its caller, address/width, queue/table-copy identity and
the values from the **original comparison loads**, without rereading payload.
Contended SRW paths preserve their producer return caller as an observation, not
an unwind or present instruction. Wake selection and actual NtAlert result are
separate observations; an issued native wake call does not prove consumption or
a kernel wake result. Known waker identity is retained when available.

Fixed native storage (all loader phase/wait arrays together) is below 16 KiB.
Writers use try-only gates and do not format, allocate or write files. Missing,
busy, capacity-denied and changed-lifetime observations are explicit. A matching
active wait can identify an owner even without a phase. The sampler's existing
64-capture ceiling/cadence and live native-ID/lease validation remain unchanged.
No additional suspension or stack-walk loop is introduced.

After resume, a metadata-only guest32 loader inventory pass (maximum 128 nodes)
resolves the lock and already captured return addresses. It reads bounded TEB,
PEB, loader-entry metadata and public module basenames; no guest payload or new
stack reads. Only an explicit public module allowlist is disclosed. Query time,
duration, status and lifetime consistency are separate from capture time.
Current/saved contexts remain distinct; lack of a generic FEX decoder is not
reported as proof that a sleeping guest is native-only.

A dedicated first WOW64 prelaunch incident reserves at most 128 KiB in addition
to existing bounded lanes. Its trigger is the typed loader timeout, not generic
sampler output or gameplay activation. Inner-wait details are emitted first.
The independent capture precedes normal incident-priority rejection, is marked
saved only on successful nonempty capture, and survives later failures. The
snapshot and final ZIP allowlists include it for current and preceding runs.
Existing recording payload/disk limits remain below 1 MiB / 16 MiB per run;
allocator overhead and phone observer time are not measured here. Counters expose
misses/drops; there is no claim of complete coverage or an exhaustive latency bound.

## Build and ordinary verification

Fixtures execute actual staged cleanup and wait/wake functions with ordinary
owned metadata, both wire layouts, real WOW64 dispatcher prolog/private cases,
native receiver, module walker, lease/native recycling, bounded capacity and
source restoration. No deliberate crash, protected-page access, page revocation,
fault injection or captured instruction execution is used. Swift fixtures cover
producer-line parsing and recorder -> snapshot -> final ZIP/manifest with both
run identities and later incidents. The normal CI profile excludes historical
deliberate-fault experiments.

Final package verification requires initialized ABI data in all three ntdlls,
the actual ARM64 WOW64 bridge export, exact image/source hashes and relocation-
masked rebuilt-object-to-linked-code receipts for cleanup, RtlWaitOnAddress and
the bridge. i386 loader/sync and ARM64 WOW64 process objects are rebuilt explicitly.
The separate existing IOSB proof remains mandatory. Native provenance includes
the observer and bridge recipes; complete-IPA cache invalidation includes them.

Phone validation remains: Steam progresses and starts an identified CS2 lifetime;
CS2 survives the earlier winhttp alias point; then a remote session produces
sustained responsive frames, correct graphics and observed physical controls.
The CEF inner dependency/expected waker and older kernel-heavy gameplay stall
remain unresolved. This candidate must not be reported as verified gameplay.
