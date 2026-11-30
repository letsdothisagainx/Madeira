# Run29: release detached thread storage outside loader synchronization

Evidence: SHA256 `eed2c2bb34c9239a23bb6f03077773e7a89ff2972d02021e87ad9888b6d1573d`,
run `0DD7DCE5-2B6E-4978-A28C-4D580F66BDB2`, tested source
`17e7283c501de3ae3fc9073972dbf4bf267e7200`, UUID
`C1D130F1-FFBB-300D-AE9F-5D8E3347D3F0`. Starting HEAD `8967b066` has only
publication/report changes after that app; these are preserved. There are 2,502
unique current-run journal records (no incident duplicates); previous Run28
is excluded. There is no observed current CS2 start. No remote-play or winhttp
survival result can be inferred from this run. The whole-run journal count is
analysis metadata, not a gameplay metric.

## Established blockage and attribution limit

Steam owner `0x104e60000`, lease5, PID0068 has loader-lock waiters naming0320.
0320 entered `RtlExitUserThread(0)`; entry is not completion. The established
critical section is the packaged native ntdll `loader_section`, pool RVA
`0xd0278` (old DLL SHA256
`e551c54c64cd0ec2d5a645f31390255dab0687e935884698e9ecaaee9502fafa`).
These addresses/identities are fixture data only. The general sampler selected
only its first64 printed threads and missed the late owner and DirectX main.
It cannot establish whether0320 stopped inside a DLL/TLS callback, PEB-lock
acquisition, or subsequent storage disposal.

The actual pinned/staged path is `RtlExitUserThread` -> last-thread query ->
`LdrShutdownThread`: FLS callback pass1, loader lock, reverse-order DLL thread
notifications, main-image TLS callback, PEB lock, TLS/FLS/expansion-storage
release, unlock, activation-context and heap thread cleanup, then terminal
`NtTerminateThread`. No shutdown hook or normal callback is skipped.

Frees can reach `NtFreeVirtualMemory` and the paired ARM64EC notification. Its
successful AFTER calls `NotifyMemoryFree` -> `InvalidateAlignedInterval` ->
`InvalidateIntervalInternal`, which can acquire the FEX code-invalidation writer
lock and invalidate per-thread cached state. Other heap frees can wait on heap
synchronization. This is source reachability, not proof0320 reached that exact
operation. The native VM/pool and FEX ThreadCreation/code/interval locks remain
real and required; no timeout, wakeup or lock release is fabricated.

The Run28 alias patch enlarged metadata capacity, returned checked receipts and
serialized publication. The new initial-drain VM scope calls fixed-table alias
callbacks, not DLL_THREAD_DETACH. Callback/capability lookup does not acquire the
loader lock or run module destructors. Private-child publication releases the
pool lock before its callback and retains VM-before-pool order. Run29 shows
protocol1/capacity672/accepted/zero-refusal records in observed processes. There
is no retained owner stack proving the new serialization caused this blockage;
that correction is retained.

## Production candidate

The old loader holds loader_section and the PEB lock while freeing storage that
is already exclusively owned by the finished thread. This unnecessarily extends
process-wide synchronization over heap/VM/FEX dependencies. The downstream
`stage-loader-thread-cleanup.py` changes that normal cleanup scope:

1. Preserve FLS callback pass1 and every existing DLL/TLS notification/order.
2. Under the original loader/PEB locks, snapshot the TLS pointer and module count,
   clear the published TLS pointer, and detach FLS/expansion pointers.
3. Release only the locks this routine acquired, through their normal APIs.
4. Dispose the captured storage in the original order using the same heap/FLS
   operations. Continue normal activation-context, heap and thread termination.

`alloc_tls_slot` already skips a thread with a NULL TLS pointer. It cannot resize
or adopt the detached array. The local count remains valid if another module
loads after unlock. FLS pass1 unlinks its data before pass2; pass2 only frees
owned chunk/storage allocations and invokes no FLS callbacks. No shared/live
mapping is reclaimed, foreign thread is touched or completion state advanced.
An inherited outer loader-lock recursion remains the caller's ownership: this
routine does not drop it. DLL/TLS detach callbacks retain loader-lock ordering;
FLS callback pass1 retains its original position before lock acquisition.

This is a source-supported corrective candidate for unnecessary shutdown lock
retention. It does not prove the missing0320 inner dependency or repair a
blocking DLL callback. Expected difference: storage disposal no longer retains
this routine's loader/PEB holds. On-device launch progress must establish whether
that removes the actual Run29 blockage. The older kernel-heavy CS2 gameplay
stall remains unresolved, and current Run29 never exercised that workload.

## Focused evidence support

A private typed NtSetInformationProcess observation copies a fixed40-byte
caller-owned metadata record. Six shutdown phase points and actual loader-lock
timeouts update64 fixed state slots plus four wait contexts using a try-only
atomic gate. No formatting, files, VM/protection changes, payload reads, guest
callbacks or suspension occur in that writer. Process owner/lease, TEB, TID,
native thread ID and monotonic capture time are kept. Observer failure is
best-effort and does not change any guest operation result or retry behavior;
PE last-error/status values are preserved. Phase6 means **storage disposal
finished**, not that LdrShutdownThread or native termination completed.

The existing first sampler pass prioritizes a recorded owner and waiter, checking
lease and available native identity, then16 newest Wine/native thread lifetimes
so late prerequisite workers are eligible. It still prints at most64 threads;
there is no additional suspension loop. Other passes retain their original idle
filter/cadence. Selection scans at most1024 thread metadata entries on the first
pass only. Existing host PC/LR and candidate-stack captures are reused; they are
not an independently verified unwind. Actual lock mapping uses a VM **trylock**,
copies only existing ledger metadata, then reports module/base/RVA/generation
outside that lock. Unavailable/busy metadata stays unavailable. A timeout is a
past observation, not proof the same owner still holds the lock at query time.

Export's timeline retains typed lock/module and separate phase/query times.
`incident-prelaunch-first.jsonl` is a separate first-window lane, independent of
remote activation and ordinary incident priority. It is marked saved only after
a successful nonempty capture and survives later incidents, snapshot, final ZIP
and preceding-run packaging. Existing post-activation and resource lanes remain.
The new file is capped256KiB. Existing documented per-run disk allocations plus
this lane stay below16MiB; native observer state is less than16KiB and no new
unbounded recording buffer is introduced. Foundation/allocator overhead and
phone observer latency are unmeasured; no negligible-overhead claim is made.

For already decoded/selected dxerror/dxinstall mirror lines, bounded source rows
add device/inode, file size/mtime, completed-write bytes, observed FD position,
monotonic capture and only a syntactically validated embedded timestamp. No path
or arbitrary message is exported by this producer. The exact byte range is
explicitly unknown; post-write size/position is not an atomic write-range proof.
Fresh mirroring of an old timestamp does not establish a current-attempt install
outcome. The gldriver helper's failure is not labeled a CS2 exit. Prerequisite
execution, registry/completion and authentication behavior are unchanged.

## Verification

Normal metadata fixtures compile the actual baseline and staged shutdown:
all six modeled storage releases retain both locks in the baseline; corrected
releases retain neither while callbacks remain locked and run once. Concurrent
module-count growth after unlock cannot enlarge the captured free loop. Owned
source transactions restore parent SCM/counter edits. Actual selection code
includes late owner/waiter/installer metadata that old first64 enumeration
missed. Try-only recording, reused owner leases/native IDs, fixed storage,
private initialized DATA export checks and safe prerequisite metadata fixtures
are covered. They do not force a hang/fault or execute captured instructions.

The native ntdll build forces loader.o recompilation for AArch64 and ARM64EC,
checks the actual initialized private cleanup ABI DATA export before publishing
those DLLs, and restores source. The final IPA gate requires the same export in
both packaged images plus the native observer. Source hashes and component
cache inputs include the owned overlay/ABI. The pinned Wine/FEX revisions and
all JIT/TSO/recovery/QoS, bounded private-memory, launch/input and admission
safeguards remain unchanged. Physical-controller validation remains pending.

Build identities, publication verification and phone-only acceptance are added
after CI completes. The next phone run must separately establish Steam launch
completion/CS2 start, survival of the previous winhttp point, then responsive
remote gameplay and actual observed controller movement/aim/buttons.

## Verified candidate build

App source `da0f38a5dacb0e8fd56cb8423310c39bb6a60eb1` passed the normal-only
[IPA build and compiled package gates](https://github.com/letsdothisagainx/Madeira/actions/runs/46324670758)
and [Linux/macOS/iPhone SDK/export checks](https://github.com/letsdothisagainx/Madeira/actions/runs/46324673770).
Packaged native UUID: `0F497C3C-06C8-3CD3-8090-CEADC306BD31`.
Both actual native ntdll cleanup ABI exports, native/JIT source hashes,
768/384-MiB partition, checked alias protocol672 and retained recovery/TSO
contracts passed. Matching symbols: `Madeira-native-symbols:46324670758`.

The immutable Actions IPA ZIP is artifact15336341473 with SHA256
`baf2fea54eacf0db9fbb8b8e6d592691ee6e1a573df6c1b7c08fc1980e9719be`.
This is the archive digest, not the contained IPA digest. Publication pins that
exact archive and source, computes the contained IPA checksum after verifying
the archive, verifies the retained dSYM UUID, publishes the same IPA, and compares
the unauthenticated public asset byte-for-byte. Public per-IPA checksums and the
symbol receipt accompany [release ipa-da0f38a5](https://github.com/letsdothisagainx/Madeira/releases/tag/ipa-da0f38a5).

The selected workspace cannot access the Actions artifact CDN under its current
HTTP policy; artifact verification runs in the established CI publisher, followed
by a separate public-asset download and checksum check. No user settings or
installation changes are required. Host/SDK/package success does not establish
phone launch completion, previous winhttp survival, playable graphics/input,
or removal of the older kernel-heavy gameplay stall.
