# Run31: requested builtin machine and first stalled Steam UI

Run `55B2B698-C84E-4A9C-BF93-9BB491DF1520` tested app source
`25de507a5fc2561c37990e1194cfa48009e0b404`, native UUID
`48D444CB-496D-30B5-AA70-0D1B1BA797E4`, build/symbols 46338763282.
The supplied ZIP SHA256 is
`74cbdf3bc409efa640babee3461885b6a89b482987686876b47abaa6edf54dab`.
Wine remains pinned to `df1c5ea51e194937ac204bc3120922dc56a61bec`.
Current native and structured sources were inspected separately from the prior
run and historical console/installer contents. This run did not establish a CS2
start or any new gameplay/controller/graphics result. The previous guest32
cleanup and WOW64 bridge were present; their absence is not the diagnosis.

## Production defect and correction

Stock regsvr32 LoadProc retries ERROR_BAD_EXE_FORMAT by inspecting the target's
resource image header and calling reexec_self with its machine. KernelBase
forwards PROC_THREAD_ATTRIBUTE_MACHINE_TYPE as PS_ATTRIBUTE_MACHINE_TYPE.
NtCreateUserProcess sends that value to the server. The tested iOS spawn path
instead derived early child identity from the initially opened PE. Thus explicit
machine and early furniture could disagree. The iOS builtin shortcut could also
keep that incompatible prefix image, with the final real mapping rejecting it.

Run31's fresh sequence is DXSETUP -> registration helper -> resource-image retry
-> ARM64 early furniture/no guest window -> main mapping c00000bb -> registration
exit3 -> DXSETUP -9. The original target and requested machine are unavailable;
the preceding xactengine load is not identified as the failed target. Successful
infinst children and the outer installscript's exit0 are separate results.

The normal process producer now resolves the effective machine before server
creation/spawn. For an incompatible **real Wine builtin executable** directly
in an existing canonical system directory, it opens the matching immutable
bundled farm (native ARM64, i386 or AMD64/ARM64EC), queries its real image and
validates builtin/executable/machine compatibility. The selected open handle,
startup image path and image metadata replace only local parent state. The
original caller parameters, arguments and prefix links remain intact.

The trusted bundle root comes from the existing loader's own initialized path,
not WINEDLLPATH or a captured address. Disabled/native-only restrictions are
checked before substitution. Application executables, DLLs, nested/traversal
paths and incompatible/missing selected variants are not silently substituted.
Compatible ordinary calls retain their file. Genuine ARM64X compatibility and
the existing managed/native promotion exception remain. No PE header is relabeled
by this change and virtual_map_image's final machine check stays in place.

The same effective machine reaches ios_child_args and ios_child_main_machine
before guest-window, TEB and PEB allocation. Main-image observations are scoped
around the existing load_main_exe call. Mapping records use the real mapping's
already available image metadata, not a stale global after a failed open.
Selection, server machine, early identity and final map/load results are distinct.

## Registration evidence and packaging

All three real regsvr32 producers are rebuilt, including the independently
cached i386 farm. A source-owned overlay records the original load result,
requested retry, actual CreateProcess IDs, exit-query result and final load-failure
exit. It restores LastError/LastStatus and changes no registration result or
installer receipt. Public basename disclosure is a finite list; unknown/private
names stay unavailable. The pointer-free record is exactly64 bytes on both ABIs;
only its private class is added to the existing native WOW64 dispatcher. Existing
40/96-byte loader records and their checked address conversion are retained.

Native records use the existing fixed ring and utility persistence. Architecture
requests retain parent/child PID/TID and owner/lease where available, requested
presence/value, original/selected/effective/server machines, branch and status.
The bounded summary links helper/retry lifetimes and current native prerequisite
exit observations. Missing statuses remain unavailable; LastStatus snapshots are
not relabeled as authoritative Metal or DLL API results. The summary serializes
to at most16KiB, retains at most8 requests/4 helpers/4 prerequisite exits and
reports omitted/overwritten data. Rolling source records remain separate.

Final package checks require initialized registration ABI data in all three
genuine regsvr32 executables, matching architecture/hybrid/import/source receipts,
and the checked ARM64 WOW64 bridge capability/code. Existing compiled cleanup and
WaitOnAddress proofs remain mandatory. Changed native sources/headers and owned
recipes participate in provenance/cache checks.

## Separate UI stall: still unresolved

Helper PID008c/TID0090 stops polling and presenting before Steam's response
request. The attached window's five outcomes, stale endpoint replies and ulock
samples do not prove a responsive prompt, lost wake, loader-lock recurrence or
that nearby thread0190 owns anything. This patch does not invent its waker or
force an interaction. The existing real Steam view handoff is preserved.

Focused producer capture is restricted to the actual **i386 web-helper initial
thread**, identified during ordinary loader initialization from process metadata.
Its observer storage is ordinary guest32 private RW data; no new native JIT-pool
writer or protection change is introduced. Only real queued indefinite/long
address waits receive the extra fixed metadata; a failed comparison does not
issue a UI observer call. There is no global all-thread/every-wait trace.

Original comparison loads supply the recorded values; queue/copy/entry and return
caller are metadata, never dereferenced later. Entry/return, original timeout,
actual wake selection/alert status and known waker identity remain distinct.
Native storage reuses the bounded wait slots, with try-only access and no formatting
or I/O on those paths. No new wake, timeout, instruction, ownership or eligibility
semantics are introduced. Loader-specific capture remains independent.

During a pending CS2 launch, stale attached-window and poll progress requests a
capture. The existing bounded sampler validates live native thread ID plus
owner/lease; it reserves a slot within the unchanged64-capture ceiling. Changed
wait identity is explicitly unavailable, not silently merged. Bounded module
metadata resolution and formatting occur after resume. Endpoint reply age,
last-observed launch stage, foreground state and suppression/query reasons stay
in the same export.

The independent first UI incident is at most128KiB. It may upgrade once from
progress-only to validated detail and later ordinary incidents cannot replace
it. Current and previous-run copies pass through the actual ZIP/manifest path.
Existing <1MiB recorder payload and16MiB disk targets remain; additional fixed
request metadata is below1KiB plus the size-capped summary. Swift allocator
overhead and actual phone observer latency are unmeasured. Drops are observable;
coverage is not exhaustive and an already blocked, unavailable producer remains
unavailable rather than being probed.

## Validation boundary

Normal owned metadata fixtures execute the real selector and staged wait/wake
functions, dispatcher/record validation, cleanup/lifetime ordering, source build
transactions and failure propagation. SDK, actual compiled package and final ZIP
checks are separate gates. No deliberate crash, protected-page/page-revocation
experiment, cross-page experiment or captured instruction execution is used.

Phone validation must establish that the retry selects/maps a compatible image,
the real prerequisite result advances, the waiting Steam UI is serviced, and CS2
actually starts. Surviving winhttp, sustained remote frames, correct visuals and
observed physical controls remain further unverified acceptance steps. This
source-supported startup correction is not a claim to repair the older kernel-
heavy gameplay stall.
