# Run32: retain the effective selected executable pathname

Evidence: current run C32BA8D7-544C-419A-A628-FAA91722888A, app
`a2a1dbd38eb5f9863ce7783d5a6f5965b191a8e7`, native UUID
`F6E61C27-5A5B-377F-8AFB-FB047E5A1EE1`, build/symbols46394819868.
ZIP SHA256: febb97c1f746710bdf6c1b10e139068b4696b8e2dbf76d446fbb76e0dc3bd5ad.
Wine remains df1c5ea51e194937ac204bc3120922dc56a61bec. Current rows are
separate from the previous namespace and historical game logs; timeline copies
are deduplicated by run/sequence. No CS2 start or new gameplay result is established.

## Confirmed source defect and observed boundary

The current helper's target is xactengine2_0.dll. Its initial load fails
c000007b/Win32c1. Retry request32 explicitly requests8664, selects the8664
bundled image from an originalaa64 image and creates child039c/03a0 with early
machine8664. That change ran. The child then fails get_nt_and_unix_names for its
**main executable**, returns c0000135, and the parent helper exits3. Fresh
DXSETUP030c exitsfffffff7(-9). This is distinct from Run31's c00000bb rejection;
it does not prove the target DLL is absent.

Pinned Wine file.c initializes optional nt_name.Buffer=NULL. On successful
lookup, attr.ObjectName can still point to the input name. The tested selector
freed that input and installed the optional output unconditionally. Thus a
successful selected-file open could discard the effective name and serialize
zero pathname bytes. The source defect is confirmed and matches the observed
failure boundary. The original export did not record the serialized length, so
an empty string is not a directly captured device fact.

## Runtime correction

The selector queries/validates the compatible real builtin as before, then copies
**selected_attr.ObjectName**, while both input and optional replacement remain
alive. It validates the non-null buffer, nonempty absolute name, even byte length,
USHORT length/terminator bounds, MaximumLength and absence of embedded NULs.
The independent terminated copy is published with the selected handle/metadata
only after every operation succeeds. Failure closes only the new handle and
frees its names; caller attributes, file handle, NT/Unix strings and metadata
remain unchanged. Both API allocation forms have one correct cleanup.

create_startup_info rejects invalid image names; its caller reports genuine
allocation failure instead of returning the previous successful lookup status.
The child copies the serialized NT name with the same checked owner helper,
leaves reconstruction cursors unchanged on allocation failure and propagates
that failure. The NT spelling is retained independently of the DOS form used
in process parameters, then reaches load_main_exe/open_main_image. A failed
child resolver frees its optional outputs and retains the original collapsed
DLL_NOT_FOUND behavior. Its raw resolution status is recorded separately.

No PE header, command line, installed link, load-order restriction, application
image or installer result is changed. The final machine check, hybrid/.NET
exceptions and prior guest32/WOW64, WaitOnAddress, alias, TSO/STLR, recovery/QoS,
input/launch and memory safeguards remain. JIT stays1152MiB(768/384); the fresh
private candidate stays32MiB with its reserve/headroom checks.

## Focused evidence and summary

The existing fixed48-word architecture record now carries optional versioned
path metadata: rewrite status, selected/serialized/reconstructed byte lengths,
raw resolution status/scope, checked reconstruction status, finite public exe
variant and internal fingerprint equality results. Paths and fingerprints are
not exported. Equality is correlation of selected spelling/Unix lookup, not a
file-inode query. Request, process/parent IDs and owner/leases remain separate.
Successful paths carry these fields in the existing architecture stages; only
a failed early reconstruction adds a record. No guest payload read, new sampling
loop, protection change or filesystem log
is added to these producers.

The16KiB summary stores compact canonical requests and helper references instead
of embedding whole common records at every stage. Retry binding uses explicit
machine, parent lifetime/thread, selection interval and available native thread
identity, with a nonzero returned child PID used only when it exists. Zero PID
cannot be an identity. Known final-machine metadata and its availability label
survive later unavailable placeholders. Request detail is capped7168bytes,
helpers5632bytes, and2048bytes are reserved for up to4 prerequisite outcomes;
limits/overwrites are exported. These budgets remain inside the existing
recording limits. Actual iPhone allocator/observer overhead is unmeasured.

## UI review and validation boundary

Run32 polling reaches32496 with11ms final age. The user already requested Open
Steam at14:03:03UTC. That handoff reveals the existing compositor, leaving Wine
visibility, z-order and focus protections intact; its success is not prompt
identification or input consumption. The recorded candidate windows are hidden;
500f6 is later detached after visible=0 window-position records. No reliable
prompt/modal identity or source-proven erroneous selection was established.
Do not force-show/activate an unidentified hidden window or broaden the stalled
UI predicate merely because no incident fired. This patch leaves it unchanged.

The ordinary fixture executes pinned Wine get_nt_and_unix_names with owned
ASCII file-resolution adapters, the actual selector, actual startup serializer,
actual child NT/DOS reconstruction and actual load_main_exe/open_main_image.
Native mapping is a metadata-only adapter: no PE/captured instructions execute.
It reproduces the tested no-replacement hole, passes both rewrite forms across
native/i386/AMD64, retains hybrid/managed/load-order behavior, and checks every
selector allocation failure, missing lookup, parent/child allocation failure,
unchanged caller state and exact frees/closes. The frozen baseline is hash-checked
and works in shallow CI checkouts. Run32 typed rows exercise summary request32
binding with zero returned PID, final-machine consistency and retained DXSETUP
failure after250 routine updates. SDK/package and public-download gates are
separate delivery checks; none establishes phone gameplay.

The next normal phone run should distinguish retained selected name/child lookup,
real registration and prerequisite completion, then actual CS2 start. The CEF
prompt question, older kernel-heavy gameplay, visual corruption and physical
controller delivery remain unverified. Export Run remains the one-ZIP workflow.
