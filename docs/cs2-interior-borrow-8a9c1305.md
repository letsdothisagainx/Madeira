# Fresh interior coverage candidate — Run 8A9C1305

Installed source ad43b5dcf483652908840cfc5abf94cba5bf9ae6, implementation
96d04d7f, UUID F53E3B37-0F2D-304A-B974-4C980D9C194E. Branch started clean
at publication a874010d; no reset or unrelated changes. Archive SHA-256
f1562058654b336dd658ae429f2cac9b685f4d5c67ad9bb6dde5cb2e9c9bb060.
Current process 0308, main 030c, native lifetime 5003060, owner 0x10a34c000,
lease 21. Previous namespace 2716C6A1 is excluded.

## Independent evidence

Hooks 1779→1780 span 592420357743000–592436420464000, exactly 16.062721 s.
Thirteen fully contained main intervals total 15.278691 s, 5.511287 s kernel
and 0.180858 s user CPU. This does not account for all wall time. Fourteen
PC resolutions include twelve animationsystem.dll. Six matching sites are
aligned noncrossing release stores in one 32-MiB external-pager region within
a 1-GiB view; region-relative offsets are 5.531258, 8.380875, 7.175789,
9.513680, 7.741783 and 15.750008 MiB. Those values occur only as fixture data,
never production selectors. Region boundaries need not be commit boundaries.
Post-resume mapping queries cannot establish a captured fault or its cost.

The retained periodic foreground remote range is hooks 1700–1926, 226 advances
across 122.025751 s. Eight *consecutive-hook* gaps exceed three seconds, totaling
65.060326 s. This broader retained range differs from the supplied comparable
199/119.14-s subset; missing individual hooks cannot be reconstructed from a
periodic observation. GPU log line 61616 reports 64 frames / 77.286 s and
1.137 s GPU execution. Neither number establishes steady gameplay FPS.
Whole-host I/O and fault counters do not identify a file or thread.

Census 57158–57161 → 63667–63670: general held 8 MiB, stream held
16,777,216 → 16,711,680 bytes, 1,492 additional subcommit candidates, no new
grants, view denials +1,328 and band denials +403 (not disjoint counts).
Fresh selection increases 1,332,871,168 bytes; logical selection
is not physical memory freed. File-backed coverage increases 1,327,628,288
bytes; eleven additional retained reuses cover 5,242,880 logical bytes. The stream remains below its unchanged 24-MiB
limit because each view is capped at 4 MiB and each band at 1 MiB.

The longest stall precedes the export request (native monotonic
592473622681000) by over 37 seconds. Export runs on a utility queue; native log
63204 records the request and subsequent Metal/input lifecycle rows show two
inactive/active pairs. Sharing/export can add CPU/I/O contention and later
foreground changes, but cannot cause the earlier independent stall. No evidence
attributes its exact scheduler or pager cost. No lifecycle, network, Metal
background policy or timeout is altered. The final native graphics tail
preserves 35,689 nonfailure results and zero failures; it is retained unchanged.

## Functional change

Small/direct and learned-whole behavior is preserved. An eligible actual fresh
subcommit of at least 8 MiB in the second half of an established large view can
borrow unused streaming capacity, up to 12 MiB per view and band. Small requests
cannot use that enlarged limit. The global streaming cap stays 24 MiB, general
8 MiB, aggregate 32 MiB; learned whole views still share the aggregate cap.

Two equally sized windows are centered in the two halves of the *actual fresh
interval*, at most 4 MiB each and one quarter of the request overall. This avoids
prefix-only coverage without sampling payloads, consulting game instructions,
using region-query boundaries or predicting future ownership. The planner
checks host alignment, containment, arithmetic and band boundaries; unsupported
geometry retains the original conservative path. Geometry is independent of
free credit so a full-cap recommit can find its own retained receipt.

Each window separately retains the existing fresh physical query, two-floor
margin plus held/request cost, owner/lease/view identity, native anonymous-zero
producer and success-only charge. Existing ready receipts require another
successful zero replacement. Refused windows coalesce with file-backed gaps;
only successful anonymous windows split the file producer. No live mapping is
migrated, no committed guest page selected, no file extent overwritten. All
operations stay inside the original VM lifetime protection and authoritative
commit result. Work is bounded to two windows, fixed metadata and three file
ranges. This can add native map calls and extents compared with a single file
mapping; it does not promise fewer syscalls. Existing release receipts and
bitmap accounting retire exact pages and recover charge only on real native
removal. Partial readiness and foreign overlap fall back conservatively.

Relative position is not proof of write heat, dense commitment or chronological
growth. An early high-half allocation can still borrow; no universal late-phase
guarantee is claimed. A new low-frequency swap-interior-v1 census reports planned logical coverage,
actual grants, reuse and current/peak charge, never physical RAM freed. No live
recorder rate or ring capacity changes. Native package gates require executable
planner and producer definitions and their actual commit, mapper and rollback
call paths; adding strings to an old binary is insufficient.

## Production-path validation and limits

The hash-frozen installed header/caller and candidate execute the same actual
protection decoder, pre-mutation freshness planner and commit caller. Four
large views first receive mixed 512-KiB commits in multiple bands: 8 MiB general
and 16 MiB streaming. Four earlier 32-MiB commits remain live in the first half of those reservations.
A later skewed 32-MiB fresh request in the second half is wholly file-backed
in the installed implementation. Candidate uses two 4-MiB interior windows:
file transitions decrease 32→24 MiB and four of six representative store pages
become anonymous instead of zero of six. The rejected first candidate lends those 8 MiB to an earlier 32-MiB commit and
still covers zero later sites. A hash-frozen production header reproduces that
miss; second-half eligibility preserves the loan for later reservation growth.
This is 66.7% sampled-site coverage,
not a measurement of traffic-weighted phone faults or saved RAM. An unknown
real commit layout may produce different coverage.

Tests cover 64 sustained native retire/admit cycles, late competing views,
partial/duplicate retirement, unknown/insufficient pressure, native/file failure,
64 reused-owner lifetimes and four concurrent allocators through existing VM
serialization. The native mapped fixture uses real owned anonymous/sparse-file
mappings and the actual zero producer, verifies every byte and neighboring
sentinels *after* timing, exercises full-range poisoned decommit/recommit,
refusal and complete retirement. Other-view budget occupancy is an explicitly
modeled metadata adapter; the companion replay exercises all four callers.
Darwin additionally requires actual region queries confirming the selected
window is anonymous and its remainder externally paged.

The ordinary store workload has 3,145,728 release stores; no msync, eviction,
pressure injection or protected access. It prints p50/p95/max latency,
user/kernel CPU and minor/major faults separately for installed and candidate,
normal and sanitizers. Warm resident pages, tiny timings, compiler layout and
host scheduling limit causal/performance conclusions. Linux results do not
prove Darwin pager behavior; Darwin results do not reproduce iPhone memory
pressure. Byte transitions/charges are logical measures, not physical storage
traffic, measured footprint savings or an explanation of whole-host GB writes.

Preserved gates include retained-zero/union, mixed-fresh, ownership/alias,
private pager, deferred file retirement, upload-tail, completion/reclamation,
small buffers, constrained FIFO, shader compression, lookup/callret, TSO/STLR,
768+384-MiB JIT and UDP/reference/Metal/SDK checks. Phone acceptance still needs
normal foreground Mirage team selection and sustained responsive rendered play,
with textures, input, late failures, timeout behavior and survival checked
separately. Existing installation/account/configuration stays intact.
