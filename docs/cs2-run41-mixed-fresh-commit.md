# Run41: fresh coverage inside mixed private commits

Input: `Madeira-Run-Diagnostics(20261204-020546).zip`, SHA-256
`9a6acf9676210a3c3c096d3ddf22468167d1e357b21c73fc68241ad7590c8195`.
Current run `9CF46570-0BC8-4D22-9F99-681FD69F8BD5`, tested source
`fb097e01cd9f154a67ee6475cb6f921ddc3e17d3`. Current HEAD added only its
publication workflow. Previous-run records are excluded from current analysis;
incident copies are identified by run ID and sequence.

The common-child cleanup executed before CS2: two candidates completed, with
55 and 72 views removed. The supplied analysis records a concurrent host
footprint decline of 52,347,120 bytes; that is not exclusive attribution of
physical savings. This correction is preserved.

Current first refusal 14950 is a local-loopback 1024×1024, format-152, nine-mip
texture with initial data. The retained direct request charges 1,463,632 bytes:
1,398,096 destination plus 65,536 upload growth. Available 201,360,272 is
33,680 ABOVE the unchanged 201,326,592 floor, insufficient for the request.
Final cumulative direct results are 25,984 requests, 25,695 nonfailure results,
287 admission/OOM refusals, no native-allocation/initialization failures and two
view failures. Repeated snapshots and console messages are not additional
failures. Remote activation/physics was followed by identity-bound c0000005;
the exact renderer site is +0x7a2fe with a null operand. No guest instruction,
HRESULT or null-parent validation is bypassed.

## Production change

Previously `ios_commit_existing_view` excluded a whole request on any existing
commit, and `ios_swap_commit` excluded a whole request on any file overlap.
Neither exclusion quantifies recoverable RAM.

`cs2-mixed-fresh-v1` plans eligible intervals BEFORE `set_protection`, while
`virtual_mutex` protects the same view and mappings. It requires the current
CS2 native owner/lease, nonzero view generation, a private writable data view,
wide mode and the existing bounds/protection/alias/native-view exclusions.
Only complete 16-KiB host pages wholly inside the request/view qualify, with all
four 4-KiB guest pages uncommitted. Existing commits exclude their entire host
page; existing file extents and their offsets are never replaced.

One extent-table pass collects at most 64 relevant intervals, bounded insertion
sorting merges holes, and a monotonic metadata walk forms at most 64 fresh
runs. Each run must meet the unchanged minimum. The scan is capped at 65,536
host pages (1 GiB of address coverage, not a payload read). Fragmentation-capacity, arithmetic
or identity uncertainty leaves optional backing unselected. Requests beyond the
new scan budget retain the original whole-span walk/decision, so larger
all-fresh requests keep their previous coverage without duplicate scans. The plan is 1,120
bytes plus 1,024 bytes of nested hole scratch; there is no heap allocation or
new diagnostic I/O in planning/application. All-fresh coverage remains linear
in guest metadata plus the existing bounded extent ledger.

The original `set_protection` executes once on the original request. Its failure
permits no backing/offset/churn admission. After success, the saved owner/lease,
view generation/base/size and quarantine state are revalidated, without any
unlock/relock interval. Every selected run uses ordinary `ios_swap_commit`,
including the unchanged 32-MiB aggregate anonymous allowance and fresh native
pressure query, file cap, minimum, zero-offset allocator, actual shared mapper,
pager advice and success-only accounting. Optional failure preserves committed
anonymous memory and guest success; earlier successful runs remain accounted.
Decommit, copy-back, quarantine, punching and offset reuse are unchanged.

Existing low-frequency stats add selected/backed logical bytes, host-page
commit/boundary/backing exclusions, small/protection exclusions, fallback and
failure counts and last owner/lease/generation. These counters are cumulative
logical coverage, not physical RAM freed. Existing host samples remain separate.

## Verification and limits

The new production-extract regression compiles the actual selector, caller,
backing decision, mapper, offset allocation and release core. Frozen fb097e01
caller comparisons retain whole mixed requests; the candidate backs gaps on
owned RW/anonymous/sparse-file mappings. Sentinels verify entire old host pages
and file extents/offsets/identities survive. Cases cover partial boundaries,
small gaps, disjoint runs, failed protection, later map/cap refusal, identity
changes, aliases/native views, malformed/overfull metadata, plan exhaustion,
zero-on-offset-reuse and repeated release. Original fresh/churn tests retain
pressure rejection, the 32-MiB cap and lifetime accounting. Coverage,
decommit/remap, copy-back, private-pager and external-retirement suites run too.
Legacy harness interfaces/expectations are updated to already-shipped contracts;
external retirement still never depends on MS_KILLPAGES dirty disposal.

No deliberate crash, protected-page probe, captured instruction, JIT-pool
reclamation or device experiment is used. Controlled host API-return adapters
exercise failure contracts without causing memory faults. Host-only timing is
printed by the fixture and is not iPhone overhead. Actual native source/hash,
policy and linked census provider are required by the package gate.

Memory saved, observer/selection cost on iPhone, resource pressure, visuals,
controller delivery and sustained remote play all require the next device run.
Normal workflow remains install over Madeira, Steam/CS2 launch, then Export Run.
