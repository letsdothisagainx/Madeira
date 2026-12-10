# Fresh private commitment distribution candidate

Evidence: Madeira-Run-Diagnostics(20261210-215742).zip, SHA-256
`8f7fbeba050cb02e5874b902ab50de477804cc1484e95306696a44cbd69081a5`.
Current run `2716C6A1-09C3-48B8-9ECD-36EADCC6272F`, installed source
`cd40f5203421c99302680cf06565c8b87b79bbff`, native UUID
`2085F8C3-52CE-35EE-B8B1-C9AFA75BD052`. Start from publication `eff7835f`;
its only difference from installed source is the publisher. Previous namespace
`8887588F-…` and historical log prefixes are excluded from current measurements.
Current CS2 is PID 0324, main TID 0328, owner 0x105090000, lease 22, main
native lifetime 4775215, game build 27215354.

## Independent replay of retained evidence

Deduplicate top-level current journals/incident copies by run ID and recorder
sequence: 5,030 unique records, 310 identical duplicates, no conflicting copies.
Mirage activation's console source time is 16:51:36 Eastern; receipt is separate.
Foreground hooks 5742–5844 advance 102 times across 181.509202 s. Eighteen
retained individual gaps >3 s total 112.620217 s. The longest is 17.916661 s,
573857225549000–573875142210000 (5742→5743). These are hooks, not display FPS.

The ordinary rolling main journal retains only one fully contained interval in
that earliest gap. The complete native log supplies the earlier samples.
Fourteen decoded-access records uniquely join native main-progress lines by
full native lifetime, owner/lease, PC, effective address and instruction word.
Native samples 393–406 are consecutive. Thirteen intervals are fully contained:
14.966607 s elapsed, 6.676520 s kernel, 0.715781 s user CPU. The first interval
crosses the gap boundary and is excluded. Six captured run states are Mach
uninterruptible and seven running; this is sampled scheduler state, not an
identified blocking operation. CPU time does not account for the whole pause.
No instruction is executed by analysis or fixtures.

All fourteen accesses are stores to externally paged Madeira-ledger mappings:
nine release stores, four ordinary stores, one pair store. Eleven distinct host
pages are in generation 23562's 1-GiB virtual allocation. Writable region
metadata is queried after resume. It does not prove fault history, live-data
reclaimability or physical residency of the reservation.

The native GPU batch is 64 frames/61,833 ms, GPU busy 499 ms. It supports a
CPU/feeding/progress concern, not GPU saturation or an isolated display-FPS
claim. A separate 96.100472-s whole-host interval increases accounted writes
13,996,838,912 bytes, page-ins 62,802 and task faults 1,476,301. These counters
include every native/guest thread and do not attribute physical writes to the
main thread or backing file. Normal writes have implicit Darwin pager work;
the fresh-map wrappers do not time that work. Existing explicit advice,
retirement and recovery are preserved.

## Demonstrated allocation-policy and tracking defects

`md_churn_hot` treats every direct fresh subcommit as immediately eligible.
There is no evidence of write frequency in that classification. By log line
42430, 35 bypasses have charged 33,423,360/33,554,432 bytes. The same charge
persists before activation (63064). Only two further admissions, 512 KiB total,
occur in the following retained interval; cap denials 1063→2137 and tracking
denials 685→1644. The adjacent-record fix executes once, 917,504 logical bytes;
it is present and retained, not absent or repeated as this change.

A rejected direct candidate also keeps a row even though it owns no anonymous
charge and contributes no whole-view lifetime learning. Its file extent has
separate authoritative ownership. Those observations fill/rotate the 512-row
table and can reject later overlapping fresh candidates. Dropping them does
not retire a charged page, release a file offset or discard learning history.

## Production change

Within the existing pre-mutation freshness plan, original successful protection
operation and virtual_mutex scope, `md_churn_select` distributes only new direct
admissions. General direct subcommits (including each reservation's initial
64-MiB region) share an 8-MiB sublimit. Fresh interior subcommits of private
reservations at least 128 MiB share a 24-MiB sublimit, up to 1 MiB per relative
64-MiB region and 4 MiB per owner/lease/view-generation. Full host pages only;
existing 256-KiB minimum, 4-MiB maximum prefix and all mapping exclusions remain.
No sampled address, generation, map, timestamp or game phase is in production.
This is a generic reservation-growth heuristic, not a write-frequency detector.

The prior proven whole-allocation learning route retains its eight-short-life
contract and competes within the same global 32-MiB cap. Thus the direct lanes
reserve against unproven direct startup demand, not against all possible
learned whole-view demand. All admission costs stay charged through decommit,
exit and quarantine. Only authoritative successful native removal/replacement
refunds exact live host pages and lane charges. Partial surviving envelopes
remain conservative. No live data migrates; prepared JIT pages are excluded.

Quota denial occurs before allocating a tracking row or querying the native
budget. Direct pressure/provider/producer rejections drop only their uncharged
row. Charged rows and whole-view learning never rotate as direct garbage.
Cleaning these rows removes an accidental overlap guard. Every newly admitted
prefix therefore runs the real fresh anonymous-zero producer before its charge
is published; a stale writable decommit or failed earlier zero operation cannot
substitute for fresh contents. Failed anonymous/file producers remain optional
and preserve the original guest commit result. Retained-zero/union reuse still
takes its existing fresh producer and fresh native pressure decision first. A
shorter distributed prefix also survives a full caller-range decommit/recommit:
a bounded 32-byte bitmap accepts only complete unique ready prefix coverage
followed by an unpaid suffix. Foreign/unready/duplicate records or charged
tails after a hole retain the old conservative fallback. This is required
integration of the smaller grants, not another standalone rare-lookup policy.

Fresh native measurement still subtracts outstanding graphics credits. The
conservative two-floor + held + selected-cost test, aggregate cap, real failure
results, zero-on-reuse, neighboring pages, protections, lifetime identity, sparse
file accounting, quarantine and deferred punches remain. The new selection
uses bounded 512-row metadata, no payload scan, allocation, sleep or page warming.
New fresh-zero mapping is a real operation: a selected prefix plus a file-backed
remainder may require two mappings where an entirely file-backed request used
one. This tradeoff seeks less implicit pager work for selected later pages;
it is not a measured reduction of every syscall or of total physical memory.

## Before/after validation

The frozen installed header AND caller are hash checked. A representative replay
matches the observed 35 early requests/31.875-MiB charge, then growing 1-GiB views.
It is not the missing exact allocation trace. Actual production decoder,
pre-mutation planner, normal commit caller, selection, controller and release
accounting run; TLS/budget/protection metadata/file receipts are explicit adapters.

Baseline: 31.875 MiB charged early; zero later admissions. Candidate: 8 MiB early;
16 later 1-MiB slices in four large views. Extending the capacity stress to six
views yields 24 later admissions, 24 MiB, and exactly 32 MiB peak outstanding.
In the latter 96-MiB phase baseline installs 96 MiB of file backing, candidate
72 MiB. Candidate also installs 23.875 MiB more file backing in the early phase.
This is redistribution of a fixed allowance, not a claim of 24 MiB total RAM
saved. A thousand blocked candidates leave 512 rows/400 overlap denials in the
baseline; the candidate adds no rows/queries/denials for that sequence. Genuine
foreign/split-envelope overlap denials remain truthful.

Two hundred ordinary retire/re-admit cycles retain the same peak and exact
lane accounting. Tests cover pressure/unknown-budget refusal, partial and
duplicate receipts, optional backing failure, 128 repeated owner/lease/view
lifetimes, region/view ceilings, overflow, alignment and conservative fallback.
Four concurrent same-process direct allocators use serialized production
decisions and retire all charges. Separate owned writable mmap fixtures execute the real anonymous and sparse-file
producers, verify all contents and neighbor sentinels, and verify fresh zeros
after poisoned decommit/recommit and unsuccessful optional operations. Darwin
also queries actual external-pager classification before content verification.
Normal and ASan/UBSan tests exercise installed and candidate implementations.
These prove ownership, distribution and producer behavior, not phone performance.

## Focused export repair and limits

The immutable structured snapshot ends at 16:54:39 with 28,847 nonfailures and
zero direct failures. Later console text includes 77 CreateTexture2D OOM
occurrences from 16:55:30 (10862), then 50 missing-view warnings from 10926,
with continued updates. Their stage and exact request association are unavailable;
console occurrences are not added to direct-native totals or assigned a crash.

The source freezes structured evidence before expensive text sanitization;
source captures have different cutoffs. After text collection, Export Run now
takes one non-destructive try-only copy of existing native first/recent graphics
storage and current direct counters. `evidence/graphics-export-tail.jsonl` has
its own `madeira-graphics-export-v1` schema/capture namespace, paired numeric
wall/monotonic time, source-native schema, identities, request/native sequence,
byte/capacity/drop/overwrite coverage and explicit busy/unavailable values.
Do not add cumulative counters or duplicate native details across snapshots.
Earlier journals/cutoffs are unchanged. Native ring/recording frequency and
live-run budgets do not grow. Up to 256 KiB is reserved inside existing archive
budgets; the regular first/recent failure ring is neither consumed nor enlarged.
API/data/code and archive-inclusion fixtures cover normal drains, contention,
capacity, errno, native identity, deduplication and oversized final data.

DXMT already reclaims eligible completed resources, flushes uploads, waits on a
real GPU event for at most 50 ms, refreshes the forecast and reserves against
fresh physical headroom. The late console HRESULTs provide no evidence of a
new defect in those paths. No DXMT growth/floor/quality/error change is bundled.
Moving the anonymous allowance cannot promise more graphics headroom; physical
residency/compression, workload, actual policy exercise and long frame response
remain device questions. Already-live file-backed pages remain unchanged.

Keep standard xcode-27 and same-source Build/package, SDK/regressions, UDP,
Windows/Darwin reference and real-Metal gates. Source/header hashes and linked
selector, fresh producer and rollback calls reject an old image plus markers.
Symbols and independently downloaded IPA bytes/UUID are verified at delivery.
Swift is unavailable in the Linux workspace; Swift/export/SDK execution is a
required Darwin CI gate, not locally claimed passed.

Phone: install over the existing app; foreground normal Steam/CS2, responsive
Mirage team selection and sustained play beyond the prior three-minute window,
then Export Run. Evaluate distribution deltas, main CPU/scheduler evidence,
headroom, textures/failures, frame/input progress and survival separately.
