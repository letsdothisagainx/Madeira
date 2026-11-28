# Run27: reachable fresh-private-subcommit candidate

Input SHA256 `26fbdf3d565773fe4da520848076d4097be6ca8adb0e677848c894f48a20120f`,
run `28F76748-C735-49EE-A4B2-1EEE3FBD9DBD`, tested `fb64f16a573aa1858984570d54ed2e1b531c23d4`,
native UUID `B6765EB4-F3EA-3FEF-B30D-4796ACE92DE8`. Starting head `dacaa8e5`
(publication-only work after that source) is preserved.

## Finding and hypothesis

The actual retained census ends at tracked=102, retired=31, active=71, hot=0,
bypasses=0, queries=0 and held/peak=0. The previous performance branch was never
exercised, so this is not an on-device rejection of its performance hypothesis.
The old whole-view equality and eight-young-lifetimes prerequisite exclude the
large-reservation subcommit path. There is also a real caller mismatch:
`get_vprot_flags(PAGE_READWRITE)` returns READ|WRITE, without COMMITTED, while the
old bypass demands COMMITTED. Removing the equality alone cannot reach it.

The reported activation-to-timeout interval has 66 complete main intervals,
76.984898 s elapsed, 3.313859 s user and 29.713349 s kernel (89.9663% of consumed
CPU). The pacing hook advances eight times over about 72 s, not a GPU or FPS
measurement. Forty of 49 sampled accesses are inside 1-GiB reservations; those
reservations are virtual sizes, not resident cost. These associations support a
bounded allocation-class candidate, not a confirmed kernel diagnosis.

## Normal runtime change

`allocate_virtual_memory` delegates an existing-view commit to
`ios_commit_existing_view`. Under the existing VM mutex, this scans the existing
4-KiB guest metadata **before** mutation, runs normal `set_protection`, and only
on success with no previously committed guest page calls `ios_swap_commit` with
an explicit FRESH_SUBCOMMIT token. The actual protection decoder is unchanged;
no fabricated COMMITTED bit authorizes the policy. New whole-view commits use a
separate token and keep their prior learned behavior.

For a normal file-eligible, unbacked, writable private fresh subcommit owned by
the validated current CS2 owner/lease, `cs2-fresh-private-v2` can retain a prefix
of up to 4 MiB of the existing zero-filled anonymous mapping. Requests and
selected prefixes are fully aligned to the 16-KiB host page, within the live
view and user limit, and at least 256 KiB. Larger requests keep only that bounded
prefix; the exact remaining bytes go through the ordinary file producer. This
allows the policy to reach large commits within reservations without admitting
the entire reservation or migrating any populated bytes.

Fresh subcommits need no lifetime-learning threshold or size-class slot. The
existing **32-MiB aggregate full-commitment cap** covers all selected prefixes
and whole-view grants together. Fresh native memory queries still subtract
outstanding graphics credits, fail closed on busy/unavailable state and require
capacity for **twice the unchanged safety floor plus outstanding and new full
commitment**. Partial residency is not a discount. A full cap makes no query.
No resource credits, initialization, GPU ownership or native failure is faked.

Existing committed/mixed ranges, existing file ledger overlaps, foreign or
unknown owners/leases, quarantined views, images/sections, executable/guarded/
watched/ARM64EC/system/placeholder memory, JIT and aliases are excluded. No guest
payload is read, copied, warmed or changed by the policy. Normal protection and
zero-on-reuse producers remain intact, including guest neighbors sharing a
host page. The diagnostic zero probe stays excluded for these lazy-zero pages.

The full selected commitment remains charged through decommit, partial view
splits, quarantine and process exit. Only successful native unmapping, existing
PROT_NONE release replacement, or an actual successful fixed file replacement
refunds the host pages removed. Duplicate receipts cannot refund twice; failed
native operations do not call the receipt. File replacement receipts are now
included because fresh recommits can encounter previously charged subranges.
The existing file extent retirement/quarantine/offset reuse contracts are unchanged.

The expected benefit is less external first-touch/map/retirement work competing
with the game's working set. Anonymous backing can increase footprint; that
risk is bounded by the commitment cap and conservative headroom decision. The
exact expensive kernel operation and any FPS/kernel-time improvement remain
unproven. This does not claim to solve later destination-only memory shortages.

## Bounded observation and package verification

The existing low-frequency `swap-churn-budget-v1` census adds decisions,
eligible/excluded requests, subcommits and last eligible owner/lease/monotonic
timestamp to its existing queries, refusals, bypass bytes, held and peak counters.
They remain host-session aggregates; last identity is not simultaneous ownership
of every counter. Existing Export Run sanitized native logging carries them;
no new sampler, I/O under the VM critical section or payload observation is added.
Fixed C policy metadata is 43,696 bytes, separate from recorder RAM. Actual native
budget-query and iPhone performance costs remain unmeasured; existing query-ns
continues to record the query cost. The new helpers add bounded metadata work.

The package inspector requires `policy=cs2-fresh-private-v2` and the linked native
budget provider, not merely a new revision. Existing native-source hashing includes
the policy header/provider and IPA component cache keys cover the changed files.
The total JIT pool, 768/384 partition, STLR/TSO, recovery/QoS, input/launch safeguards,
installation, account/prefix/game/configuration and bundle identity are unchanged.

## Ordinary validation

`check-cs2-fresh-subcommit.py` compiles the actual caller helper, actual protection
decoder, production decision and policy header against metadata-only adapters.
Its immutable tested-source decision demonstrates the same fresh subcommit maps
the full range externally with zero budget queries. The new decision exercises
its first subcommit without history, including a 128-MiB request with exactly
4 MiB charged and 124 MiB passed to the ordinary file producer. It checks cap,
pressure/unavailable query, committed/mixed contents, failed normal commit,
existing backing and mapping/lifetime exclusions, partial/duplicate/failed release
receipts, success-only actual `unmap_area` integration, replaced/reused addresses
and more than 64 distinct sizes without learning-slot exhaustion. Native syscalls
are adapters; no protected memory, fault experiment or captured instruction runs.

The previous whole-view learning/cap/bitmap/concurrency fixture remains active.
The normal Linux/macOS workflow and IPA recovery-normal profile run both fixtures.
Upload/fence, resource-budget, retirement, component-key, source-provenance and
final linked-package gates remain required.

## Separate observed failures and device acceptance

The current archive retains 101 distinct direct failed results: one initialization
failure (request 26450, admitted) and 100 admission refusals, with zero native
allocation failures counted. They begin after the first typed timeout; no Metal
command-buffer error is invented and they do not explain the preceding stall.
The allocation floor and truthful failures remain. Physical controller validation
is pending with no upstream samples; no input review/queue changes are repeated.
The first-post-activation capture is present and unchanged.

On the iPhone, repeat the same remote-map sequence, select a team, play through a
round and return/change maps, then Export Run. First confirm subcommits, queries
and actual bypasses with held/peak <=33,554,432. Compare complete main CPU intervals,
pacing/Present gaps, loading, footprint/headroom, visuals and actual disconnect
reason. A passed host fixture or exercised policy alone is not playable gameplay.

## Built candidate identity

Source `bc11083bc0b14c726c8ec94206e081da9e5815ea`; successful
[IPA build and ABI/package gate](https://github.com/letsdothisagainx/Madeira/actions/runs/46190552290)
and [normal Linux/macOS/iPhone SDK checks](https://github.com/letsdothisagainx/Madeira/actions/runs/46190555125).
Native UUID `B970C64C-3BF3-3080-B043-CD2D9E1558D3`; raw IPA SHA256
`e26439890200cdde8f6ee48c42a6cc5e15a1009f803396ed41923eb7113d4e83`.
Virtual-source digest `52192492b98ce4be4da285aeb8f30565f8f514aa3868adc8037584fa2a40c611`.
Matching symbols `Madeira-native-symbols:46190552290`, artifact `15282441065`,
archive SHA256 `611e602ef3abea198e6238ccb2b1d19eaa849f70cf3c5956a89c9236e0e1d2cb`.
These establish implementation, compilation and packaging, not iPhone performance
or gameplay acceptance. Publication machinery is a separate commit from the
source compiled into the IPA.
