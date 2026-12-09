# Retain verified anonymous zeros on CS2 recommit

Current export: C1E23F29-6BA3-4548-8F0E-992892F6A071, source
0c79425187d6b4c13516c0e7444791f46081dc06, native
88C89983-859C-3383-96F1-08C32D3FC1FA. Previous 99FADE9B evidence is separate.
Remote Mirage activates, then pacing pauses for 28.051820 seconds before the
network timeout and return to local context. There is no captured current CS2
exit. Nineteen complete activation-to-timeout intervals contain approximately
21.953 seconds elapsed, 14.572 kernel and 1.164 user CPU seconds. The 92.6%
figure is the kernel share of consumed CPU, not wall time. Later local 50.3 FPS
is not remote gameplay. Graphics aggregate is 28,975 nonfailures and zero
recorded failures; this shorter remote window does not prove sustained OOM-free
play. Periodic peak is about 5,397 MiB with 747 MiB available.

Many retained main-thread store samples associate with private external-pager
backing in a 1 GiB virtual reservation. Post-resume page queries and whole-host
I/O counters do not identify the expensive kernel operation. Deferred punches
finish before the prolonged pacing gap. No sampled-address or instruction
policy changes are made. MADV_RANDOM, mixed-fresh backing and the bounded
anonymous policy already execute and remain intact.

## Demonstrated avoidable work

A fresh private subcommit can receive the existing bounded anonymous allowance.
Guest decommit replaces its anonymous backing with fresh anonymous zeros but
correctly retains the complete commitment charge. The next fresh recommit
encounters its own retained record in md_churn_begin, rejects it as an overlap,
and installs a file pager. A frozen extraction of tested source reproduces
this conversion through the actual protection decoder and commit caller.
This is avoidable work in the implicated allocation class; its contribution
to the captured 28-second gap is not established.

The candidate records a bounded host-page bitmap only after the normal
anon_mmap_fixed producer succeeds at the exact requested address. The receipt
is bound to owner, lease, view generation and charged host pages. Each decommit
first invalidates prior readiness, including failed and partial attempts.
The existing pre-mutation fresh planner and all private-data, alias, JIT,
quarantine and protection checks still gate recommit. A fresh native pressure
query must pass the same conservative two-floor + held + selected requirement.
Before accepting reuse, recommit installs fresh anonymous zeros again using
its requested protection. Compatibility decommit leaves RW access, so an
earlier zero receipt alone cannot prove that intervening contents stayed zero.
Only successful commit-side replacement consumes readiness and records reuse.
The existing charge remains unchanged, without new capacity, refund, migration,
payload touching or permission expansion. New
commitments remain capped at 32 MiB. Ineligible, uncertain or pressure-denied
cases use the original file path. Actual successful native replacement or
release remains the only way to return charged bytes.

The entire transition stays under virtual_mutex. Fixed storage is 512 records
with at most 256 charged host-page bits per record; no worker, extra lock,
heap allocation, asynchronous remap or live-payload scan is introduced.
Existing file decommit/punch quarantine and zero-on-reuse remain unchanged.

## Verification and limits

check-cs2-retained-recommit.py executes the real anonymous producer, current
commit caller and policy against owned writable mmap allocations and a real
sparse-file fallback adapter. Guest protection metadata, TLS identity, pressure
and file bookkeeping are explicit fixture adapters. A frozen old header and
commit decision demonstrate the old conversion. Normal and ASan/UBSan runs
cover full zero verification, live neighbor sentinels, 16 repeated cycles,
partial ranges, native producer refusal, stale receipts, owner/lease/generation
changes, full-cap reuse, pressure/unknown-budget fallback, optional map failure,
failed authoritative protection, intervening writes after decommit and mixed
committed host-page preservation.
Existing backing, pager, retirement and churn tests remain required.

The package gate requires the linked noinline reuse and native-zero producers,
real compiled decommit/recommit calls, native mapper call and source provenance;
new markers alone cannot pass. The existing low-frequency census adds one
swap-retained-zero-v1 line with policy=retained-zero-v1, successful zero
replacement/reuse counts, logical bytes, pressure denials, held/peak/cap and
owner/lease. Logical bytes are not physical RAM freed. Logging never controls
reuse or accounting.

Phone validation remains necessary: actual receipt exercise, main-thread CPU,
loading/pacing progress, timeouts, texture failures, headroom, responsive team
selection and sustained remote Mirage play with correct textures and input.
The exact kernel bottleneck remains unresolved. No cache, graphics-quality,
network-timeout, memory-floor, anonymous-cap or JIT budget change is included.
