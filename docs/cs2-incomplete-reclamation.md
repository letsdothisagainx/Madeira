# Incomplete cache reclamation remains recoverable

The tested source `22276c4e` correctly includes the completed-retirement epoch in
the texture caller's full-sweep stamp. A separate omission remains: registry
walks use nonblocking instance locks and may skip relevant owners, but both
suppression layers can subsequently suppress another attempt with identical
keys. Unlocking a busy owner is not a FIFO push or GPU completion. Other paths
can eventually reclaim it; this is a missed recovery attempt, not permanent
unreclaimability.

Run `99FADE9B` reached Mirage and continued running after the user's return to the
main menu. That disconnect is not a crash/kick/transport timeout. The retained
native aggregate is 725 admission refusals; 536 unique failed requests have
current-CS2 identity, while 924 console occurrences include 199 after the
structured snapshot. These are different coverage/counting domains. The first
refusal is short 691,184 bytes, but the exact periodic footprint peak is
6,385,104,544 bytes with 57,346,400 available against a 201,326,592 floor. The
VProf report averages 8.5 FPS/P1 0.8 over 200 included frames and 40 one-second
intervals, excluding 446 frames. The export does not observe busy-skip outcomes
and cannot attribute all refusals or the deeper pressure to this source defect.

## Correction

A skipped owner joins a non-owning intrusive incomplete-owner list under the
existing registry mutex. Full-sweep stamps distinguish running/completed versus
incomplete work. Unique sweep tickets prevent a finishing older sweep from
publishing completion into a newer/evicted stamp slot. Pending ownership state
is independent of the four remembered sweep stamps.

A texture's unchanged full-sweep stamp now routes to RetryIncompleteForQueue.
That method probes at most 16 incomplete owners (foreign/busy owners consume the
same limit) and detaches at most 64 references per invocation. It updates
existing census counters per popped entry without walking the remaining FIFO;
that preserves the per-owner census reference frontier until its normal full
refresh. A protected
round-robin cursor provides progress through larger lists without a whole
registry scan, timer, background worker, blocking instance lock or polling wait.
The original two recovery opportunities inside PrepareTextureGrowth are
unchanged. A persistent busy owner stays pending; fully completed unchanged
calls do not repeat registry walks. An owner with more than 64 eligible references
remains pending until later bounded invocations finish it.

Both paths execute the same extracted retireCompletedLocked method for cache
credits, completion, current/requester exclusion and census changes. Queue
identity, pressure hysteresis and real ownership still decide eligibility.
Unregister removes pending links/cursor before delete. No owner pointer escapes
the registry-locked phase of a bounded retry; retired Rc objects carry only
allocation ownership afterward. Native releases and resampling occur outside
both registry/instance locks. Cache detachment does not establish actual native
backing destruction. Fresh physical measurement and the real existing growth
reservation still govern admission, and genuine insufficient headroom remains
an error. Lock contention never increments the completed-retirement epoch.

Metadata cost is two non-owning links plus a pending flag per DynamicBuffer
(with platform padding), fixed registry cursor/count/stamp fields, and a cheap
empty-list check on suppressed texture recovery. Work is capped at 16 probes and
64 references per bounded retry. Eight bounded metadata receipts identify the
policy/probe count/incomplete-owner count and detached capacity; logging limits
never govern recovery. Detached bytes are not physical RAM freed.

## Validation and limits

The production-extract test freezes the complete tested `22276c4e` producer/header
and texture helper. Its real intrusive ownership reproduces two busy visits,
then zero visits after unlock across 101 identical texture attempts; the unchanged
direct trim is a positive recovery control. The candidate services the unlocked
owner through PrepareTextureGrowth, destroys otherwise-unreferenced 2 MiB backing
and admits the same 1,463,632-byte request using modeled headroom. Its witness
uses 201,460,016 available and the unchanged 201,326,592 floor; it is not the latest
phone's first-request measurement or a measured phone footprint saving.

ASan/UBSan scenarios cover mixed progress, persistent contention, completed-pass
suppression, current/pending/foreign/external ownership, concurrent requesters,
unregister/delete, 64-reference continuation, and a 40-owner bounded cursor.
Other production hot-cache, upload, reserve/credit and native-lifetime tests
remain required. New code inspection binds actual epoch and incomplete-retry
calls in every shipping D3D11 architecture to staged recipes and binary hashes,
including ARM64EC native aliases versus its exit thunks. Cache keys include
these inputs. Required same-source gates remain Build, loading/SDK, UDP send,
Windows/Darwin reference, and actual Metal on standard xcode-27.

Preserved: installation/account/prefix/configuration, launch/input, constrained
FIFO, small shared-buffer policy/caps, upload retirement, shader compression,
lookup/callret no-scan, UDP, backing safeguards, and prepared executable-pool
protection. JIT stays 768 MiB image + 384 MiB code.

Phone acceptance remains open. Install over Madeira, use normal foreground
Steam launch and Mirage where practical, play through a meaningful interval,
and Export Run. Compare actual headroom and admission failures, error/missing
textures, frame times, input response and survival. Host logic/GPU validation,
package success and the new policy marker do not establish playable CS2.
