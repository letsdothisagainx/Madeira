# Retained private commitment across adjacent records

Input SHA-256: `353c9579d092101a0ed47ff07a7a046c1e645b47188957ce4852f64fb85561be`.
Current run `8887588F-FBF3-45B6-9E88-CB0F1B3F7079`, built source
`9435b860d6e36b141b4c9e5d245856ad9a7e69fa`, native UUID
`18015C4F-4D56-35CD-BCFB-A1D27CF0EAD1`. Starting head `8a4d3da3` changes
publication only; newer work was not reset. The previous B4741C2E namespace
and historical December 9 PID 768 exit are not current CS2 evidence.

The primary foreground Dust II attempt has a 42.508600-second pacing-hook
gap, 517546199946000–517588708546000. Replay of current native intervals
wholly inside it gives 35 samples, 40.829261 seconds elapsed, 18.522525
seconds kernel CPU and 0.774071 seconds user CPU. The 95.99% kernel share
is of consumed CPU, not wall time. The 36 operation snapshots have no active
instrumented body; uninstrumented native work, implicit paging and scheduling
remain unresolved. Of 34 backing-associated writes, 33 are in generations
16548 and 25895; 28 are release stores, six ordinary stores and three cross
a host page. These live mapping associations authorize no reclamation.
The replay removes 1,156 incident/journal duplicates, with no conflicting rows.

Current graphics counters report 40,689 starts/nonfailures and zero failures.
The failure journal is empty. The prior 116-cube Inferno request is not proven
to recur in this Dust II workload. Current PID 800 survives the disconnect.
The first remote timeout overlaps background activity; it is not the selected
foreground case. Original console event times and parser receipt times remain
different. Whole-host I/O/task counts do not identify the kernel operation or
per-thread/per-file I/O. The deferred punch completes outside the VM lock;
its duration and absent queue backlog do not establish a dependency.

## Demonstrated source omission

`ios_commit_existing_view` plans freshness before updating guest metadata,
performs normal protection once, and applies each saved interval through
`ios_swap_commit`. An existing charged anonymous lifetime can be retained
only after its successful zero replacement and a fresh conservative budget
query. The actual recommit producer installs fresh anonymous zeros again:
compatibility decommit leaves writable access, so its receipt alone cannot
prove the payload stayed zero.

The installed `md_churn_retained_zero` requires one charge record to contain
the entire selected interval. Two adjacent charged subcommits inside one view
remain separate records. A later combined decommit establishes valid readiness
in both; combined recommit then misses both records, rejects new tracking for
overlap, and unnecessarily installs a file pager. This loses an opportunity
to retain already-paid-for commitment, despite sufficient headroom.

The candidate checks complete live-page coverage across records belonging to
the same owner, lease and view generation. Every selected host page must have
one charged owner and, for reuse, a current zero-replacement receipt. Holes,
duplicate ownership, foreign identities and missing readiness fail closed.
Only successful commit-side fresh anonymous replacement consumes receipts.
The same coverage check keeps the diagnostic zero probe from touching a valid
combined charged range. No guest payload is scanned by this policy.

The fixed 512-record table and 256-byte bitmap bound metadata work. Callers
retain the VM lock throughout; no extra native query, allocation or wait is
introduced. The existing 256-KiB minimum, 4-MiB selected-prefix maximum,
32-MiB aggregate allowance, two-floor/held/request pressure test, graphics
credits, real release receipts and failure behavior remain unchanged. This
does not convert existing file mappings, migrate live bytes, expand anonymous
admission or touch executable/JIT backing.

## Validation and limits

The frozen 9435 header and current actual decoder, pre-mutation planner, commit
caller, backing decision and anonymous producer run on owned writable maps.
Guest metadata, TLS identity and budget readings are explicit adapters; the
fallback maps a real owned sparse file. The fixture now uses the production
native protection translator as well. The baseline turns adjacent 1-MiB
records into a 2-MiB file map. The candidate instead supplies fresh zeros with
the unchanged 2-MiB charge and no file mapping, preserving neighboring bytes.

Normal and ASan/UBSan checks cover 32 cycles, single-use receipts, failed
protection/native producer/optional backing, unknown and insufficient budget,
owner/lease/generation changes, partial removal, duplicate coverage, overflow,
mixed committed host pages and retention at the unchanged aggregate cap.
On Darwin the same fixture additionally requires actual Mach region queries
to distinguish the baseline external pager from the anonymous candidate.
Linux alone establishes no Darwin paging or phone performance result.

Package verification requires the compiled coverage provider and reachable
calls from the actual budget/recommit roots, as well as the existing fresh
native producer and decommit/commit callers. Source provenance already owns
the changed header; Native Unix rebuilds in every app job. Unchanged FEX/DXMT
components retain valid cache fingerprints and all previous package checks.

The existing low-frequency `swap-retained-zero-v1` line adds
`coverage=live-zero-union-v1`, `union-reuses` and `union-bytes`. These are
success-only logical counts, not physically freed memory. No new recorder,
sampling frequency or payload collection is added.

The export does not retain the grouping of charged records for each recommit.
It therefore does not prove that the two sampled 1-GiB views took this exact
missed-union branch, or quantify its occurrence in the stall. This is a
source-demonstrated avoidable transition in the normal CS2 private-memory
path, not a confirmed diagnosis of the 42.5-second pause. Most external backing
can remain unaffected by this bounded allowance. The next phone run must
establish actual union reuse, main-thread intervals, foreground frame/input
progress and survival beyond the timeout window, while retaining zero resource
failures and correct textures. Successful compilation, counters or later menu
FPS do not establish responsive remote play.
