# Fresh callret demand-zero initialization

Run F53CB6B5 uses a6a59827 and the constrained-FIFO policy. Its 97 admission
refusals precede a real null renderer read; this patch neither changes admission
nor establishes which failed texture produced that null object. It removes
unnecessary initialization reads, not live callret storage.

Both Windows frontends call the shared InitializeThread. It reserves a NEW
8-MiB body plus two 4-KiB guest guards with VirtualAlloc2, PAGE_NOACCESS and the
owned FEX band. NtAllocateVirtualMemoryEx's executable-pool and oversized/guest
special cases do not match this non-executable, constrained, small request.
allocate_virtual_memory(MEM_RESERVE) -> map_view chooses reserved/free placement;
reserved placement excludes live views then calls anon_mmap_fixed, which uses
MAP_PRIVATE | MAP_ANON | MAP_FIXED. Other placement routes likewise install new
anonymous maps, not an existing view. Replacement/placeholder adoption is not
requested. Commit finds that view and changes protection. The FEX range is
excluded from file backing by ios_swap_is_fexjit. Native JIT/alias overlap is
refused. Consequently the successful reservation supplies new demand-zero
backing even when that virtual address held prior data; commit alone is not the
freshness proof. No migration or change to executable memory is involved.

The former ZeroScrub reads every word even when all are zero. Its shared-zero-
page/no-footprint comment cannot be assumed for Darwin. The fresh initializer
now relies on the allocation contract, with no whole-body read or write.
Other ZeroScrub callers and the full-range decommit/recommit reset are unchanged.
The full 8-MiB body, 4-MiB default offset, guest guards, state fields, exception,
callback and destruction paths remain. The 4-MiB software window is not used as
an allocation or reset bound. Elision controls are untouched.

Tests compile the real old/new header with actual Wine anonymous placement,
FEX backing exclusion and commit helpers, plus owned OS/metadata adapters.
They exercise poisoned release/reallocation at the same address, neighbors,
guard metadata, geometry/publication, reserve/commit refusal cleanup and the
production full-range reset prefix/VirtualDontNeed. Sanitizers run separately
from memory measurements, with both elision environment settings. No protected
page is accessed and the legacy failure-injection switches are not armed.

Darwin/Apple-Silicon CI measures three independent warmed-up intervals for each
variant. Physical footprint, resident/internal/compressed task accounting,
task faults/page-ins and mincore residency are sampled before the separate full
zero-content check. The existing native 64-byte commit observation is included
in both variants; the initializer's payload count remains zero. Linux results
are expressly not Darwin footprint evidence. Host adapters omit Wine's whole
runtime, GPU and phone-wide pressure; measured reductions are not cumulative
live memory savings or an iPhone crash/playability result.

The overlay now owns CallRetStack.h for both backends, with normal manifest and
exact restoration. Cache inputs include the new overlay and checker. A package
receipt binds pinned/staged header hashes and recipe inputs to both shipping
PE hashes and actual noinline InitializeThread code ranges. The binary gate
rejects backwards scan loops (only short exclusive-atomic retry loops are
allowed), including both original PE scans with a fake new policy marker.
The runtime receipt is bounded first-four/every-256 and performs no payload
inspection. Expected policy: fresh-anon-no-scan-v1. JIT remains 768/384 MiB and
constrained FIFO credit, reserves, initialization results and graphics settings
are unchanged. Actual Darwin results are in the matching CI job log; device
headroom, failures, frame progress and responsiveness still need phone evidence.
