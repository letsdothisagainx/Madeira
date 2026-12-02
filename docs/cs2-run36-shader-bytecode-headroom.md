# Run36: lossless storage for retained shader bytecode

Evidence: run 50796815-ACD6-4D46-9D99-511B5AE3D24E, tested source
665b797c2823cbd22d9b209499b76e13f4b70c91. The supplied ZIP hashes to
f893f03a1fe4e7203f8d6536cd5ddc83e6753f0035bd4e038bc0085e12729c49.
The starting checkout b56a0ea3 contains only a publication change after that
runtime. Current and preceding evidence remain separate.

The first texture refusal is request12413: destination8, upload65536,
available199638080, floor201326592, pending0. Available was already below
the reserve. Direct counters reach578 refusals/OOM results, with zero native
allocation/initialization failures. These repeated snapshots are not additional
failures. The local background-server connection is not a loaded practice map.

The profile is applied: the native log reports `result=already-low` and actual
DXMT initialization reads `d3d11.mipClampAuto=0`. That preserves logical texture
identity; the launcher’s deferred flag describes transport into CS2. It is not
a missing memory-saving option. This candidate preserves those settings.

## Actual owner and changed behavior

`PipelineCache::CachedSM50Shader` retains validated DXBC in a full byte vector
after dropping parsed IR. Before the first refusal, `[shader-ir]` reports
4096 cached shaders and80115KiB of retained source, with zero reparses. This
is a concrete cache owner, not a texture census or virtual reservation. Later
source totals reach108831KiB. These are bytecode capacity, not physical RAM.

The staged constructor now drops parsed IR before acquiring packing workspace,
eliminating its overlap with the new source copy. It retains a lossless LZ
representation only if it is at least12.5% smaller; otherwise it keeps exact
raw bytes. Inputs below4KiB or above2MiB retain the existing raw representation.
Dictionary, candidate and final-copy temporary payload share a4MiB aggregate
cap per DXMT image. Scratch allocation/cap refusal falls back to raw storage.
Allocator overhead is not included in that payload cap.

Only a real variant compilation calls `handle()`. Under the existing per-shader
parse mutex it restores at most2MiB, passes the exact original DXBC to
SM50Initialize, and releases stored source only after successful parsing. A
failed parse preserves source for a genuine later retry. Restored bytes live
through parsing; their temporary lifetime follows the existing compilation
worker concurrency, separately from the packing-workspace cap. No cache key,
reflection, shader instruction, texture/mip byte, live GPU object, graphics
setting, admission reserve, receipt or completion rule changes.

This is a headroom optimization candidate. It reduces the cache’s actual owned
allocation size when eligible data compresses; it does not establish how much
iPhone footprint drops, whether that suffices for the entire load, or which
kernel operation caused older stalls. In particular, large Wine heap blocks
already release VM; that audit did not establish a large abandoned heap cache.
No staging-allocation or backing policy change is included.

## Validation and package contract

Normal owned-data tests compile the actual storage header, constructor,
destructor, CreateShader and handle bodies. They cover byte-exact restoration,
incompressible/tiny/oversized fallback, match/literal boundaries, overlapping
matches, repeated replacement, concurrent scratch accounting, parser failure
and retry, single-flight identity, explicit keep-IR, and balanced cleanup.
ASan/UBSan checks run only those ordinary inputs. No guest bytes execute.

The memory transaction installs/restores the new header for all three PE
D3D11 architectures. Native D3D9 does not compile this D3D11 cache. Cache keys
include the header. The packaged memory manifest
records exact original/staged source and recipe hashes; all actual D3D11 PE
binaries must contain the compiled lossless-storage policy. Native DXMT retains
all its prior required contracts. An old D3D11 component lacking the new policy
fails the package gate.

Export adds only low-frequency owned-capacity snapshots and initialized mip
policy. Existing physical headroom, direct refusal records and crash evidence
remain. Capacity snapshots are concurrent and are not physical-saving claims.
Observer cost and phone performance are unmeasured.

The exact null-object producer for rendersystemdx11+0x190a0 remains unproven.
The guest read0x8/exitc0000005 follows the texture failures; the host remains
running. This change neither suppresses that exception nor fakes resources.

Next phone check: launch CS2, attempt the practice map, then Export Run. Check
actual initialized packing and retained source/storage, measured headroom,
truthful creation outcomes, map load and continuing rendered progress. Remote
play, visuals and physical-controller delivery remain separate device checks.
