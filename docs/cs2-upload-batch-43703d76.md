# Start bounded uploads at the beginning of completed backing

Current evidence is run 43703D76-4681-4EB5-94A2-4E60A0EBF101, tested source
82ae9c6f2092f7e929d3da8af89db43eb4942fa7 and native UUID
0876AF4F-0937-3EA5-8CEA-5F2ECF728D87. HEAD initially adds only publication.
Archive SHA256: e9c5cf2e182fd1bb750382fc3ddef053b2f0bf3c3ca53b0e37c3bf8530228581.
The embedded 682DAB07 session has no comparable CS2 workload and is separate.

The two failure journals duplicate the same 95 requests: 1 admitted
initialization failure, 90 admission refusals and 4 dependent view failures.
Aggregate 29,117 starts equal 29,022 nonfailure results +91 OOM +4 view failures;
texture native-allocation failures are zero. Request 27610 is the initialization
failure, not an admission refusal. Its cube-array descriptor is 116 cubes,
696 faces, 7 mips, 256x256, BC6H RGB unsigned float (Metal enum 151), totaling
60,813,696 destination bytes. A reusable 32 MiB upload block legitimately
produces zero added-growth charge. The permit snapshot leaves 82,990,784 bytes
after the destination and floor; it is not a measurement throughout creation.
57.398 ms elapsed does not identify a particular failed subresource or wait.

## Demonstrated avoidable wait

The fully staged forecast correctly allows reuse of a completed 32 MiB block,
even when its old allocation cursor is partway through it. But the producer
appends the first subresource at that cursor. This marks the whole block pending
again. Its completed prefix cannot be recycled until the tail fills, a flush
occurs, and genuine GPU completion is observed. Starting at an old 8 MiB cursor
therefore adds an unnecessary capacity rotation to this 696-face batch.

The old fixture completed every subresource separately. The new fixture uses
contiguous production initWithData calls, the actual staged forecast and ring,
the actual 64 MiB flush threshold from the header, owned padded source rows and
every face/mip. A frozen tested prepareUploadLocked body reproduces the old
path. Explicit completion adapters model real submitted work becoming complete;
no unsent work, failed GPU work or pending storage is invented as complete.
An adapter clock isolates the unchanged aggregate wall-clock policy from test
input construction and CPU verification overhead.

With immediate completion both versions initialize all 4,872 subresources, but
the baseline requires two capacity waits and the candidate one. With a 30 ms
submission-completion delay, the baseline's second wait has only 20 ms left and
fails at face 668; the candidate needs one 30 ms wait and finishes. Both use one
32 MiB staging allocation and zero extra growth. A first-demand control succeeds
with the unchanged 32 MiB growth charge. Genuine noncompletion fails both at
50 ms and never publishes a partially initialized texture. Actual row bytes,
padding, mip/face identity, old uploaded contents, completion-held references and
full teardown are checked; normal and ASan/UBSan variants execute production
methods. Native readings and completion timing in these host tests are adapters.
They do not measure phone memory or prove which branch failed request 27610.

## Correction and lifetime contract

Before the first upload of a bounded creation, prepareUploadLocked samples its
own genuine upload event and asks the ring to rewind a completed reusable latest
block. The ring mutex protects the metadata operation. It checks the real
coherence frontier, size and existing natural/compact/reusable-oversize rules.
Only allocated_size changes; no buffer is resized, allocated, released, cleared
or migrated. Existing offsets remain valid until their GPU use completes.
Pending CPU commands have a sequence beyond that frontier and are excluded.
No external resources are exposed by this private staging ring.

The caller already holds the initializer and creation locks through preparation
and allocation. After the first actual allocation, texture_upload_active_ blocks
further first-upload rewinds, including CPU command retries. Final staging uses
the window/limit, not additional-growth credit, as the eligibility predicate;
zero-growth batches therefore reach it. Healthy/unbounded paths are unchanged.
The aggregate 50 ms deadline, output-null/failure behavior, GPU credit handoff,
creation floor and serialized reservations are unchanged. Unknown/old frontier
observations cannot grant use of pending storage. Metadata tests cover pending
and stale frontiers, another ring, invalid size, excluded oversized classes,
compact classes, idempotence, and unchanged payload.

The existing upload-memory-v1 constructor receipt adds
batch-start=completed-tail-v1. The compiled helper carries
[upload-batch-start-v1] policy=completed-tail-v1. Logging does not govern reuse.
The package recipe binds staged source and actual calls to the noinline ring
helper in all three D3D11 PE binaries and the linked native initializer; an old
image with a new marker cannot pass. The preserved cache/retirement code is
checked independently. No broad observer or per-subresource logging is added.

A real Metal fixture uses the same staged methods/ring with explicit native
blit/event adapters, the exact cube layout, zero-growth reused backing and GPU
readback. It checks all uploaded compressed bytes, a prior texture, native event
completion, pending frontier rejection and resource teardown. Its staged payload
counts and GPU timings are host results, not phone footprint savings. Required
Metal gates fail if no real device or BC support is present.

## Limits and device acceptance

This avoids unnecessary waits; it does not add memory headroom or enlarge the
upload budget. A texture that now succeeds can retain another 60.8 MB of live
destination capacity. Later request 28850 is physically short by 13,908,384 bytes
at the unchanged floor, and later samples are below the floor itself. Pending
credits are zero in all 91 failed textures. Neither those refusals nor the exact
renderer null-object chain are established as repaired by this change.

Remote Inferno progresses slowly, with 18.321421/10.701385/5.396298/6.069236-second
pacing gaps. The 57 extra hooks in 64.48 seconds are not a steady FPS benchmark.
Long kernel-heavy pauses remain unresolved; CPU share is not wall-time share,
and whole-host I/O/page queries do not identify the blocking operation. Current
identity-bound CS2 exits c0000005 after renderer assertions/null reads at +7a2fe;
there is no complete object-level join to a specific failed request.

Install over the existing app and follow normal foreground Steam/remote-map
launch. Validate responsive team selection, sustained input/frame response,
correct textures, headroom, resource failures and survival beyond the old window
separately, then Export Run. Preserve all current installation, JIT, recovery,
private backing, cache, pooling, launch, input and graphics contracts.
