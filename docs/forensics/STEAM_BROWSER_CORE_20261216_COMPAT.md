# Steam browser compatibility for Valve manifest 1797451042

The installed 3c4c7aa0 app rejected a signed AMD64 core before enumerating
the cache. The December file has 1,681,560 bytes and SHA-256
`48e1c6a1e8e5384186a8c8e43e1b3149cb5a82995425e8caca20a2aff316fb4e`.
The [official package and ABI review](STEAM_CORE_20261216_ABI.json) and
[signature check](STEAM_CORE_20261216_AUTHENTICODE.json) bind this identity
to the file from Valve. The independent Authenticode verifier checks the
signed file ranges, publisher, timestamp imprint and both trust chains.
The browser workflow also requires osslsigncode verification. All downloads
for core review are development operations.

## Runtime boundary

Swift rechecks the installed core and keeps the original recipe, marker and
80-record cache. The AMD64 provider chooses its immutable map from the exact
file it pins for installation. The installer rechecks the digest, PE metadata,
mapped image and rebased pointers before publishing any stream hooks. Steam
can update its file between launches. A mismatched image during load fails
closed. Steam files on disk are never edited by the bridge.

The sole factory remains CreateInterface for ChromeHTML_Controller_003.
The controller has 48 slots. Its Init still publishes both streams at
+0x170 and +0x178. The seven stream methods have matching instruction shapes
and reviewed targets. Stream publication, the 12-byte frame header, native
owner/lease checks and Ready DATA80 remain intact. The controller thread
and latency fields changed. No bridge code relies on the old thread field.

The December table has 152 explicit pairs. 145 have direct typed evidence.
Three JS cases have dispatch-to-wrapper evidence. Four dedicated paint,
request/response and authentication cases have weaker corroborating evidence
from known handlers, adjacent command arguments, wrappers and schemas. The
workflow checks these separately. BrowserReady moved from 90 to 93 and
continues to map to I386 command 69. BrowserCreate keeps its field adapter.
Existing common protobuf fields pass through byte-for-byte. The additive
client-asset route and texture-handle fields do not give the older I386 helper
new rendering or routing features.

The December global SplashWindow notification uses 67, formerly Steam ID.
The original handler stores a single uint64 without replying. The bridge
records that metadata only for the matching generation and never interprets
it as an account or dereferences it. December Steam ID now uses command 69.
The diagnostic latency simulator and tracing requests have no I386 mapping.
They remain unsupported, as do unrecognized messages. Static checks cannot
prove every optional Steam feature or live sign-in, readiness and game launch.

## Repeatable review

Use the Steam browser inspection workflow with review_only for a new rolling
manifest. Inspect package pins, signature, layouts, new fields, dedicated
control paths and both directions of the command map before enrolling a file.
Never generate acceptance from an observed hash or an arithmetic ID shift.
The browser-cache workflow rechecks the pinned December packages independently
of the rolling manifest and runs negative controls on the complete report.
