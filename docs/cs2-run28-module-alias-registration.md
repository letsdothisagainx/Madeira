# Run28: checked, bounded module alias registration

Input SHA256 `47bd8b15943ff2666cc698bb8611547e7b2b9ccecb1a2d0d920646e275646a19`,
run `CC773EF3-6E69-4D3D-A47C-342BD5498310`, tested
`bc11083bc0b14c726c8ec94206e081da9e5815ea`, native UUID
`B970C64C-3BF3-3080-B043-CD2D9E1558D3`. Starting HEAD `212799ad`
(publication-only changes after the tested runtime) is retained. The pinned FEX
base remains `6fb1b5071febda1fca17b9284a074ffcc8a9e334`; changes use Madeira's
existing downstream compatibility overlay, without editing that base.

## Established failure and limits

The current namespace deduplicates to 5,406 run/sequence records with no repeated
copies; preceding-run records are excluded. Native evidence identifies winhttp
PE `0x71ba970000`, size `0xb0000`, copy `0x7c2bf44000`. EnterEC supplies copy+RVA
`0x2ece6` (`0x7c2bf72ce6`), while FEX reverse lookup leaves that address unchanged
and executable lookup misses. Wine recognizes its executable section and mapper
`0x107a10000`. NOEXEC leads into the existing exception delivery and its null
read, then CS2 PID03b8 exits status1, owner/lease matched. This does not prove
winhttp originally read a null data pointer, and is not a host-app crash.

The production contract was inconsistent: Wine supports 512 ledger mappings,
FEX only 256 ordinary aliases. Its void full-table branch privately increments
a counter and discards the mapping. Startup's 160 pushes plus 126 logged later
images are not proof of simultaneous occupancy: overlap, duplicates and reuse
matter. The archive proves a missing alias, not its exact capacity/dispatch
cause. The metadata replay independently demonstrates the capacity defect with
ordinary disjoint entries and the supplied tuple; no captured code executes.

## Runtime correction

`alias-registration.patch` expands FEX's private table to **672 entries**: the
512 producer-ledger bound plus the unchanged maximum 160 opportunistic startup
prefill allowance, including any retained inherited/shared entries. This gives
required mappings the producer's full supported capacity without dropping
foreign/inherited mappings or filling extra slots at startup. Wine's global
ledger remains 512 and foreign drain still stops at a total target of 160.
No JIT memory partition or allocator capacity changes.

The callback retains three 64-bit arguments and the same redirected native
entry supplied by PE ntdll. A new private, initialized DATA capability
`MadeiraFEXAliasABIV1` advertises a checked return: status, capacity and occupancy.
Accepted additions, duplicates and retired-slot reuse return explicit receipts;
invalid ranges and genuine exhaustion return refusal, never fake success.
Legacy void callers can continue to ignore the return register. Native Wine
reads it only after validating the capability cached before this owner's
private CPU image starts, matching callback range, mapping generation and process
lease. It never calls a newly guessed PE export or probes an old callback.

`ios_jit_add_mapping` delivers late mappings synchronously through that process's
callback before returning. Startup drain and late publication serialize on the
existing VM lock. The private-child-copy publisher takes that lock for its final
publication, retains VM-before-pool lock order, releases the pool lock before
any guest callback, and catches up an already registered child's own backend.
Callback records are lease checked; recycled owner addresses cannot use old
registrations, and known owners never fall back to another process's emulator.
Initial drain ignores unpublished/zero/unmapped tombstones and keeps the existing
own-copy preference and shared/inherited fallback.

The array layout remains 32 bytes with PE/pool/size at offsets0/8/16. PE and pool
overlap retirement and size-last publication remain. All three assembly walks
now acquire the published count; C++ readers do likewise. Existing canonicalization
and executable tracker/EC bitmap classification remain authoritative: alias
recognition does not grant execution permission to data or unknown addresses.
No NOEXEC suppression, instruction skipping, exception bypass or forced wakeup
is added. Full capacity still refuses; it does not evict live mappings.

A bounded `alias-registration-v1` row in the existing low-frequency native census
reports owner/lease, protocol, accepted/refused/unverified attempts, capacity and
occupancy, last tuple/receipt and last refused tuple. No formatting, CRT output or
nested logging occurs in the FEX registration callback; it performs fixed-table
metadata work only. Legacy occupancy is marked unknown. The existing one-ZIP
export includes these native rows. Costs are bounded; iPhone latency is unmeasured.

The staged CPU/package gate requires real private initialized DATA with the new
ABI value, not just a matching symbol string. The final native gate requires the
compiled receipt observer. Native source provenance includes the ABI and ownership
headers; FEX overlay/cache inputs include the patch and stage script. The iOS
build also checks actual compiled ARM64EC atomic instruction selection.

## Validation and device boundary

Metadata-only fixtures compile the actual before/staged alias code: the old
256-entry implementation loses the late winhttp tuple after a normal startup
pattern; the new one registers entry286 and translates in both directions at the
recorded RVA. They cover duplicates, PE overlap, pool reuse, independent process
state, 672-entry exhaustion, malformed/unknown ranges, and code versus data
classification. Native production-helper fixtures cover own versus parent copies,
shared inheritance, fixed prefill, late routing, receipt success/refusal/invalid
values, callback removal and recycled-owner lease rejection. Private capability
snapshot and package fixtures cover real DATA/export bounds and wrong/old ABIs.
No deliberately faulting/protected-page experiment or guest instruction runs.

The memory candidate ran in Run28: 45 bypasses/queries, 36,044,800 cumulative
bytes, peak33,554,432 and final held33,488,896; cap reuse explains cumulative bytes
above the simultaneous cap. That implementation and its pressure checks stay
unchanged. No remote activation was observed before exit, so local-loopback
pacing is not a remote gameplay improvement. The reported one-minute main
window still has substantial kernel CPU and long pacing gaps; its expensive
kernel operation remains unresolved. Zero direct graphics failures before this
early termination does not prove later headroom/visual problems fixed. Physical
controller validation stays pending; input paths are unchanged.

The next normal phone run must survive this module-load transition, reach remote
activation, and show sustained gameplay/frame progress. Export Run remains the
one-button evidence path. A passed build or metadata witness is not device crash
resolution or gameplay acceptance.

## Delivered candidate

App source: `17e7283c501de3ae3fc9073972dbf4bf267e7200`.
Native UUID: `C1D130F1-FFBB-300D-AE9F-5D8E3347D3F0`.
Raw IPA SHA256:
`9afa46c225cf88d1e03e038e5eeb1728f6b3a4e70a772d37d5d9439d40562a7a`.

The [IPA workflow](https://github.com/letsdothisagainx/Madeira/actions/runs/46249510128)
and [normal Linux/macOS checks](https://github.com/letsdothisagainx/Madeira/actions/runs/46249641583)
completed successfully. The packaged ARM64EC CPU exposes the real initialized
alias ABI DATA export; the final package reports protocol1, capacity672 and
prefill160. Native source hashes and 768/384 partition expectations match the
app revision. Symbols: `Madeira-native-symbols:46249510128`, artifact15305617983,
archive SHA256 `53575c3abb22d7f2f13ad9203b481e474d3642f9666a5e2e3bd5999bc39e1200`.

The first native build reached a COFF-checker bug: it treated uninitialized BSS
allocation size as file data size, exposed by the enlarged fixed table. The
checker now accepts only genuine non-executable, uninitialized sections with no
raw bytes; code remains file-bounded. Old-parser failure and corrected ordinary
COFF/bigobj fixtures, 24 invalid cases and a normal compiler-produced large-BSS
object were checked without executing its instructions. Actual ARM64EC output
passed CASAL32/64 and STLR32 checks with no exclusive-store sequence. An optional
historical-game-image inspection rejected a changed networksystem identity;
the final normal-check run excludes that unrelated download and does not claim
it matched the Run28 game binaries.

The publication commit updates only delivery pins and this report. It does not
change or rebuild the above app source. The release asset is
[Madeira.ipa](https://github.com/letsdothisagainx/Madeira/releases/download/ipa-17e7283c/Madeira.ipa).
Publication verifies its unauthenticated download against the built artifact.
These are build/package results. No iPhone crash-resolution, remote-round,
controller, visual-correctness or kernel-stall performance pass is claimed.
