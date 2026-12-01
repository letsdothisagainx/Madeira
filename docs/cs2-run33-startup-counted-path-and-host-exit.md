# Run33: ordinary launch counted path and host-exit containment

Evidence: madeira-log(4).txt SHA256 b68a108f161e1819ced6a644405a5ad4b374403c11f823529b0820b1ac6acb98,
source c5adaa56b8905ac41039d47ee4b63829cd0ee673, native UUID
47D02F32-DBBC-3D03-A1B8-A0353507E1B6. Loaded/package provenance matches.
Four service/client creation attempts fail c000000d before a child PID; the root
exits6. Steam, DirectX registration and CS2 are not reached. After the Wine
thread finishes a non-guest recorder utility thread faults in ISO8601/ICU
initialization. The exception handler correctly refuses guest adoption.

## Production changes

`NtCreateUserProcess` now decodes PS_ATTRIBUTE_IMAGE_NAME through
`ios_process_name_from_attribute`. Size is checked before narrowing to USHORT;
null/empty/odd/oversize, nonabsolute or embedded-NUL names are rejected. The
borrowed view has MaximumLength=Length=exact supplied bytes. There is no read
of an assumed terminator. The existing independent terminated copy for a
selected builtin remains, as do final machine validation and load restrictions.
Serializer consumes Length bytes; child reconstruction owns its terminated copy.
Previously the producer left MaximumLength0, while the KEEP selector and
serializer required MaximumLength>=Length: the exact ordinary-launch regression.

The recorder uses receivedUnixSeconds plus existing monotonic timestamps and
calibration. No ISO8601 formatter is constructed in the record envelope, calibration or
received MetricKit processing. The separate existing Steam source-wall parser
still uses DateFormatter to preserve its timezone/clock contract; it is not
called by record() itself. Schema v1 is extended
additively: receivedUTC/wallUTC/beginUTC/endUTC may be null, numeric equivalents
are authoritative; old-run ISO strings are retained unchanged. Registration
compact outcomes retain numeric receipt time. No game/VM path is altered by
this timing change. This contains the observed formatter call path; it does not
establish why ICU received an invalid pointer or prove all host faults repaired.

The early-exit audit found two independent ownership defects:

* Root bootstrap cleanup still zeroed raw pthread slot275 despite the native
  layer now publishing only its dynamically allocated, destructor-free Wine
  TEB key. It now clears only that allocated key, matching child cleanup and
  preserving foreign Apple TLS state. No recovery/protection handling changes.
* The iOS pthread child path used putenv(winedebug), then parent cleanup freed
  that same allocation. It now uses setenv's copying contract and returns a
  genuine failure before child resources are created if copying fails.
  The POSIX fork/exec branch is unchanged. This path was not reached by the
  four early refusals, so it is not claimed as this recorded ICU fault's cause.

Recorder native polling copies fixed records under a try-only lock; backing
census takes a try-only VM lock and copies values before publication. These
paths do not borrow a root stack/TEB or asynchronously dereference retired
objects. Wine performs process-global locale initialization, but the log does
not identify the ownership of ICU's invalid pointer. No speculative locale,
recovery or teardown-order workaround is introduced. The existing root argv
vector is not consumed by the recorder; no causal link to this fault is known.

## Normal validation and limits

The checked-in exact c5 attribute decoder fixture reproduces MaximumLength0 and
c000000d for KEEP. The corrected regression extracts the actual attribute case,
uses exact-size owned counted buffers (no terminator), and passes them through
selector, real startup serializer, checked child reconstruction and actual
load_main_exe/open_main_image with ordinary metadata-file adapters. It retains
the original no-rewrite/rewrite ownership regression, all supported machine,
hybrid/.NET/load-order cases and transactional allocation/lookup cleanup.
Malformed attribute sizes are rejected before buffer access or narrowing.

The actual root exit helper runs on an ordinary joined pthread with32 foreign
keys: only Wine's key is cleared. An ordinary helper exits6 in the Swift fixture;
the actual recorder utility queue continues calibration/recording, flushes and
snapshots readable JSON with numeric wall and monotonic time, then records an
orderly session stop. Existing final ZIP/privacy/current-prior fixtures remain
required. These are host contracts, not an actual iPhone Wine shutdown test.
No deliberate crash, protected-page/fault/revocation experiment, or captured
instruction execution is used. Phone observer overhead is unmeasured.

Unchanged: installation/prefix/accounts/game/configuration/bundle/entitlements,
TSO/STLR/recovery/QoS, launch/input, alias/loader/i386/WOW64 contracts, memory
reserve/fresh-private32MiB cap, and1152MiB JIT split768/384. The next phone run
must establish Steam startup, genuine registration/installer outcomes and CS2
start. Old gameplay stalls, graphics and physical-controller delivery remain
unresolved and untested by this prelaunch log.
