# UDP submission ownership candidate

The AE09D81D session is source 12d0fc99, not the previous renderer-crash
session. It reached changelevel and then repeated native validation refusals
for an IPv4-mapped zero destination. No current resource failures or CS2
termination were observed. The 81.84-second pacing gap remains separate.

Read-only inspection of the official steamnetworkingsockets.dll with the
recorded module identity d721336878f8b2dd confirms a synchronous WSASendMsg
call. The IPv4-to-mapped-IPv6 helper copies the four address bytes. The
export does not show the Winsock entry value, so neither a queued-lifetime
failure nor an upstream endpoint producer is established as this run's cause.

The native request previously retained the caller's sockaddr until try_send,
including when send_socket initially queued it without calling try_send.
Submission now owns only the address bytes used by the existing converter.
It retains the original length interpretation, port, scope and address;
stream destinations remain ignored. Checked allocation arithmetic bounds
the metadata appended to the existing request. Payload ownership, native
descriptor routing, server cancellation, completion and errno rules remain
unchanged. A deferred native-descriptor lookup failure now takes the common
request-release path, preserving the actual failure status.

The production-method fixture queues the real constructor and invokes the
real deferred callback/converter/send implementation. The frozen borrowed
baseline rereads zeroed caller metadata and fails; the owned version sends
to the original owned listener and receives its reply. The frozen lookup
failure also omits request release; the fixture explicitly frees that owned
allocation. The corrected callback balances releases. These are request
ownership regressions, not evidence that the recorded synchronous CS2 call
had this race or that the game may freely change all pending payload buffers.

The existing failure budget additionally labels explicit destinations
`destination-origin=afd-submission-owned-v1`, with owner and an available
process lease. Therefore a future zero refusal describes the submitted
snapshot, rather than a later reread. Lease zero is unavailable, not a new
lifetime. No endpoint, ticket or packet payload is exported. There is no new
per-packet log, queue, sampler or filesystem work. The functional capture adds
one SO_TYPE query and at most one converter-sized sockaddr copy per explicit
submission; allocator overhead and iPhone cost are unmeasured. It does not
claim RAM savings or repaired reconnect/gameplay.

The final package gate checks the linked ARM64 capture function's memcpy,
pointer/length stores, its production caller and completion release, in
addition to exact IPA/native equality and source-input provenance. Native
Windows and Darwin owned-loopback reference tests retain unspecified-address
rejection. A valid route, received reply, completed reconnect, remote
activation and responsive sustained gameplay remain separate phone checks.
