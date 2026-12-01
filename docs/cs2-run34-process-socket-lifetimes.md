# Run34: reusable child master-socket lifetimes

Evidence: archive4139d7fe886b81af9918f18d2c65def8c34b918de8fa916c8bb2b4f7aec0cf72,
run54D421F5-CC5C-4BC2-8593-3F4AD53C4C01, source
ed8d75126184de7cb8ce7d54e4cfdc45ddb3686c, UUID
9435D68B-E4BB-3CDF-A3DB-845909B1F865. Current/previous namespaces remain separate.
HEAD also contains subsequent documentation/publication-only commits; those
are retained. Current native log confirms8 successful registrations and55 child
master closes before request65 reaches server_init_process_child and reports
`proc-socket table FULL (64)`. Its earlier architecture stage is not the blocking
function. Steam is still RunningInstallScript; CS2 is not observed starting.
The current manifest build is27045800. Historical DirectX text and nonoverlapping
MetricKit data are not current installer/game/host-crash results.

## Confirmed defect and changed ownership contract

The old64-slot registry incremented its append index forever, cleared PEBs on
exit without reuse, silently refused overflow, scanned its ever-increasing count
past storage, and routed misses to the session. The ordinary installer exhausts
that cumulative capacity even with a small live set. This is the current blocker;
it is not an explanation of the older gameplay kernel stall.

`process_socket_registry.h`, included by the actual server producer, retains64
child slots plus one explicitly dedicated session entry. Reuse requires a fully
retired lifetime and completion of all pinned master I/O. Every scan has a fixed
storage bound. Publication initializes all fields under a mutex before atomically
publishing advisory liveness. Socket generations never derive from a PEB or fd
number. The independent creator request and child-token generation establish
bootstrap identity before an ordinary observation lease exists. After the real
init_first_thread response, the actual PID/TID must match the creator's pending
child identity; only then is the native lease bound. Additional Wine threads
resolve through the existing validated native owner/lease/PID identity and cache
that exact socket token. No miss, null TEB, retired child or partially initialized
child inherits a session endpoint or flag. The root explicitly registers its
own entry before receiving the initial version fd.

The flag pointer API is removed, including its sole NtTerminateProcess consumer.
Value reads/marks validate a lifetime under the registry lock. An old caller can
never hold a BOOL pointer into a reused entry. The global process_exiting stays
FALSE, preserving Wine's shared native mutex behavior. A separate exit claim
makes teardown ownership exclusive. Delayed cleanup can use only its unchanged
native lease; it cannot retire a successor at a recycled PEB. Bootstrap failure
permission is one-shot and cleared on successful registration.

wine_server_send_fd/receive_fd pin the precise master lifetime, release the
registry lock before blocking I/O, and unpin on every ordinary return/error/EINTR
path before existing abort handling. A missing lifetime is a closed channel
(EPIPE), preserving the existing deferred-abort handling inside native sections. Retirement publishes dead state and holds
its own pin while shutdown wakes outstanding I/O and makes server EOF observable.
The final pin closes the owned fd once, outside the lock. The entry cannot be
reused until close returns successfully. An ambiguous close error is recorded
and quarantines metadata rather than retrying a possibly reused descriptor.
Fault-side ios_peb_is_dead remains a bounded lock-free atomic advisory query;
it is not authority to route a call or reclaim another lifetime.

## Checked startup failure and related registry audit

server_init_process_child returns NTSTATUS plus an out-size and checks registration
before receive_fd. On refusal the loader restores its saved global PEB/argc/argv,
unlocks the child boot lock, and returns. The bootstrap attempt owns its duplicated
master until registration transfers it; abort closes only an unregistered owned
attempt. A registered attempt tears down through its token. The child exit shim
still unwinds to args/child-token cleanup. Failed duplication/pthread creation
also releases only the new attempt's duplicates. The existing native memory
retirement/quarantine proof is retained; no live mappings are force-freed.

The real server receives EOF in request_ios.c:receive_fd -> kill_process(false),
removes the pending thread, and process_killed marks STARTUP_ABORTED and signals
startup_info. The parent's existing get_new_process_info path reports failure
(STATUS_INTERNAL_ERROR if the server has no more specific nonzero exit status).
No server call is attempted on an unrelated master to fabricate completion or
an installer result. The exact local registration refusal is separately recorded.

The immediately related FD-cache registry had the same append-only allocation
weakness despite clearing in_use on quiescent release. It now reuses free slots,
keys cached pointers to the socket generation, and checks an active lifetime.
Its existing release boundary remains native quiescence. At real capacity/allocation
failure, add/get/remove explicitly decline caching; the empty fallback cannot
become a shared cross-process cache. Four hundred child caches reuse one slot
while a root and parent cache remain valid. The image-identity registry already
reuses released slots and is unchanged.

## Bounded evidence and normal validation

Kind20 fixed-size records expose request, socket generation, pending child IDs,
native thread identity, optional bound lease, registration/handshake/failure/
retirement stage and status, and capacity/occupancy/peak/register/reuse/refusal/
retirement/successful-close/error counts. Counter snapshots use try-lock only;
busy counters are unavailable. No guest payload or retired structure is read.
There are lifetime-transition records, not per-successful-I/O logs. Counters are
host-app scoped; occupancy includes the dedicated session and retained I/O.

A separate3KiB native first4/recent4 failure lane preserves graphics' existing
first32/recent96 lane. Swift reserves first/latest socket-failure summaries in
run-summary.json independently of routine journal rotation. Existing general
busy/overwritten counters and socket-detail overwrite counts expose gaps. Existing
one-ZIP/current/prior export and RAM/disk bounds remain. Additional native failure
payload is3072 bytes, with bounded typed summary dictionaries; allocator and
phone-time overhead are unmeasured. No extra sampler/suspension/payload read is added.

The frozen exact tested registration function safely demonstrates336 silent
refusals in400 sequential lifetimes; its out-of-bounds lookup is never executed.
The corrected fixture extracts the actual registration, resolution, binding,
child handshake and checked loader failure block. Ordinary sockets/SCM_RIGHTS
plus controlled Wine request/native-lease adapters cover400 sequential handshakes,
800 concurrent lifetimes, stable root/sibling routing, genuine64-child capacity,
clean refusal/EOF, address/fd reuse, duplicate/delayed teardown, pins, one-shot
bootstrap identity and separate exiting state. Peak65 includes the dedicated
session. All1268 accepted owned endpoints close once in that fixture. Existing
counted-path, selected-name, architecture/hybrid/.NET/load-order, reconstruction,
loader/WOW64 and native cancellation checks remain required. Native failure65
survives5000 ordinary ring records; Swift/ZIP fixtures check durable summaries.
These are host contracts, not actual iPhone installer/gameplay acceptance.

Preserved: installation/prefix/accounts/game/configuration/bundle/entitlements;
TSO/STLR/recovery/QoS, launch/input, memory/alias, loader/i386/WOW64; numeric recorder
timestamps, owned Wine TLS/environment;1152MiB JIT split768/384 and fresh-private
cap/reserve. No deliberate crash, fault/protection/revocation/cross-page experiment
or captured instruction execution is used. Older FPS, graphics, destination-memory
and physical-controller problems remain open. The next phone run should show
registrations beyond64 with bounded live occupancy, genuine prerequisite completion
and a CS2 start, or retain the precise new startup failure through Export Run.
