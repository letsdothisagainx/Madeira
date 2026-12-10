/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Allocation policy, not a sampler: virtual_mutex serializes every operation.
 * Fresh reservation subcommits use an immediate bounded candidate; whole views
 * retain their prior lifetime learning. Never migrate live bytes.
 * The live bitmap keeps the full anonymous cost charged through decommit and
 * partial view splits, until successful native unmapping proves it is gone.
 */
#ifndef MADEIRA_CS2_CHURN_BACKING_H
#define MADEIRA_CS2_CHURN_BACKING_H
#include <stdint.h>
#include <string.h>

#define MD_CHURN_CLASSES 64
#define MD_CHURN_VIEWS 512
#define MD_CHURN_PAGE 16384u
#define MD_CHURN_MIN (256u << 10)
#define MD_CHURN_MAX (4u << 20)
#define MD_CHURN_CAP (UINT64_C(32) << 20)
#define MD_CHURN_YOUNG_NS UINT64_C(3000000000)

struct md_churn_class {
    uintptr_t owner;
    uint64_t lease, bytes, allocations, young;
};
struct md_churn_view {
    uintptr_t base;
    uint64_t bytes, generation, born, pages[4];
    uintptr_t owner;
    uint64_t lease, zero_ready[4];
    unsigned class_index, charged, learned, direct;
};
static struct md_churn_class md_churn_classes[MD_CHURN_CLASSES];
static struct md_churn_view md_churn_views[MD_CHURN_VIEWS];
struct md_churn_counters {
    uint64_t tracked, hot, bypasses, bytes, held, peak, cap_denied,
             pressure_denied, tracking_denied, retired, query_ns, queries, budget_unavailable,
             active, learning_evicted, decisions, eligible, excluded, subcommits, owner, lease, decision_ns,
             zero_replacements, zero_bytes, retained_reuses, retained_bytes, retained_pressure_denied, retained_map_failures, retained_union_reuses, retained_union_bytes;
};
static struct md_churn_counters md_churn_stats;
#define MD_CHURN_ADD(field,n) __atomic_add_fetch(&md_churn_stats.field,(uint64_t)(n),__ATOMIC_RELAXED)
#define MD_CHURN_GET(field) __atomic_load_n(&md_churn_stats.field,__ATOMIC_RELAXED)

static int md_churn_hot(const struct md_churn_view *v)
{
    if (v->direct) return 1;
    const struct md_churn_class *c = &md_churn_classes[v->class_index];
    return c->young >= 8 && c->young >= (c->allocations + 1) / 2;
}

/* Called for the selected host-aligned fresh private prefix. Whole views
 * learn lifetimes; direct subcommits use no size-class prerequisite.
 * Uncharged old learning records may rotate; charged records never do. A full
 * charged table or overlapping lifetime fails closed to the file policy.
 */
static struct md_churn_view *md_churn_begin(uintptr_t owner, uint64_t lease,
    uint64_t generation, uintptr_t base, uint64_t bytes, uint64_t now, int direct)
{
    unsigned i, ci = MD_CHURN_CLASSES, free_ci = MD_CHURN_CLASSES, vi = MD_CHURN_VIEWS, evict = MD_CHURN_VIEWS;
    struct md_churn_view *v;
    if (!owner || !lease || !generation || !now || bytes < MD_CHURN_MIN || bytes > MD_CHURN_MAX ||
        (base & (MD_CHURN_PAGE - 1)) || (bytes & (MD_CHURN_PAGE - 1)) ||
        base > UINTPTR_MAX - bytes) return NULL;
    for (i = 0; i < MD_CHURN_VIEWS; ++i) {
        v = &md_churn_views[i];
        if (!v->bytes) { if (vi == MD_CHURN_VIEWS) vi = i; continue; }
        if (base < v->base + v->bytes && v->base < base + bytes) { MD_CHURN_ADD(tracking_denied,1); return NULL; }
        if (!v->charged && (evict == MD_CHURN_VIEWS || v->born < md_churn_views[evict].born)) evict = i;
    }
    if (direct) ci = 0;
    for (i = 0; !direct && i < MD_CHURN_CLASSES; ++i) {
        struct md_churn_class *c = &md_churn_classes[i];
        if (!c->owner) { if (free_ci == MD_CHURN_CLASSES) free_ci = i; continue; }
        if (c->owner == owner && c->lease == lease && c->bytes == bytes) { ci = i; break; }
    }
    if (ci == MD_CHURN_CLASSES) ci = free_ci;
    if (ci == MD_CHURN_CLASSES || (vi == MD_CHURN_VIEWS && evict == MD_CHURN_VIEWS)) {
        MD_CHURN_ADD(tracking_denied,1); return NULL;
    }
    if (vi == MD_CHURN_VIEWS) {
        /* This is only an uncharged learning observation. Its real file
         * ownership remains in the backing ledger. Never evict a charged
         * commitment, and never count an unknown lifetime as a young death. */
        vi = evict; MD_CHURN_ADD(learning_evicted,1);
    } else MD_CHURN_ADD(active,1);
    struct md_churn_class *c = &md_churn_classes[ci];
    if (!direct) { c->owner = owner; c->lease = lease; c->bytes = bytes; ++c->allocations; }
    v = &md_churn_views[vi];
    memset(v,0,sizeof(*v));
    v->base = base; v->bytes = bytes; v->generation = generation; v->born = now; v->class_index = ci; v->direct = direct;
    v->owner = owner; v->lease = lease;
    for (i = 0; i < bytes / MD_CHURN_PAGE; ++i) v->pages[i / 64] |= UINT64_C(1) << (i % 64);
    MD_CHURN_ADD(tracked,1);
    return v;
}

/* Fresh subcommits need no lifetime learning; whole-view classes still do.
 * No native query for a cold whole-view class or exhausted aggregate budget. */
static int md_churn_needs_budget(struct md_churn_view *v)
{
    if (!v || !md_churn_hot(v)) return 0;
    MD_CHURN_ADD(hot,1);
    if (v->bytes > MD_CHURN_CAP - MD_CHURN_GET(held)) { MD_CHURN_ADD(cap_denied,1); return 0; }
    return 1;
}

/* available/floor are fresh native measurements, not diagnostic snapshots.
 * Retain TWO existing safety floors plus the entire outstanding committed
 * charge and this request. Double counting resident charged pages is deliberate
 * conservatism; no virtual reservation is claimed to be physically resident.
 */
static int md_churn_admit(struct md_churn_view *v, uint64_t available, uint64_t floor)
{
    uint64_t held = MD_CHURN_GET(held), next;
    if (!v || v->charged || !md_churn_hot(v) || v->bytes > MD_CHURN_CAP - held) return 0;
    next = held + v->bytes;
    if (!floor || floor > UINT64_MAX / 2 || next > UINT64_MAX - 2 * floor || available < 2 * floor + next) {
        MD_CHURN_ADD(pressure_denied,1); return 0;
    }
    v->charged = 1;
    v->learned = 1;
    MD_CHURN_ADD(held,v->bytes); MD_CHURN_ADD(bytes,v->bytes); MD_CHURN_ADD(bypasses,1);
    if (next > MD_CHURN_GET(peak)) __atomic_store_n(&md_churn_stats.peak,next,__ATOMIC_RELAXED);
    return 1;
}

/* A successful native unmap/PROT_NONE replacement, not guest decommit, is
 * the receipt. Partial releases clear only whole host pages actually removed.
 * Failed native operations and process quarantine never call this function.
 */
static void md_churn_removed(uintptr_t base, uint64_t bytes, uint64_t now, int charged_only)
{
    unsigned i, p;
    if (!bytes || base > UINTPTR_MAX - bytes) return;
    for (i = 0; i < MD_CHURN_VIEWS; ++i) {
        struct md_churn_view *v = &md_churn_views[i];
        uintptr_t lo, hi;
        uint64_t removed = 0;
        if (!v->bytes || (charged_only && !v->charged) || base >= v->base + v->bytes || v->base >= base + bytes) continue;
        lo = base > v->base ? base : v->base;
        hi = base + bytes < v->base + v->bytes ? base + bytes : v->base + v->bytes;
        lo = (lo + MD_CHURN_PAGE - 1) & ~(uintptr_t)(MD_CHURN_PAGE - 1);
        hi &= ~(uintptr_t)(MD_CHURN_PAGE - 1);
        for (p = (unsigned)((lo - v->base) / MD_CHURN_PAGE); lo < hi; ++p, lo += MD_CHURN_PAGE) {
            uint64_t bit = UINT64_C(1) << (p % 64);
            v->zero_ready[p / 64] &= ~bit;
            if (v->pages[p / 64] & bit) { v->pages[p / 64] &= ~bit; removed += MD_CHURN_PAGE; }
        }
        if (v->charged && removed) __atomic_sub_fetch(&md_churn_stats.held,removed,__ATOMIC_RELAXED);
        if (!(v->pages[0] | v->pages[1] | v->pages[2] | v->pages[3])) {
            if (!v->direct && v->learned && now >= v->born && now - v->born < MD_CHURN_YOUNG_NS)
                ++md_churn_classes[v->class_index].young;
            MD_CHURN_ADD(retired,1);
            __atomic_sub_fetch(&md_churn_stats.active,1,__ATOMIC_RELAXED);
            memset(v,0,sizeof(*v));
        }
    }
}

static void md_churn_unmapped(uintptr_t base, uint64_t bytes, uint64_t now)
{
    md_churn_removed(base,bytes,now,0);
}
/* Only a successful MAP_FIXED file replacement is another authoritative
 * receipt. Uncharged learning observations for the new file map stay live. */
static void md_churn_replaced(uintptr_t base, uint64_t bytes, uint64_t now)
{
    if (MD_CHURN_GET(held)) md_churn_removed(base,bytes,now,1);
}

/* Guest decommit is not a release. Invalidate any earlier zero receipt before
 * attempting its native operation; failed/partial/alias paths cannot inherit it.
 * Only complete host pages from a successful fresh anonymous replacement may
 * subsequently become ready. All callers hold virtual_mutex. */
static inline void md_churn_zero_begin(uintptr_t base, uint64_t bytes, uint64_t generation)
{
    unsigned i, p;
    if (!bytes || base > UINTPTR_MAX - bytes) return;
    for (i = 0; i < MD_CHURN_VIEWS; ++i) {
        struct md_churn_view *v = &md_churn_views[i];
        if (!v->bytes || !v->charged || v->generation != generation ||
            base >= v->base + v->bytes || v->base >= base + bytes) continue;
        uintptr_t lo = base > v->base ? base : v->base;
        uintptr_t hi = base + bytes < v->base + v->bytes ? base + bytes : v->base + v->bytes;
        unsigned end = (unsigned)((hi - v->base + MD_CHURN_PAGE - 1) / MD_CHURN_PAGE);
        for (p = (unsigned)((lo - v->base) / MD_CHURN_PAGE); p < end; ++p)
            v->zero_ready[p / 64] &= ~(UINT64_C(1) << (p % 64));
    }
}

static inline void md_churn_zero_replaced(uintptr_t owner, uint64_t lease, uint64_t generation,
                                    uintptr_t base, uint64_t bytes)
{
    unsigned i, p;
    uint64_t ready = 0;
    if (!owner || !lease || !generation || !bytes || base > UINTPTR_MAX - bytes ||
        (base & (MD_CHURN_PAGE - 1)) || (bytes & (MD_CHURN_PAGE - 1))) return;
    for (i = 0; i < MD_CHURN_VIEWS; ++i) {
        struct md_churn_view *v = &md_churn_views[i];
        if (!v->bytes || !v->charged || v->owner != owner || v->lease != lease ||
            v->generation != generation || base >= v->base + v->bytes || v->base >= base + bytes) continue;
        uintptr_t lo = base > v->base ? base : v->base;
        uintptr_t hi = base + bytes < v->base + v->bytes ? base + bytes : v->base + v->bytes;
        for (p = (unsigned)((lo - v->base) / MD_CHURN_PAGE); p < (hi - v->base) / MD_CHURN_PAGE; ++p) {
            uint64_t bit = UINT64_C(1) << (p % 64);
            if (v->pages[p / 64] & bit) { v->zero_ready[p / 64] |= bit; ready += MD_CHURN_PAGE; }
        }
    }
    if (ready) { MD_CHURN_ADD(zero_replacements,1); MD_CHURN_ADD(zero_bytes,ready); }
}

/* Complete coverage, not one record's envelope, is the authority. A single
 * guest view can receive adjacent charged subcommits and later recommit them
 * together. Its records remain separate accounting lifetimes. All callers
 * hold virtual_mutex; no payload, syscall, allocation or escaped record lease.
 * Duplicate live coverage, stale identity, holes and missing readiness fail
 * closed. The 32-MiB bitmap bounds every scan; strict reuse callers retain
 * their existing 256-KiB..4-MiB eligibility and fresh budget decision. */
static unsigned __attribute__((noinline)) md_churn_coverage(uintptr_t owner, uint64_t lease,
    uint64_t generation, uintptr_t base, uint64_t bytes, int ready, struct md_churn_view **first)
{
    static const volatile char policy[] = "cs2-retained-zero-union-v1";
    uint64_t seen[MD_CHURN_CAP / MD_CHURN_PAGE / 64] = {0}, covered = 0;
    struct md_churn_view *initial = NULL;
    unsigned i, records = 0;
    (void)policy[0];
    if (first) *first = NULL;
    if (!generation || !bytes || bytes > MD_CHURN_CAP || base > UINTPTR_MAX - bytes ||
        (base & (MD_CHURN_PAGE - 1)) || (bytes & (MD_CHURN_PAGE - 1)) ||
        (ready && (!owner || !lease))) return 0;
    for (i = 0; i < MD_CHURN_VIEWS; ++i) {
        struct md_churn_view *v = &md_churn_views[i];
        unsigned used = 0, p;
        if (!v->bytes || !v->charged) continue;
        if (v->bytes > MD_CHURN_MAX || v->base > UINTPTR_MAX - v->bytes ||
            (v->base & (MD_CHURN_PAGE - 1)) || (v->bytes & (MD_CHURN_PAGE - 1))) return 0;
        if (base >= v->base + v->bytes || v->base >= base + bytes) continue;
        uintptr_t lo = base > v->base ? base : v->base;
        uintptr_t hi = base + bytes < v->base + v->bytes ? base + bytes : v->base + v->bytes;
        for (p = (unsigned)((lo - v->base) / MD_CHURN_PAGE); p < (hi - v->base) / MD_CHURN_PAGE; ++p) {
            uint64_t bit = UINT64_C(1) << (p % 64);
            if (!(v->pages[p / 64] & bit)) continue;
            if (!owner) { owner = v->owner; lease = v->lease; }
            if (!owner || !lease || v->owner != owner || v->lease != lease || v->generation != generation ||
                (ready && !(v->zero_ready[p / 64] & bit))) return 0;
            unsigned page = (unsigned)((v->base + (uint64_t)p * MD_CHURN_PAGE - base) / MD_CHURN_PAGE);
            uint64_t selected = UINT64_C(1) << (page % 64);
            if (seen[page / 64] & selected) return 0;
            seen[page / 64] |= selected; ++covered; used = 1;
        }
        if (used) { if (!initial) initial = v; ++records; }
    }
    if (covered != bytes / MD_CHURN_PAGE) return 0;
    if (first) *first = initial;
    return records;
}

static struct md_churn_view *md_churn_retained_zero(uintptr_t owner, uint64_t lease,
    uint64_t generation, uintptr_t base, uint64_t bytes)
{
    struct md_churn_view *first = NULL;
    if (!owner || !lease || !generation || bytes < MD_CHURN_MIN || bytes > MD_CHURN_MAX) return NULL;
    return md_churn_coverage(owner,lease,generation,base,bytes,1,&first) ? first : NULL;
}

/* Retain an already-charged commitment, never admit new capacity. Use the same
 * conservative two-floor + held + request headroom test as new admission even
 * though the request is already in held. A receipt is single-use and identity-
 * bound; no elapsed time, address-only match or guest decommit grants reuse. */
static int __attribute__((noinline)) md_churn_reuse_zero(uintptr_t owner, uint64_t lease,
    uint64_t generation, uintptr_t base, uint64_t bytes, uint64_t available, uint64_t floor)
{
    struct md_churn_view *v = md_churn_retained_zero(owner,lease,generation,base,bytes);
    uint64_t held = MD_CHURN_GET(held);
    if (!v || held > MD_CHURN_CAP || bytes > held) return 0;
    if (!floor || floor > UINT64_MAX / 2 || held > UINT64_MAX - bytes ||
        held + bytes > UINT64_MAX - 2 * floor || available < 2 * floor + held + bytes) {
        MD_CHURN_ADD(pressure_denied,1); MD_CHURN_ADD(retained_pressure_denied,1); return 0;
    }
    return 1;
}

/* Commit-side native replacement is required as well: compatibility decommit
 * keeps RW access, so an old zero receipt cannot prove payload stayed zero.
 * Consume only after a new successful anonymous-zero mapping under the same
 * VM lock. No failed mapper or mere budget check earns success accounting. */
static inline int md_churn_zero_reused(uintptr_t owner, uint64_t lease, uint64_t generation,
                                       uintptr_t base, uint64_t bytes)
{
    unsigned i, p, records;
    if (bytes < MD_CHURN_MIN || bytes > MD_CHURN_MAX ||
        !(records = md_churn_coverage(owner,lease,generation,base,bytes,1,NULL))) return 0;
    /* Successful fresh replacement and unchanged VM lifetime lock precede
     * consumption. Clear exactly these live pages across every covered row. */
    for (i = 0; i < MD_CHURN_VIEWS; ++i) {
        struct md_churn_view *v = &md_churn_views[i];
        if (!v->bytes || !v->charged || v->owner != owner || v->lease != lease || v->generation != generation ||
            base >= v->base + v->bytes || v->base >= base + bytes) continue;
        uintptr_t lo = base > v->base ? base : v->base;
        uintptr_t hi = base + bytes < v->base + v->bytes ? base + bytes : v->base + v->bytes;
        for (p = (unsigned)((lo - v->base) / MD_CHURN_PAGE); p < (hi - v->base) / MD_CHURN_PAGE; ++p)
            v->zero_ready[p / 64] &= ~(UINT64_C(1) << (p % 64));
    }
    MD_CHURN_ADD(retained_reuses,1); MD_CHURN_ADD(retained_bytes,bytes);
    if (records > 1) { MD_CHURN_ADD(retained_union_reuses,1); MD_CHURN_ADD(retained_union_bytes,bytes); }
    return 1;
}

/* Avoid adding the old payload-reading zero probe to a bypassed commit or
 * decommit. It is zero by the unchanged anonymous-map producer, like a fresh
 * file hole; this function never reads or changes guest bytes. */
static int md_churn_charged_range(uintptr_t base, uint64_t bytes, uint64_t generation)
{
    uintptr_t lo = base & ~(uintptr_t)(MD_CHURN_PAGE - 1), end;
    if (!bytes || base > UINTPTR_MAX - bytes) return 0;
    end = base + bytes;
    if (end > UINTPTR_MAX - (MD_CHURN_PAGE - 1)) return 0;
    end = (end + MD_CHURN_PAGE - 1) & ~(uintptr_t)(MD_CHURN_PAGE - 1);
    return !!md_churn_coverage(0,0,generation,lo,end-lo,0,NULL);
}

#endif
