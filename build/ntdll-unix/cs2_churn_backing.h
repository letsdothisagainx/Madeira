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
#include "private_commit_protocol.h"
#ifdef __APPLE__
#define MD_PRIVATE_OPTIONAL __attribute__((weak_import))
#else
#define MD_PRIVATE_OPTIONAL __attribute__((weak))
#endif
extern int madeira_private_commit_acquire(struct md_private_commit_range *,unsigned,uint64_t) MD_PRIVATE_OPTIONAL;
extern void madeira_private_commit_finish(const struct md_private_commit_range *,unsigned,int) MD_PRIVATE_OPTIONAL;
extern void madeira_private_commit_retire(uint64_t,uintptr_t,uint64_t,uint64_t,uintptr_t,uint64_t) MD_PRIVATE_OPTIONAL;
extern uint64_t madeira_private_commit_reserved(void) MD_PRIVATE_OPTIONAL;
extern uint64_t madeira_private_commit_unmaterialized(void) MD_PRIVATE_OPTIONAL;
extern void madeira_private_commit_materialized(uint64_t,uintptr_t,uint64_t,uint64_t,uintptr_t,uint64_t) MD_PRIVATE_OPTIONAL;
extern void madeira_private_commit_rearm(uint64_t,uintptr_t,uint64_t,uint64_t,uintptr_t,uint64_t) MD_PRIVATE_OPTIONAL;
extern void madeira_private_commit_native_removed(uintptr_t,uint64_t) MD_PRIVATE_OPTIONAL;
static int md_churn_private_receipts(void) {return madeira_private_commit_acquire && madeira_private_commit_finish && madeira_private_commit_retire && madeira_private_commit_native_removed && madeira_private_commit_reserved && madeira_private_commit_unmaterialized && madeira_private_commit_materialized && madeira_private_commit_rearm;}

#define MD_CHURN_CLASSES 64
#define MD_CHURN_VIEWS 512
#define MD_CHURN_PAGE 16384u
#define MD_CHURN_MIN (256u << 10)
#define MD_CHURN_MAX (4u << 20)
#define MD_CHURN_CAP (UINT64_C(32) << 20)
#define MD_CHURN_GENERAL_CAP (UINT64_C(8) << 20)
#define MD_CHURN_STREAM_CAP (UINT64_C(24) << 20)
#define MD_CHURN_STREAM_VIEW_CAP (UINT64_C(4) << 20)
#define MD_CHURN_STREAM_BAND (UINT64_C(64) << 20)
#define MD_CHURN_STREAM_SLICE (UINT64_C(1) << 20)
#define MD_CHURN_BULK_MIN (UINT64_C(8) << 20)
#define MD_CHURN_BULK_VIEW_CAP (UINT64_C(12) << 20)
#define MD_CHURN_ADAPTIVE_CAP (UINT64_C(256) << 20)
#define MD_CHURN_ADAPTIVE_MIN (UINT64_C(1) << 20)
#define MD_CHURN_ADAPTIVE_BULK_MIN (UINT64_C(64) << 20)
#define MD_CHURN_ADAPTIVE_PREFIX (UINT64_C(2) << 20)
#define MD_CHURN_ORDINARY_CAP (UINT64_C(128) << 20)
#define MD_CHURN_RESERVATION_CAP (UINT64_C(24) << 20)
#define MD_CHURN_LARGE_CAP (UINT64_C(128) << 20)
#define MD_CHURN_REQUEST_CAP (UINT64_C(32) << 20)
#define MD_CHURN_LARGE_VIEW (UINT64_C(512) << 20)
#define MD_CHURN_LARGE_MIN (UINT64_C(8) << 20)
/* Receipted producer. Avoid faulting in a full lane of speculative
 * allocations. Four provisional large views + two complete growing bodies
 * fit simultaneously. The historical caps remain upper bounds. */
#define MD_CHURN_SEED (UINT64_C(4) << 20)
#define MD_CHURN_PROBATION (4 * MD_CHURN_SEED)
#define MD_CHURN_SMALL_HISTORY 8u
#define MD_CHURN_WORKING_LIMIT (MD_CHURN_PROBATION + MD_CHURN_REQUEST_CAP)
#define MD_CHURN_GROWING_LIMIT (MD_CHURN_PROBATION + 2 * MD_CHURN_REQUEST_CAP)
#define MD_CHURN_LARGE_INTERVALS 8
#define MD_CHURN_LARGE_RECORDS 40
#define MD_CHURN_YOUNG_NS UINT64_C(3000000000)

struct md_churn_class {
    uintptr_t owner;
    uint64_t lease, bytes, allocations, young;
};
struct md_churn_view {
    uintptr_t base;
    uint64_t bytes, generation, born, pages[4];
    uintptr_t owner;
    uint64_t lease, zero_ready[4], private_token;
    unsigned class_index, charged, learned, direct, streaming, bulk, adaptive, prepared, growing, backfill;
    uint64_t band;
};
static struct md_churn_class md_churn_classes[MD_CHURN_CLASSES];
static struct md_churn_view md_churn_views[MD_CHURN_VIEWS];
struct md_churn_counters {
    uint64_t tracked, hot, bypasses, bytes, held, peak, cap_denied,
             pressure_denied, tracking_denied, retired, query_ns, queries, budget_unavailable,
             active, learning_evicted, decisions, eligible, excluded, subcommits, owner, lease, decision_ns,
             zero_replacements, zero_bytes, retained_reuses, retained_bytes, retained_pressure_denied, retained_map_failures, retained_union_reuses, retained_union_bytes,
             general_held, stream_held, general_denied, stream_denied, view_denied, band_denied,
             direct_aborted, stream_bypasses, stream_bytes, distribution_clips, admission_map_failures,
             interior_plans, interior_selected, interior_grants, interior_bytes, interior_reuses,
             adaptive_held, adaptive_peak, adaptive_grants, adaptive_bytes, adaptive_pressure_denied,
             adaptive_cap_denied, adaptive_map_failures, adaptive_small, adaptive_prefix,
             ordinary_held, reservation_held, reservation_plans, reservation_selected,
             reservation_maps, reservation_bytes, reservation_full, reservation_partial,
             reservation_reuses, reservation_reuse_bytes, reservation_view_denied,
             reservation_lane_denied, reservation_physical_denied,
             growing_candidates, growing_full, growing_bytes,
             backfill_small_held, backfill_bulk_held, backfill_small_bytes, backfill_bulk_bytes,
             sparse_maps, sparse_retired_bytes, sparse_failures, sparse_restores, sparse_restored_bytes,
             private_attempts, private_denied, private_grants, private_map_failures;
};
static struct md_churn_counters md_churn_stats;
#define MD_CHURN_ADD(field,n) __atomic_add_fetch(&md_churn_stats.field,(uint64_t)(n),__ATOMIC_RELAXED)
#define MD_CHURN_GET(field) __atomic_load_n(&md_churn_stats.field,__ATOMIC_RELAXED)

/* Internal native receipts own copied metadata. All callers hold virtual_mutex.
 * Re-arm before an operation can remove an anonymous page's physical charge;
 * failed operations deliberately leave the conservative future reservation.
 * Full identity is copied from the authoritative live row, never an address
 * sample or a retired guest structure. Partial guest pages reserve a whole
 * affected host page. Native retirement remains the only logical-cap refund. */
static void __attribute__((noinline)) md_churn_private_rearm_range(uintptr_t base,uint64_t bytes,uint64_t generation)
{
    if(!md_churn_private_receipts() || !bytes || base>UINTPTR_MAX-bytes)return;
    for(unsigned i=0;i<MD_CHURN_VIEWS;i++) {
        const struct md_churn_view *v=&md_churn_views[i];
        if(!v->charged || !v->private_token || (generation && v->generation!=generation) ||
           base>=v->base+v->bytes || v->base>=base+bytes)continue;
        uintptr_t lo=base>v->base?base:v->base,hi=base+bytes<v->base+v->bytes?base+bytes:v->base+v->bytes;
        lo&=~(uintptr_t)(MD_CHURN_PAGE-1);
        hi=(hi+MD_CHURN_PAGE-1)&~(uintptr_t)(MD_CHURN_PAGE-1);
        madeira_private_commit_rearm(v->private_token,v->owner,v->lease,v->generation,lo,hi-lo);
    }
}
/* ONLY immediately after a successful fresh anonymous zero replacement of a
 * completely covered eligible writable data range. One volatile zero per host
 * page materializes its charge without scanning/clearing payload. The entire
 * prospective group stays reserved until every write has completed. XNU keeps
 * internal anonymous pages charged through compression; protection/reset and
 * decommit re-arm before they can remove that charge. Never used for live
 * contents, file-backed pages, aliases, JIT or other executable allocations. */
static void __attribute__((noinline)) md_churn_materialize_fresh(uintptr_t owner,uint64_t lease,
    uint64_t generation,uintptr_t base,uint64_t bytes)
{
    if(!md_churn_private_receipts())return;
    for(uint64_t at=0;at<bytes;at+=MD_CHURN_PAGE)*(volatile unsigned char *)(base+at)=0;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    for(unsigned i=0;i<MD_CHURN_VIEWS;i++) {
        const struct md_churn_view *v=&md_churn_views[i];
        if(!v->charged || !v->private_token || v->owner!=owner || v->lease!=lease || v->generation!=generation ||
           base>=v->base+v->bytes || v->base>=base+bytes)continue;
        uintptr_t lo=base>v->base?base:v->base,hi=base+bytes<v->base+v->bytes?base+bytes:v->base+v->bytes;
        madeira_private_commit_materialized(v->private_token,owner,lease,generation,lo,hi-lo);
    }
}

/* A new reservation can draw a small initial allocation. Prior small
 * subcommits interleaved with bulk growth help distinguish
 * an active allocator from a sequential run of startup-sized blocks. No
 * payload, clock, address band or sampled operation participates. This is
 * priority only, never evidence of freshness, ownership or a right to reuse.
 * A collision loses history. Even the same VA in a new lifetime starts cold.
 * All accesses happen under virtual_mutex after fresh-span validation. */
struct md_churn_growth {
    uintptr_t owner, base;
    uint64_t lease, generation, size;
    uint64_t demand;
    unsigned small, bulk;
};
static struct md_churn_growth md_churn_history[64];

/* The old mixed-history test alone promoted the first two startup views
 * into both 32 MiB tranches before later reservations even existed. Release
 * one tranche with three competing views and both with four. A single
 * allocator that has turned over a whole view of fresh requests can still
 * earn the first tranche on its own. This is only a demand heuristic.
 * Count the caller even without a seed. Deduplicate fragmented receipts
 * and rely only on live, identically owned pages for its competitors.
 * Never infer retirement, free bytes or permission from this history. */
static unsigned __attribute__((noinline)) md_churn_growth_ready(const struct md_churn_growth *h)
{
    uint64_t peers[3];
    unsigned n=0;
    for (unsigned i=0; i<MD_CHURN_VIEWS; ++i) {
        const struct md_churn_view *v=&md_churn_views[i];
        if (!v->charged || v->adaptive!=2 || !v->private_token ||
            v->owner!=h->owner || v->lease!=h->lease || !v->generation ||
            v->generation==h->generation) continue;
        unsigned j=0;
        while (j<n && peers[j]!=v->generation) ++j;
        if (j==n) {
            peers[n++]=v->generation;
            if (n==3) return 2;
        }
    }
    return n>=2 || h->demand>=h->size;
}

static int __attribute__((noinline)) md_churn_growth_hint(uintptr_t owner, uint64_t lease,
    uint64_t generation, uintptr_t base, uint64_t size, uint64_t bytes)
{
    static const volatile char policy[]="cs2-growing-reservation-v1";
    (void)policy[0];
    if (!owner || !lease || !generation || size < MD_CHURN_LARGE_VIEW ||
        bytes < MD_CHURN_MIN || bytes >= size || !md_churn_private_receipts()) return 0;
    struct md_churn_growth *h = &md_churn_history[generation % 64];
    if (h->generation != generation || h->owner != owner || h->lease != lease ||
        h->base != base || h->size != size)
        *h = (struct md_churn_growth){owner,base,lease,generation,size,0,0,0};
    int growing = 0;
    if (bytes>=MD_CHURN_LARGE_MIN && bytes<=MD_CHURN_REQUEST_CAP &&
        h->bulk && h->small>=MD_CHURN_SMALL_HISTORY)
        growing = md_churn_growth_ready(h);
    h->demand += bytes < size-h->demand ? bytes : size-h->demand;
    if (bytes <= MD_CHURN_MAX && h->small < MD_CHURN_SMALL_HISTORY) ++h->small;
    if (bytes >= MD_CHURN_LARGE_MIN) h->bulk = 1;
    return growing;
}

/* A mixed allocator can outgrow its staged placement while there is still
 * room in the ordinary working set. Only open this path once the growing
 * lane cannot fit another minimum body. Require sustained mixed demand and
 * competition before spending general capacity. History is a priority hint,
 * never a receipt. New ordinary pages still require both the normal room
 * check and the serialized native reservation against graphics.
 *
 * Split the ordinary growth tranche between a central contiguous interval
 * (one replacement, at most two file gaps), small repeated commits, and
 * ordinary heaps. Neither class can consume the other's share. Live subsets
 * of ordinary_held are updated at the same publication/retirement boundaries.
 * virtual_mutex covers selection through publication, including all rows. */
static uint64_t __attribute__((noinline)) md_churn_backfill_room(uintptr_t owner,
    uint64_t lease, uint64_t generation, uintptr_t base, uint64_t size, uint64_t bytes)
{
    const struct md_churn_growth *h=&md_churn_history[generation % 64];
    uint64_t ordinary=MD_CHURN_GET(ordinary_held), growing=MD_CHURN_GET(reservation_held);
    int bulk=bytes>=MD_CHURN_LARGE_MIN;
    if (!md_churn_private_receipts() || !owner || !lease || !generation ||
        size<MD_CHURN_LARGE_VIEW || bytes<MD_CHURN_MIN || bytes>MD_CHURN_REQUEST_CAP ||
        (!bulk && bytes>MD_CHURN_ADAPTIVE_MIN) || (bytes & (MD_CHURN_PAGE-1)) ||
        growing<=MD_CHURN_GROWING_LIMIT-MD_CHURN_LARGE_MIN || growing>MD_CHURN_GROWING_LIMIT ||
        ordinary>=MD_CHURN_WORKING_LIMIT || h->owner!=owner || h->lease!=lease ||
        h->generation!=generation || h->base!=base || h->size!=size ||
        !h->bulk || h->small<MD_CHURN_SMALL_HISTORY || h->demand<size/4) return 0;
    uint64_t limit=bulk ? MD_CHURN_REQUEST_CAP/2 : MD_CHURN_REQUEST_CAP/4;
    uint64_t used=bulk ? MD_CHURN_GET(backfill_bulk_held) : MD_CHURN_GET(backfill_small_held);
    if (used>=limit) return 0;
    uint64_t room=MD_CHURN_WORKING_LIMIT-ordinary;
    if (room>limit-used) room=limit-used;
    if (room>bytes) room=bytes;
    if (room<(bulk ? MD_CHURN_LARGE_MIN : bytes) || !md_churn_growth_ready(h)) return 0;
    return room;
}

/* Compute live pages, including partially retired rows. There is no second
 * quota ledger to synchronize with sparse decommit or failed replacements. */
static uint64_t __attribute__((noinline)) md_churn_reservation_room(uintptr_t owner,uint64_t lease,uint64_t generation)
{
    uint64_t held=0;
    uint64_t limit=md_churn_private_receipts() ? MD_CHURN_SEED+MD_CHURN_REQUEST_CAP : MD_CHURN_RESERVATION_CAP;
    for(unsigned i=0;i<MD_CHURN_VIEWS;i++) {
        const struct md_churn_view *v=&md_churn_views[i];
        if(!v->charged || v->adaptive!=2 || v->owner!=owner || v->lease!=lease || v->generation!=generation)continue;
        for(unsigned p=0;p<4;p++)held+=(uint64_t)__builtin_popcountll(v->pages[p])*MD_CHURN_PAGE;
        if(held>=limit)return 0;
    }
    return limit-held;
}

static uint64_t __attribute__((noinline)) md_churn_adaptive_room(uintptr_t owner,uint64_t lease,
    uint64_t generation,unsigned kind,uint64_t available,uint64_t floor)
{
    uint64_t held=MD_CHURN_GET(adaptive_held),legacy=MD_CHURN_GET(held),room,cost;
    int secured=md_churn_private_receipts();
    if(!owner || !lease || !generation || (kind!=1 && kind!=2) ||
       held>MD_CHURN_ADAPTIVE_CAP || legacy>MD_CHURN_CAP || !floor ||
       floor>UINT64_MAX/4 || available<(secured?2:4)*floor || legacy>UINT64_MAX-2*floor) {
        if(kind==2)MD_CHURN_ADD(reservation_physical_denied,1);
        return 0;
    }
    if(secured) {
        uint64_t future=madeira_private_commit_unmaterialized();
        cost=2*floor;
        if(future>available-cost) {
            if(kind==2)MD_CHURN_ADD(reservation_physical_denied,1);
            return 0;
        }
        room=available-cost-future;
    } else {
        cost=2*floor+legacy;
        if(available<cost || (available-cost)/2<held) {
            if(kind==2)MD_CHURN_ADD(reservation_physical_denied,1);
            return 0;
        }
        room=(available-cost)/2-held;
    }
    if(room>MD_CHURN_ADAPTIVE_CAP-held)room=MD_CHURN_ADAPTIVE_CAP-held;
    if(kind==1) {
        uint64_t ordinary=MD_CHURN_GET(ordinary_held);
        uint64_t limit=secured ? MD_CHURN_WORKING_LIMIT:MD_CHURN_ORDINARY_CAP;
        if(ordinary>=limit)return 0;
        if(room>limit-ordinary)room=limit-ordinary;
    } else {
        uint64_t large=MD_CHURN_GET(reservation_held);
        uint64_t limit=secured ? MD_CHURN_GROWING_LIMIT:MD_CHURN_LARGE_CAP;
        if(large>=limit) {MD_CHURN_ADD(reservation_lane_denied,1);return 0;}
        if(room>limit-large)room=limit-large;
        if(limit-large<MD_CHURN_ADAPTIVE_MIN)MD_CHURN_ADD(reservation_lane_denied,1);
        uint64_t per_view=md_churn_reservation_room(owner,lease,generation);
        if(per_view<MD_CHURN_ADAPTIVE_MIN)MD_CHURN_ADD(reservation_view_denied,1);
        if(room>per_view)room=per_view;
    }
    return room&~(uint64_t)(MD_CHURN_PAGE-1);
}

/* Allow medium heaps (whole or fragmented) to keep using the ordinary
 * working set when speculative small bodies or slices of giant reservations
 * have filled the initial share. Paid reuse is independent of this offer. */
static uint64_t __attribute__((noinline)) md_churn_ordinary_offer(
    uint64_t view_bytes, uint64_t bytes, uint64_t room)
{
    if (!md_churn_private_receipts() ||
        (view_bytes < MD_CHURN_ADAPTIVE_BULK_MIN && (bytes < view_bytes || bytes > MD_CHURN_MAX))) return room;
    uint64_t held=MD_CHURN_GET(ordinary_held);
    if (held>=MD_CHURN_PROBATION) return 0;
    return room < MD_CHURN_PROBATION-held ? room : MD_CHURN_PROBATION-held;
}

/* Admit a growing body in one native operation with a single receipt batch.
 * Do not consume growth capacity piecemeal on speculative partial placements.
 * Both per-generation and global seed limits leave room for later growth. */
static uint64_t __attribute__((noinline)) md_churn_growth_offer(uintptr_t owner,
    uint64_t lease, uint64_t generation, uint64_t bytes, uint64_t room, int growing)
{
    if (!room || !md_churn_private_receipts()) return room;
    uint64_t held=MD_CHURN_GET(reservation_held);
    /* A full placement must not block the seeds needed by its peers.
     * Sum live pages, not original sizes. Partial native retirement refunds
     * exactly the corresponding tranche without a second retirement hook. */
    uint64_t full=0;
    for (unsigned i=0;i<MD_CHURN_VIEWS;i++) {
        const struct md_churn_view *v=&md_churn_views[i];
        if(!v->charged || v->adaptive!=2 || !v->growing)continue;
        for(unsigned p=0;p<4;p++)full+=(uint64_t)__builtin_popcountll(v->pages[p])*MD_CHURN_PAGE;
    }
    if (full>held) return 0;
    uint64_t released=(growing>1 ? 2 : 1)*MD_CHURN_REQUEST_CAP;
    if (growing && bytes>=MD_CHURN_LARGE_MIN && bytes<=MD_CHURN_REQUEST_CAP &&
        room>=bytes && full<=released-bytes) {
        MD_CHURN_ADD(growing_candidates,1);
        return bytes;
    }
    held-=full;
    uint64_t remaining=md_churn_reservation_room(owner,lease,generation);
    if (remaining<=MD_CHURN_REQUEST_CAP || held>=MD_CHURN_PROBATION) return 0;
    remaining-=MD_CHURN_REQUEST_CAP;
    if (remaining>MD_CHURN_PROBATION-held) remaining=MD_CHURN_PROBATION-held;
    return room<remaining ? room : remaining;
}

struct md_churn_large_range {uintptr_t base;uint64_t bytes;};
/* Complete bounded bodies stay anonymous. Partial requests retain a useful
 * prefix and distributed interior coverage in seven strata, plus a contiguous
 * upper range using approximately half the approved bytes. The suffix is
 * disjoint from the prefix/interior strata. No sampled location is an input.
 * At low approved budgets reduce the stratum count, never the minimum range.
 */
static unsigned __attribute__((noinline)) md_churn_large_plan(uintptr_t view_base,uint64_t view_bytes,
    uintptr_t base,uint64_t bytes,uint64_t room,struct md_churn_large_range plan[MD_CHURN_LARGE_INTERVALS])
{
    static const volatile char policy[]="cs2-reservation-fair-suffix-v1";(void)policy[0];
    if(view_bytes<MD_CHURN_LARGE_VIEW || bytes<MD_CHURN_LARGE_MIN || bytes>=view_bytes ||
       view_base>UINTPTR_MAX-view_bytes || base<view_base || bytes>view_bytes ||
       base-view_base>view_bytes-bytes || (base&(MD_CHURN_PAGE-1)) || (bytes&(MD_CHURN_PAGE-1)))return 0;
    if(room>MD_CHURN_REQUEST_CAP)room=MD_CHURN_REQUEST_CAP;
    room&=~(uint64_t)(MD_CHURN_PAGE-1);
    if(room>=bytes) {plan[0]=(struct md_churn_large_range){base,bytes};return 1;}
    if(room<MD_CHURN_ADAPTIVE_MIN)return 0;
    if(room<2*MD_CHURN_ADAPTIVE_MIN) {plan[0]=(struct md_churn_large_range){base,room};return 1;}
    uint64_t suffix=(room/2)&~(uint64_t)(MD_CHURN_PAGE-1),span=bytes-suffix;
    unsigned count=(unsigned)((room-suffix)/MD_CHURN_ADAPTIVE_MIN);
    if(count>MD_CHURN_LARGE_INTERVALS-1)count=MD_CHURN_LARGE_INTERVALS-1;
    uint64_t width=((room-suffix)/count)&~(uint64_t)(MD_CHURN_PAGE-1);
    if(width<MD_CHURN_ADAPTIVE_MIN || width>span/count)return 0;
    for(unsigned i=0;i<count;i++) {
        uint64_t start=(span/count)*i+((span%count)*i)/count;
        uint64_t end=(span/count)*(i+1)+((span%count)*(i+1))/count;
        uint64_t offset=i ? (start+(end-start-width)/2)&~(uint64_t)(MD_CHURN_PAGE-1):0;
        if(offset>span-width || (i && offset<plan[i-1].base-base+plan[i-1].bytes))return 0;
        plan[i]=(struct md_churn_large_range){base+offset,width};
    }
    plan[count]=(struct md_churn_large_range){base+span,suffix};
    return count+1;
}

/* A separate headroom-dependent tier, never extra credit in the old 32-MiB
 * allowance. Small complete fresh ranges avoid a pager for their entire body;
 * ordinary whole-view large ranges keep file backing except for a bounded
 * frontier; large reservation subcommits use the separate bounded lane above.
 * No sampled address, instruction, generation, time or payload selects bytes.
 * The 1-MiB minimum limits ordinary whole-range record growth. Partial native
 * releases retain their exact bitmap/charge; the fixed 512-entry table still
 * fails closed if fragmented surviving lifetimes exhaust its storage. */
static uint64_t __attribute__((noinline)) md_churn_adaptive_size(uint64_t bytes)
{
    static const volatile char policy[]="cs2-headroom-private-v1";
    (void)policy[0];
    if(bytes&(MD_CHURN_PAGE-1))return 0;
    if(bytes>=(md_churn_private_receipts()?MD_CHURN_MIN:MD_CHURN_ADAPTIVE_MIN) && bytes<=MD_CHURN_MAX)return bytes;
    return bytes>=MD_CHURN_ADAPTIVE_BULK_MIN ? MD_CHURN_ADAPTIVE_PREFIX:0;
}

/* The bridge reserves new CPU growth while sharing graphics serialization.
 * Future debt remains reserved until fresh pages are materialized, then only a
 * new native measurement may transfer it into XNU's physical charge. A logical
 * lifetime remains capped/identity-bound throughout, including decommit and
 * already-paid recommit. Missing bridge keeps the legacy conservative policy.
 * No waiting or graphics reclamation occurs under virtual_mutex. */
static int __attribute__((noinline)) md_churn_adaptive_can_admit(
    const struct md_churn_view *v,uint64_t available,uint64_t floor)
{
    if(!v || !v->direct || v->charged || v->bytes<(md_churn_private_receipts()?MD_CHURN_MIN:MD_CHURN_ADAPTIVE_MIN) || v->bytes>MD_CHURN_MAX)return 0;
    if(v->bytes>md_churn_adaptive_room(v->owner,v->lease,v->generation,v->adaptive,available,floor)) {
        MD_CHURN_ADD(adaptive_pressure_denied,1);return 0;
    }
    return 1;
}

static int md_churn_hot(const struct md_churn_view *v)
{
    if (v->direct) return 1;
    const struct md_churn_class *c = &md_churn_classes[v->class_index];
    return c->young >= 8 && c->young >= (c->allocations + 1) / 2;
}

/* Direct means fresh, not demonstrated hotness. Protect the shared allowance
 * from first-come startup subcommits. Large growing reservations get disjoint
 * 64-MiB regions, at most 1 MiB per region and 4 MiB per view lifetime. The
 * initial region and other direct allocations share 8 MiB; interior streams
 * share 24 MiB. Proven whole-allocation turnover keeps its existing policy,
 * and competes within the SAME aggregate 32 MiB. No time or sampled address
 * identifies a stream, and no live mapping is changed by selection.
 * All readers/mutators hold virtual_mutex. Census counters are atomic copies.
 */
static uint64_t md_churn_room_limit(uintptr_t owner, uint64_t lease, uint64_t generation,
                             int streaming, uint64_t band, int bulk, unsigned *denied)
{
    uint64_t held=MD_CHURN_GET(held), lane, room, view=0, region=0;
    uint64_t view_cap=bulk ? MD_CHURN_BULK_VIEW_CAP : MD_CHURN_STREAM_VIEW_CAP;
    uint64_t band_cap=bulk ? MD_CHURN_BULK_VIEW_CAP : MD_CHURN_STREAM_SLICE;
    unsigned i,p;
    if(denied)*denied=0;
    if (held>MD_CHURN_CAP) {if(denied)*denied=16;return 0;}
    room=MD_CHURN_CAP-held;
    lane=streaming ? MD_CHURN_GET(stream_held) : MD_CHURN_GET(general_held);
    uint64_t cap=streaming ? MD_CHURN_STREAM_CAP : MD_CHURN_GENERAL_CAP;
    if (lane>cap) {if(denied)*denied=16;return 0;}
    if(denied && room<MD_CHURN_MIN)*denied|=1;
    if(denied && cap-lane<MD_CHURN_MIN)*denied|=2;
    if (room>cap-lane) room=cap-lane;
    if (!streaming) return room;
    for (i=0;i<MD_CHURN_VIEWS;i++) {
        const struct md_churn_view *v=&md_churn_views[i];
        if (!v->bytes || !v->charged || !v->streaming || v->owner!=owner ||
            v->lease!=lease || v->generation!=generation) continue;
        uint64_t live=0;
        for(p=0;p<4;p++) live+=(uint64_t)__builtin_popcountll(v->pages[p])*MD_CHURN_PAGE;
        if (live>view_cap-view) return 0;
        view+=live;
        if(v->band==band) {
            if(live>band_cap-region) return 0;
            region+=live;
        }
    }
    if(denied && view_cap-view<MD_CHURN_MIN)*denied|=4;
    if(denied && band_cap-region<MD_CHURN_MIN)*denied|=8;
    if(room>view_cap-view) room=view_cap-view;
    if(room>band_cap-region) room=band_cap-region;
    return room;
}

static uint64_t md_churn_room(uintptr_t owner,uint64_t lease,uint64_t generation,
    int streaming,uint64_t band,unsigned *denied)
{return md_churn_room_limit(owner,lease,generation,streaming,band,0,denied);}

/* Large fresh requests may borrow otherwise stranded streaming capacity.
 * Loans start only in the second half of a reservation: earlier bulk commits
 * keep the small/direct limits instead of exhausting the later-growth loan.
 * Two equal windows are centered in the two halves of the ACTUAL fresh
 * request. No region-query boundary, instruction, address or time is an input.
 * At most 8 MiB/request, 4 MiB/window, 12 MiB/view and 24 MiB streaming overall.
 * Small direct requests keep the original 4-MiB/view and 1-MiB/band limits.
 * Geometry does not depend on free credit: a recommit can find its old receipt
 * even at a full cap. Admission/physical checks remain separate per window.
 */
struct md_churn_interior {uintptr_t base;uint64_t bytes,band;};
static unsigned __attribute__((noinline)) md_churn_interior_plan(uintptr_t view_base,uint64_t view_bytes,
    uintptr_t base,uint64_t bytes,struct md_churn_interior plan[2])
{
    static const volatile char policy[]="cs2-interior-borrow-v1";
    (void)policy[0];
    if(view_bytes<2*MD_CHURN_STREAM_BAND || bytes<MD_CHURN_BULK_MIN ||
       view_base>UINTPTR_MAX-view_bytes || base<view_base || bytes>view_bytes ||
       base-view_base>view_bytes-bytes || base-view_base<MD_CHURN_STREAM_BAND ||
       base-view_base<view_bytes/2 ||
       (base&(MD_CHURN_PAGE-1)) || (bytes&(MD_CHURN_PAGE-1)))return 0;
    uint64_t half=(bytes/2)&~(uint64_t)(MD_CHURN_PAGE-1);
    uint64_t window=(bytes/8)&~(uint64_t)(MD_CHURN_PAGE-1);
    if(window>MD_CHURN_MAX)window=MD_CHURN_MAX;
    if(window<MD_CHURN_MIN)return 0;
    for(unsigned i=0;i<2;i++) {
        uint64_t offset=(half-window)/2;
        offset&=~(uint64_t)(MD_CHURN_PAGE-1);
        offset+=i*half;
        plan[i].base=base+offset;plan[i].bytes=window;
        uint64_t relative=plan[i].base-view_base;
        plan[i].band=relative/MD_CHURN_STREAM_BAND;
        if(window>MD_CHURN_STREAM_BAND-relative%MD_CHURN_STREAM_BAND)return 0;
    }
    MD_CHURN_ADD(interior_plans,1);MD_CHURN_ADD(interior_selected,2*window);
    return 2;
}

static size_t __attribute__((noinline)) md_churn_select(uintptr_t owner,uint64_t lease,uint64_t generation,
    uintptr_t view_base,uint64_t view_bytes,uintptr_t base,uint64_t bytes,int direct,
    unsigned *streaming,uint64_t *band)
{
    static const volatile char policy[]="cs2-reservation-fair-v1";
    uint64_t selected=bytes<MD_CHURN_MAX ? bytes : MD_CHURN_MAX,offset,room;
    unsigned denied=0;
    (void)policy[0];*streaming=0;*band=0;
    if(!owner || !lease || !generation || !bytes || view_base>UINTPTR_MAX-view_bytes ||
       base<view_base || bytes>view_bytes || base-view_base>view_bytes-bytes ||
       (base&(MD_CHURN_PAGE-1)) || (bytes&(MD_CHURN_PAGE-1))) return 0;
    if(!direct) return selected; /* Existing learned whole-view route. */
    offset=base-view_base;
    if(view_bytes>=2*MD_CHURN_STREAM_BAND && offset>=MD_CHURN_STREAM_BAND) {
        *streaming=1;*band=offset/MD_CHURN_STREAM_BAND;
        uint64_t tail=MD_CHURN_STREAM_BAND-offset%MD_CHURN_STREAM_BAND;
        if(selected>tail)selected=tail;
        if(selected>MD_CHURN_STREAM_SLICE)selected=MD_CHURN_STREAM_SLICE;
    }
    room=md_churn_room(owner,lease,generation,*streaming,*band,&denied);
    if(selected>room) selected=room&~(uint64_t)(MD_CHURN_PAGE-1);
    if(selected<MD_CHURN_MIN) {
        if(denied&1)MD_CHURN_ADD(cap_denied,1);
        if(denied&2) {if(*streaming)MD_CHURN_ADD(stream_denied,1);else MD_CHURN_ADD(general_denied,1);}
        if(denied&4)MD_CHURN_ADD(view_denied,1);
        if(denied&8)MD_CHURN_ADD(band_denied,1);
        return 0;
    }
    if(selected<(bytes<MD_CHURN_MAX ? bytes : MD_CHURN_MAX)) MD_CHURN_ADD(distribution_clips,1);
    return selected;
}

/* Direct rejections own neither commitment nor lifetime-learning evidence.
 * Never let them occupy rows or poison a later same-address fresh decision.
 * Charged rows, whole-view learning and retired native ownership stay intact. */
static void __attribute__((noinline)) md_churn_abort_direct(struct md_churn_view *v)
{
    if(!v || !v->bytes || !v->direct || v->charged) return;
    memset(v,0,sizeof(*v));
    __atomic_sub_fetch(&md_churn_stats.active,1,__ATOMIC_RELAXED);
    MD_CHURN_ADD(direct_aborted,1);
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
        if (!v->charged && !v->prepared && (evict == MD_CHURN_VIEWS || v->born < md_churn_views[evict].born)) evict = i;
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
    if(v->adaptive) {
        uint64_t held=MD_CHURN_GET(adaptive_held);
        if(held>MD_CHURN_ADAPTIVE_CAP || v->bytes>MD_CHURN_ADAPTIVE_CAP-held) {
            MD_CHURN_ADD(adaptive_cap_denied,1);return 0;
        }
        return 1;
    }
    MD_CHURN_ADD(hot,1);
    if (v->bytes > MD_CHURN_CAP - MD_CHURN_GET(held)) { MD_CHURN_ADD(cap_denied,1); return 0; }
    return 1;
}

/* available/floor are fresh native measurements after outstanding graphics
 * credits. Secured producers retain TWO safety floors plus still-prospective
 * CPU debt and the new request. Materialized pages are already charged by XNU;
 * legacy producers retain the older double-charge policy without this bridge. */
static int md_churn_can_admit(const struct md_churn_view *v, uint64_t available, uint64_t floor)
{
    uint64_t held = MD_CHURN_GET(held), adaptive=MD_CHURN_GET(adaptive_held), next;
    if(v && v->adaptive)return md_churn_adaptive_can_admit(v,available,floor);
    if (!v || v->charged || held>MD_CHURN_CAP || !md_churn_hot(v) || v->bytes > MD_CHURN_CAP - held) return 0;
    if(v->direct && md_churn_room_limit(v->owner,v->lease,v->generation,v->streaming,v->band,v->bulk,NULL)<v->bytes) return 0;
    next = held + v->bytes;
    uint64_t future=md_churn_private_receipts()?madeira_private_commit_unmaterialized():0;
    if (!floor || floor > UINT64_MAX / 2 || adaptive>MD_CHURN_ADAPTIVE_CAP ||
        (md_churn_private_receipts() ?
            (available<2*floor || future>available-2*floor || v->bytes>available-2*floor-future) :
            (next > UINT64_MAX-2*floor || adaptive>(UINT64_MAX-2*floor-next)/2 || available<2*floor+next+2*adaptive))) {
        MD_CHURN_ADD(pressure_denied,1); return 0;
    }
    return 1;
}
/* Only after a complete bounded group check and successful native zero map,
 * with virtual_mutex held continuously. This publication has no failure path. */
static void md_churn_publish_admission(struct md_churn_view *v)
{
    v->prepared=0;
    if(v->adaptive) {
        v->charged=v->learned=1;
        uint64_t adaptive=MD_CHURN_ADD(adaptive_held,v->bytes);
        MD_CHURN_ADD(adaptive_bytes,v->bytes);MD_CHURN_ADD(adaptive_grants,1);
        if(v->adaptive==2)MD_CHURN_ADD(reservation_held,v->bytes);
        else {
            MD_CHURN_ADD(ordinary_held,v->bytes);
            if (v->backfill && v->bulk) {
                MD_CHURN_ADD(backfill_bulk_held,v->bytes);
                MD_CHURN_ADD(backfill_bulk_bytes,v->bytes);
            } else if (v->backfill) {
                MD_CHURN_ADD(backfill_small_held,v->bytes);
                MD_CHURN_ADD(backfill_small_bytes,v->bytes);
            } else if(v->bulk)MD_CHURN_ADD(adaptive_prefix,1);
            else MD_CHURN_ADD(adaptive_small,1);
        }
        if(adaptive>MD_CHURN_GET(adaptive_peak))__atomic_store_n(&md_churn_stats.adaptive_peak,adaptive,__ATOMIC_RELAXED);
        return;
    }
    uint64_t next=MD_CHURN_GET(held)+v->bytes;
    v->charged = 1;
    v->learned = 1;
    MD_CHURN_ADD(held,v->bytes); MD_CHURN_ADD(bytes,v->bytes); MD_CHURN_ADD(bypasses,1);
    if(v->direct) {
        if(v->streaming) { MD_CHURN_ADD(stream_held,v->bytes);MD_CHURN_ADD(stream_bypasses,1);MD_CHURN_ADD(stream_bytes,v->bytes); }
        else MD_CHURN_ADD(general_held,v->bytes);
        if(v->bulk) {MD_CHURN_ADD(interior_grants,1);MD_CHURN_ADD(interior_bytes,v->bytes);}
    }
    if (next > MD_CHURN_GET(peak)) __atomic_store_n(&md_churn_stats.peak,next,__ATOMIC_RELAXED);
    return;
}

static int __attribute__((unused)) md_churn_admit(struct md_churn_view *v,uint64_t available,uint64_t floor)
{
    if(!md_churn_can_admit(v,available,floor))return 0;
    md_churn_publish_admission(v);return 1;
}

/* A successful native unmap/PROT_NONE replacement, not guest decommit, is
 * the receipt. Partial releases clear only whole host pages actually removed.
 * Failed native operations and process quarantine never call this function.
 */
static void md_churn_removed(uintptr_t base, uint64_t bytes, uint64_t now, int charged_only)
{
    unsigned i, p;
    if (!bytes || base > UINTPTR_MAX - bytes) return;
    if(madeira_private_commit_native_removed)madeira_private_commit_native_removed(base,bytes);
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
        if (v->charged && removed) {

            if(v->adaptive) {
                __atomic_sub_fetch(&md_churn_stats.adaptive_held,removed,__ATOMIC_RELAXED);
                if(v->adaptive==2)__atomic_sub_fetch(&md_churn_stats.reservation_held,removed,__ATOMIC_RELAXED);
                else {
                    __atomic_sub_fetch(&md_churn_stats.ordinary_held,removed,__ATOMIC_RELAXED);
                    if (v->backfill) {
                        uint64_t *subset=v->bulk ? &md_churn_stats.backfill_bulk_held : &md_churn_stats.backfill_small_held;
                        __atomic_sub_fetch(subset,removed,__ATOMIC_RELAXED);
                    }
                }
            }
            else __atomic_sub_fetch(&md_churn_stats.held,removed,__ATOMIC_RELAXED);
            if(v->direct && !v->adaptive) {
                if(v->streaming) __atomic_sub_fetch(&md_churn_stats.stream_held,removed,__ATOMIC_RELAXED);
                else __atomic_sub_fetch(&md_churn_stats.general_held,removed,__ATOMIC_RELAXED);
            }
        }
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
    if (MD_CHURN_GET(held) || MD_CHURN_GET(adaptive_held)) md_churn_removed(base,bytes,now,1);
}

/* Guest decommit is not a release. Invalidate any earlier zero receipt before
 * attempting its native operation; failed/partial/alias paths cannot inherit it.
 * Only complete host pages from a successful fresh anonymous replacement may
 * subsequently become ready. All callers hold virtual_mutex. */
static inline void md_churn_zero_invalidate(uintptr_t base, uint64_t bytes, uint64_t generation)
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

/* MEM_RESET may drop the charge on either edge. A guest MEM_DECOMMIT
 * instead clears its partial pages in place and rearms the interior only. */
static inline void md_churn_zero_begin(uintptr_t base, uint64_t bytes, uint64_t generation)
{
    md_churn_zero_invalidate(base,bytes,generation);
    md_churn_private_rearm_range(base,bytes,generation);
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
    uint64_t seen[MD_CHURN_LARGE_CAP / MD_CHURN_PAGE / 64] = {0}, covered = 0;
    struct md_churn_view *initial = NULL;
    unsigned i, records = 0;
    (void)policy[0];
    if (first) *first = NULL;
    if (!generation || !bytes || bytes > MD_CHURN_LARGE_CAP || base > UINTPTR_MAX - bytes ||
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
            if(ready==2 && v->adaptive!=2 && !v->backfill)return 0;
            if(ready==3 && v->adaptive!=1)return 0;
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

/* Large-range reuse covers reservation rows, including ordinary backfill. It
 * never widens an old whole-view/legacy receipt based on an address alone. */
static struct md_churn_view *md_churn_reservation_zero(uintptr_t owner,uint64_t lease,
    uint64_t generation,uintptr_t base,uint64_t bytes)
{
    struct md_churn_view *v=NULL;
    /* A larger fresh request may include a single retained fragment. Keep
     * its original minimum and require full, ready, reservation coverage. */
    if(!owner || !lease || !generation || bytes<MD_CHURN_MIN || bytes>MD_CHURN_LARGE_CAP)return NULL;
    if(!md_churn_coverage(owner,lease,generation,base,bytes,2,&v))return NULL;
    return bytes>=MD_CHURN_ADAPTIVE_MIN || v->backfill ? v:NULL;
}

static struct md_churn_view *md_churn_ordinary_zero(uintptr_t owner,uint64_t lease,
    uint64_t generation,uintptr_t base,uint64_t bytes)
{
    struct md_churn_view *v=NULL;
    if(!md_churn_private_receipts() || !owner || !lease || !generation || bytes>MD_CHURN_ADAPTIVE_BULK_MIN)return NULL;
    return md_churn_coverage(owner,lease,generation,base,bytes,3,&v)?v:NULL;
}

/* Collect existing ready coverage independently of free quota. This preserves
 * a partial distributed grant through full-range decommit/recommit at a full
 * cap. Metadata only; each native replacement still rechecks complete coverage.
 * A fragmented/ambiguous plan fails closed before touching native storage. */
static unsigned __attribute__((noinline)) md_churn_large_ready_plan(uintptr_t owner,uint64_t lease,
    uint64_t generation,uintptr_t base,uint64_t bytes,struct md_churn_large_range plan[MD_CHURN_LARGE_INTERVALS])
{
    unsigned count=0;
    if(!owner || !lease || !generation || !bytes || base>UINTPTR_MAX-bytes ||
       (base&(MD_CHURN_PAGE-1)) || (bytes&(MD_CHURN_PAGE-1)))return 0;
    for(unsigned i=0;i<MD_CHURN_VIEWS;i++) {
        const struct md_churn_view *v=&md_churn_views[i];
        if(!v->charged || (v->adaptive!=2 && !v->backfill) || v->owner!=owner || v->lease!=lease || v->generation!=generation)continue;
        if(v->bytes>MD_CHURN_MAX || v->base>UINTPTR_MAX-v->bytes)return 0;
        if(base>=v->base+v->bytes || v->base>=base+bytes)continue;
        unsigned first=(unsigned)(((base>v->base?base:v->base)-v->base)/MD_CHURN_PAGE);
        unsigned last=(unsigned)(((base+bytes<v->base+v->bytes?base+bytes:v->base+v->bytes)-v->base)/MD_CHURN_PAGE);
        for(unsigned p=first;p<last;) {
            uint64_t bit=UINT64_C(1)<<(p%64);
            if(!(v->pages[p/64]&v->zero_ready[p/64]&bit)){p++;continue;}
            unsigned begin=p++;
            while(p<last && (v->pages[p/64]&v->zero_ready[p/64]&(UINT64_C(1)<<(p%64))))p++;
            uintptr_t lo=v->base+(uint64_t)begin*MD_CHURN_PAGE,hi=v->base+(uint64_t)p*MD_CHURN_PAGE;
            unsigned at=0;while(at<count && plan[at].base<lo)at++;
            if(at && plan[at-1].base+plan[at-1].bytes>lo)return 0;
            if(at<count && hi>plan[at].base)return 0;
            if(at && plan[at-1].base+plan[at-1].bytes==lo) {
                plan[at-1].bytes=hi-plan[at-1].base;
                if(at<count && hi==plan[at].base) {
                    plan[at-1].bytes+=plan[at].bytes;
                    for(unsigned j=at;j+1<count;j++)plan[j]=plan[j+1];
                    count--;
                }
            } else if(at<count && hi==plan[at].base) {
                plan[at].bytes+=plan[at].base-lo;plan[at].base=lo;
            } else {
                if(count==MD_CHURN_LARGE_INTERVALS)return 0;
                for(unsigned j=count;j>at;j--)plan[j]=plan[j-1];
                plan[at]=(struct md_churn_large_range){lo,hi-lo};count++;
            }
        }
    }
    return count;
}

static unsigned __attribute__((noinline)) md_churn_medium_ready_plan(uintptr_t owner,uint64_t lease,
    uint64_t generation,uintptr_t base,uint64_t bytes,struct md_churn_large_range plan[MD_CHURN_LARGE_INTERVALS])
{
    unsigned count=0;
    if(!owner || !lease || !generation || !bytes || base>UINTPTR_MAX-bytes ||
       (base&(MD_CHURN_PAGE-1)) || (bytes&(MD_CHURN_PAGE-1)))return 0;
    for(unsigned i=0;i<MD_CHURN_VIEWS;i++) {
        const struct md_churn_view *v=&md_churn_views[i];
        if(!v->charged || v->adaptive!=1 || v->owner!=owner || v->lease!=lease || v->generation!=generation)continue;
        if(v->bytes>MD_CHURN_MAX || v->base>UINTPTR_MAX-v->bytes)return 0;
        if(base>=v->base+v->bytes || v->base>=base+bytes)continue;
        unsigned first=(unsigned)(((base>v->base?base:v->base)-v->base)/MD_CHURN_PAGE);
        unsigned last=(unsigned)(((base+bytes<v->base+v->bytes?base+bytes:v->base+v->bytes)-v->base)/MD_CHURN_PAGE);
        for(unsigned p=first;p<last;) {
            uint64_t bit=UINT64_C(1)<<(p%64);
            if(!(v->pages[p/64]&v->zero_ready[p/64]&bit)){p++;continue;}
            unsigned begin=p++;
            while(p<last && (v->pages[p/64]&v->zero_ready[p/64]&(UINT64_C(1)<<(p%64))))p++;
            uintptr_t lo=v->base+(uint64_t)begin*MD_CHURN_PAGE,hi=v->base+(uint64_t)p*MD_CHURN_PAGE;
            unsigned at=0;while(at<count && plan[at].base<lo)at++;
            if(at && plan[at-1].base+plan[at-1].bytes>lo)return 0;
            if(at<count && hi>plan[at].base)return 0;
            if(at && plan[at-1].base+plan[at-1].bytes==lo) {
                plan[at-1].bytes=hi-plan[at-1].base;
                if(at<count && hi==plan[at].base) {
                    plan[at-1].bytes+=plan[at].bytes;
                    for(unsigned j=at;j+1<count;j++)plan[j]=plan[j+1];
                    count--;
                }
            } else if(at<count && hi==plan[at].base) {
                plan[at].bytes+=plan[at].base-lo;plan[at].base=lo;
            } else {
                if(count==MD_CHURN_LARGE_INTERVALS)return 0;
                for(unsigned j=count;j>at;j--)plan[j]=plan[j-1];
                plan[at]=(struct md_churn_large_range){lo,hi-lo};count++;
            }
        }
    }
    return count;
}

/* New distributed grants can be shorter than the caller's recommit. Keep an
 * already-paid ready prefix before considering NEW quota. The existing full
 * union check still runs first. This bounded 32-byte bitmap validates
 * unique ready coverage; it never makes a hole or foreign row ready. */
static uint64_t md_churn_ready_prefix(uintptr_t owner,uint64_t lease,uint64_t generation,
                                     uintptr_t base,uint64_t bytes)
{
    uint64_t seen[MD_CHURN_MAX/MD_CHURN_PAGE/64]={0};
    unsigned i,p,prefix=0,pages;
    if(!owner || !lease || !generation || bytes<MD_CHURN_MIN || bytes>MD_CHURN_MAX ||
       base>UINTPTR_MAX-bytes || (base&(MD_CHURN_PAGE-1)) || (bytes&(MD_CHURN_PAGE-1)))return 0;
    for(i=0;i<MD_CHURN_VIEWS;i++){
        const struct md_churn_view *v=&md_churn_views[i];
        if(!v->charged || !v->bytes)continue;
        if(v->bytes>MD_CHURN_MAX || v->base>UINTPTR_MAX-v->bytes ||
           (v->base&(MD_CHURN_PAGE-1)) || (v->bytes&(MD_CHURN_PAGE-1)))return 0;
        if(base>=v->base+v->bytes || v->base>=base+bytes)continue;
        uintptr_t lo=base>v->base?base:v->base,hi=base+bytes<v->base+v->bytes?base+bytes:v->base+v->bytes;
        for(p=(unsigned)((lo-v->base)/MD_CHURN_PAGE);p<(hi-v->base)/MD_CHURN_PAGE;p++){
            uint64_t bit=UINT64_C(1)<<(p%64);
            if(!(v->pages[p/64]&bit))continue;
            if(v->owner!=owner || v->lease!=lease || v->generation!=generation || !(v->zero_ready[p/64]&bit))return 0;
            unsigned page=(unsigned)((v->base+(uint64_t)p*MD_CHURN_PAGE-base)/MD_CHURN_PAGE);
            bit=UINT64_C(1)<<(page%64);
            if(seen[page/64]&bit)return 0;
            seen[page/64]|=bit;
        }
    }
    pages=(unsigned)(bytes/MD_CHURN_PAGE);
    while(prefix<pages && (seen[prefix/64]&(UINT64_C(1)<<(prefix%64))))prefix++;
    /* Only an unpaid suffix is supported. Holes followed by charged tails,
     * conflicts and unready pages keep the previous conservative fallback. */
    for(p=prefix;p<pages;p++)if(seen[p/64]&(UINT64_C(1)<<(p%64)))return 0;
    return (uint64_t)prefix*MD_CHURN_PAGE>=MD_CHURN_MIN ? (uint64_t)prefix*MD_CHURN_PAGE:0;
}

/* Retain an already-paid logical lifetime. Charge-dropping operations rearm
 * its future debt before they run; replacing fresh zeros and materializing it
 * adds no second commitment. Missing bridge preserves legacy re-admission.
 * Readiness and exact owner/lease/generation coverage remain authoritative. */
static int __attribute__((noinline)) md_churn_reuse_zero(uintptr_t owner, uint64_t lease,
    uint64_t generation, uintptr_t base, uint64_t bytes, uint64_t available, uint64_t floor)
{
    struct md_churn_view *v = bytes>MD_CHURN_MAX ? md_churn_reservation_zero(owner,lease,generation,base,bytes):
        md_churn_retained_zero(owner,lease,generation,base,bytes);
    if(!v && bytes>MD_CHURN_MAX)v=md_churn_ordinary_zero(owner,lease,generation,base,bytes);
    uint64_t held = MD_CHURN_GET(held),adaptive=MD_CHURN_GET(adaptive_held);
    if (!v || held > MD_CHURN_CAP || adaptive>MD_CHURN_ADAPTIVE_CAP || bytes > held+adaptive) return 0;
    if(md_churn_private_receipts()) {
        uint64_t future=madeira_private_commit_unmaterialized();
        if(!floor || floor>UINT64_MAX/2 || available<2*floor || future>available-2*floor) {
            MD_CHURN_ADD(pressure_denied,1);MD_CHURN_ADD(retained_pressure_denied,1);return 0;
        }
        return 1;
    }
    if (!floor || floor > UINT64_MAX / 2 || held > UINT64_MAX - bytes ||
        held + bytes > UINT64_MAX - 2 * floor || adaptive>(UINT64_MAX-2*floor-held-bytes)/2 ||
        available < 2 * floor + held + bytes + 2*adaptive) {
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
    unsigned i, p, records,kind=bytes>MD_CHURN_MAX?2:1;
    if(bytes>MD_CHURN_MAX && md_churn_ordinary_zero(owner,lease,generation,base,bytes))kind=3;
    if (bytes < MD_CHURN_MIN || bytes > MD_CHURN_LARGE_CAP ||
        !(records = md_churn_coverage(owner,lease,generation,base,bytes,kind,NULL))) return 0;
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
