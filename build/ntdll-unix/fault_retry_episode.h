/* Bounded ordinary-fault episodes. No heap, callbacks, blocking or guest reads.
 * The registered thread slot is storage, never identity. All key fields compare.
 * Only the Mach consumer changes keys/counts. POSIX can retire an unchanged
 * ticket after a verified repair; it never holds a lock across a kernel call.
 */
#ifndef MADEIRA_FAULT_RETRY_EPISODE_H
#define MADEIRA_FAULT_RETRY_EPISODE_H
#include <stdint.h>
#include <string.h>
_Static_assert(__atomic_always_lock_free(sizeof(uint64_t),0), "fault tickets require lock-free atomics");
_Static_assert(__atomic_always_lock_free(sizeof(unsigned),0), "fault ownership requires lock-free atomics");
struct ios_retry_identity {
    uint64_t generation, native_id, port, teb, owner, lease;
};
struct ios_retry_identity_slot { uint64_t sequence; struct ios_retry_identity value; };
struct ios_retry_key {
    struct ios_retry_identity identity;
    uint64_t pc, address, exception, access;
};
struct ios_retry_episode {
    unsigned busy;
    struct ios_retry_key key;
    uint64_t serial, token;
};
struct ios_retry_ticket { struct ios_retry_episode *episode; uint64_t token; };
enum ios_retry_result { IOS_RETRY_UNAVAILABLE, IOS_RETRY_NEW, IOS_RETRY_DECLINE, IOS_RETRY_ESCALATE };
/* Normal-context writers are serialized by the existing thread registry mutex.
 * Atomic fields plus a publication sequence make even an interrupted update safe.
 */
static void ios_retry_identity_publish(struct ios_retry_identity_slot *slot,
                                       const struct ios_retry_identity *id)
{
    __atomic_add_fetch(&slot->sequence,1,__ATOMIC_SEQ_CST);
#define IOS_RETRY_PUBLISH(f) __atomic_store_n(&slot->value.f,id->f,__ATOMIC_SEQ_CST)
    IOS_RETRY_PUBLISH(generation); IOS_RETRY_PUBLISH(native_id); IOS_RETRY_PUBLISH(port);
    IOS_RETRY_PUBLISH(teb); IOS_RETRY_PUBLISH(owner); IOS_RETRY_PUBLISH(lease);
#undef IOS_RETRY_PUBLISH
    __atomic_add_fetch(&slot->sequence,1,__ATOMIC_SEQ_CST);
}
static int ios_retry_identity_read(const struct ios_retry_identity_slot *slot,
                                   struct ios_retry_identity *id)
{
    uint64_t before=__atomic_load_n(&slot->sequence,__ATOMIC_SEQ_CST);
    if (before&1) return 0;
#define IOS_RETRY_READ(f) id->f=__atomic_load_n(&slot->value.f,__ATOMIC_SEQ_CST)
    IOS_RETRY_READ(generation); IOS_RETRY_READ(native_id); IOS_RETRY_READ(port);
    IOS_RETRY_READ(teb); IOS_RETRY_READ(owner); IOS_RETRY_READ(lease);
#undef IOS_RETRY_READ
    return before==__atomic_load_n(&slot->sequence,__ATOMIC_SEQ_CST) && id->generation && id->native_id;
}
static int ios_retry_key_equal(const struct ios_retry_key *a,const struct ios_retry_key *b)
{
    return a->identity.generation==b->identity.generation && a->identity.native_id==b->identity.native_id &&
        a->identity.port==b->identity.port && a->identity.teb==b->identity.teb &&
        a->identity.owner==b->identity.owner && a->identity.lease==b->identity.lease &&
        a->pc==b->pc && a->address==b->address && a->exception==b->exception && a->access==b->access;
}
static int ios_retry_take(struct ios_retry_episode *episode)
{
    unsigned expected=0;
    return __atomic_compare_exchange_n(&episode->busy,&expected,1,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED);
}
static void ios_retry_drop(struct ios_retry_episode *episode)
{
    __atomic_store_n(&episode->busy,0,__ATOMIC_RELEASE);
}
static enum ios_retry_result ios_retry_observe(struct ios_retry_episode *episode,
                                               const struct ios_retry_key *key,unsigned *count)
{
    uint64_t old; unsigned n; int same;
    *count=0;
    if (!ios_retry_take(episode)) return IOS_RETRY_UNAVAILABLE;
    old=__atomic_load_n(&episode->token,__ATOMIC_ACQUIRE);
    same=old && ios_retry_key_equal(&episode->key,key);
    n=same ? (unsigned)(old&3)+1 : 1;
    if(n>3) n=3;
    /* Never wrap a ticket and let an ancient recovery retire a new episode. */
    if(episode->serial==UINT64_MAX>>2) { ios_retry_drop(episode); return IOS_RETRY_UNAVAILABLE; }
    episode->key=*key;
    uint64_t serial=++episode->serial, next=(serial<<2)|n;
    if(!__atomic_compare_exchange_n(&episode->token,&old,next,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))
    {
        /* POSIX may have verified the old ticket after our snapshot. Respect
         * that reset: the new observation is first, not an escalation. No
         * other observer can publish while busy is held, so one retry suffices. */
        if(old) { ios_retry_drop(episode); return IOS_RETRY_UNAVAILABLE; }
        n=1; same=0; next=(serial<<2)|n;
        if(!__atomic_compare_exchange_n(&episode->token,&old,next,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))
        { ios_retry_drop(episode); return IOS_RETRY_UNAVAILABLE; }
    }
    ios_retry_drop(episode); *count=n;
    return n==3 ? IOS_RETRY_ESCALATE : same ? IOS_RETRY_DECLINE : IOS_RETRY_NEW;
}
static struct ios_retry_ticket ios_retry_capture(struct ios_retry_episode *episode,
                                                 const struct ios_retry_key *key)
{
    struct ios_retry_ticket ticket={0};
    if (!ios_retry_take(episode)) return ticket;
    if (ios_retry_key_equal(&episode->key,key)) {
        ticket.token=__atomic_load_n(&episode->token,__ATOMIC_ACQUIRE);
        if(ticket.token) ticket.episode=episode;
    }
    ios_retry_drop(episode); return ticket;
}
/* The caller must verify both native access and a fresh lifetime snapshot.
 * A concurrent observation changes the token even when the tuple is identical.
 */
static int ios_retry_resolve(struct ios_retry_ticket ticket,int verified,int same_lifetime)
{
    if(!ticket.episode || !ticket.token || !verified || !same_lifetime) return 0;
    return __atomic_compare_exchange_n(&ticket.episode->token,&ticket.token,0,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);
}
static int ios_retry_region_allows(int query_ok,uint64_t base,uint64_t size,
                                   uint64_t address,unsigned protection,unsigned required)
{
    return query_ok && size && address>=base && address-base<size && required &&
        (protection&required)==required;
}
#endif
