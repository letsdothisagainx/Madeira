/* Logical ownership remains charged through the native mapping lifetime.
 * Future physical debt is separate: it covers untouched anonymous pages until
 * the VM producer has materialized their fresh backing, and is rearmed BEFORE
 * an operation may drop that footprint charge. Darwin charges dirty anonymous
 * pages, including compressed pages, in phys_footprint. All row writers hold
 * Wine's virtual_mutex; graphics sees only atomic totals. Settled debt is drained
 * under the graphics mutex BEFORE sampling footprint, never against an older
 * observation. No blocking VM->graphics edge or graphics->VM callback. */
#ifndef MADEIRA_PRIVATE_COMMIT_NATIVE_H
#define MADEIRA_PRIVATE_COMMIT_NATIVE_H
#if __has_include("private_commit_protocol.h")
#include "private_commit_protocol.h"
#else
#include "../ntdll-unix/private_commit_protocol.h"
#endif
static struct {
    struct md_private_commit_range id;
    uint64_t pages[4], future[4];
    unsigned pending;
} md_private_commit_rows[MD_PRIVATE_COMMIT_ROWS];
static uint64_t md_private_commit_held, md_private_commit_future, md_private_commit_ready, md_private_commit_next=1;
static unsigned md_private_commit_saturated;
/* A fantastically long sequence while graphics cannot sample must still fail
 * conservatively instead of wrapping either counter. Saturation is sticky. */
static void md_private_commit_add(uint64_t *value,uint64_t bytes) {
    uint64_t old=__atomic_load_n(value,__ATOMIC_ACQUIRE);
    do {
        if(old>UINT64_MAX-bytes) {__atomic_store_n(&md_private_commit_saturated,1,__ATOMIC_RELEASE);return;}
    } while(!__atomic_compare_exchange_n(value,&old,old+bytes,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE));
}
static const volatile char md_private_commit_policy[]="materialized-private-receipts-v1";
static uint64_t __attribute__((noinline)) md_private_commit_debt(void) {
    return __atomic_load_n(&md_private_commit_saturated,__ATOMIC_ACQUIRE)?UINT64_MAX:
        __atomic_load_n(&md_private_commit_future,__ATOMIC_ACQUIRE);
}
/* Caller holds md_resource_growth_mutex, and MUST take its next physical
 * measurement only after this transfer. A producer finishing during the query
 * remains conservatively reserved until the following admission. */
static void __attribute__((noinline)) md_private_commit_settle_locked(void) {
    uint64_t ready=__atomic_exchange_n(&md_private_commit_ready,0,__ATOMIC_ACQ_REL);
    if(!ready || __atomic_load_n(&md_private_commit_saturated,__ATOMIC_ACQUIRE))return;
    uint64_t old=__atomic_fetch_sub(&md_private_commit_future,ready,__ATOMIC_ACQ_REL);
    if(ready>old)__atomic_store_n(&md_private_commit_saturated,1,__ATOMIC_RELEASE);
}
#ifdef __cplusplus
extern "C" {
#endif
__attribute__((visibility("default")))
uint64_t madeira_private_commit_reserved(void) {return __atomic_load_n(&md_private_commit_held,__ATOMIC_ACQUIRE);}
__attribute__((visibility("default")))
uint64_t madeira_private_commit_unmaterialized(void) {return md_private_commit_debt();}
__attribute__((visibility("default"),noinline))
int madeira_private_commit_acquire(struct md_private_commit_range *ranges,unsigned count,uint64_t expected) {
    const int saved=errno;int cancel_state,ok=0;unsigned free_rows[MD_PRIVATE_COMMIT_BATCH],free_count=0;
    uint64_t total=0,floor=0,available=0;void *owner=NULL;uint64_t lease=0;struct madeira_ctl_args m;
    (void)md_private_commit_policy[0];
    if(!ranges || !count || count>MD_PRIVATE_COMMIT_BATCH)return 0;
    for(unsigned i=0;i<count;i++) {
        const struct md_private_commit_range *r=&ranges[i];
        if(!r->owner || !r->lease || !r->generation || r->token || !r->bytes ||
           r->bytes>MD_PRIVATE_COMMIT_MAX || (r->base&(MD_PRIVATE_COMMIT_PAGE-1)) ||
           (r->bytes&(MD_PRIVATE_COMMIT_PAGE-1)) || r->base>UINTPTR_MAX-r->bytes ||
           r->bytes>MD_PRIVATE_COMMIT_CAP-total)return 0;
        for(unsigned j=0;j<i;j++)if(r->base<ranges[j].base+ranges[j].bytes && ranges[j].base<r->base+r->bytes)return 0;
        total+=r->bytes;
    }
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&cancel_state);
    if(pthread_mutex_trylock(&md_resource_growth_mutex))goto done;
    if(md_resource_growth_identity(&owner,&lease,0)!=1 || expected!=madeira_private_commit_reserved() ||
       expected>MD_PRIVATE_COMMIT_CAP || total>MD_PRIVATE_COMMIT_CAP-expected ||
       !md_private_commit_next || count>UINT64_MAX-md_private_commit_next)goto unlock;
    for(unsigned i=0;i<count;i++)if(ranges[i].owner!=(uintptr_t)owner || ranges[i].lease!=lease)goto unlock;
    for(unsigned i=0;i<MD_PRIVATE_COMMIT_ROWS;i++) {
        if(!md_private_commit_rows[i].id.token) {if(free_count<count)free_rows[free_count++]=i;continue;}
        const struct md_private_commit_range *old=&md_private_commit_rows[i].id;
        for(unsigned j=0;j<count;j++) {
            uintptr_t lo=ranges[j].base>old->base?ranges[j].base:old->base;
            uintptr_t hi=ranges[j].base+ranges[j].bytes<old->base+old->bytes?ranges[j].base+ranges[j].bytes:old->base+old->bytes;
            for(uintptr_t p=lo;p<hi;p+=MD_PRIVATE_COMMIT_PAGE) {
                unsigned bit=(unsigned)((p-old->base)/MD_PRIVATE_COMMIT_PAGE);
                if(md_private_commit_rows[i].pages[bit/64]&(UINT64_C(1)<<(bit%64)))goto unlock;
            }
        }
    }
    if(free_count<count)goto unlock;
    md_private_commit_settle_locked();
    memset(&m,0,sizeof(m));md_memory_pressure_query_impl(&m,0);
    if(m.ret!=1)goto unlock;
    floor=md_resource_growth_floor(md_resource_growth_reserve(m.ptr+m.len));
    available=m.len>md_resource_growth_held?m.len-md_resource_growth_held:0;
    if(!floor || floor>UINT64_MAX/2 || available<2*floor ||
       md_private_commit_debt()>available-2*floor || total>available-2*floor-md_private_commit_debt())goto unlock;
    /* Reserve every potentially touched byte before releasing admission.
     * Mapping failure cancels it. Verified fresh materialization queues transfer
     * into the OS physical charge; merely mapping/protecting pages does not. */
    for(unsigned i=0;i<count;i++) {
        unsigned slot=free_rows[i];ranges[i].token=md_private_commit_next++;
        md_private_commit_rows[slot].id=ranges[i];md_private_commit_rows[slot].pending=1;
        memset(md_private_commit_rows[slot].pages,0,sizeof(md_private_commit_rows[slot].pages));
        for(unsigned p=0;p<ranges[i].bytes/MD_PRIVATE_COMMIT_PAGE;p++)
            md_private_commit_rows[slot].pages[p/64]|=UINT64_C(1)<<(p%64);
        memcpy(md_private_commit_rows[slot].future,md_private_commit_rows[slot].pages,sizeof(md_private_commit_rows[slot].pages));
    }
    md_private_commit_add(&md_private_commit_future,total);
    __atomic_store_n(&md_private_commit_held,expected+total,__ATOMIC_RELEASE);ok=1;
unlock:pthread_mutex_unlock(&md_resource_growth_mutex);
done:pthread_setcancelstate(cancel_state,NULL);errno=saved;return ok;
}
__attribute__((visibility("default"),noinline))
void madeira_private_commit_retire(uint64_t token,uintptr_t owner,uint64_t lease,uint64_t generation,uintptr_t base,uint64_t bytes) {
    if(!token || !bytes || base>UINTPTR_MAX-bytes || (base&(MD_PRIVATE_COMMIT_PAGE-1)) || (bytes&(MD_PRIVATE_COMMIT_PAGE-1)))return;
    for(unsigned i=0;i<MD_PRIVATE_COMMIT_ROWS;i++) {
        struct md_private_commit_range *r=&md_private_commit_rows[i].id;
        if(r->token!=token)continue;
        if(r->owner!=owner || r->lease!=lease || r->generation!=generation)return;
        uintptr_t lo=base>r->base?base:r->base,hi=base+bytes<r->base+r->bytes?base+bytes:r->base+r->bytes;
        uint64_t removed=0,future=0;
        for(uintptr_t p=lo;p<hi;p+=MD_PRIVATE_COMMIT_PAGE) {
            unsigned at=(unsigned)((p-r->base)/MD_PRIVATE_COMMIT_PAGE);uint64_t bit=UINT64_C(1)<<(at%64);
            if(md_private_commit_rows[i].pages[at/64]&bit) {
                md_private_commit_rows[i].pages[at/64]&=~bit;removed+=MD_PRIVATE_COMMIT_PAGE;
                if(md_private_commit_rows[i].future[at/64]&bit) {
                    md_private_commit_rows[i].future[at/64]&=~bit;future+=MD_PRIVATE_COMMIT_PAGE;
                }
            }
        }
        if(removed)__atomic_sub_fetch(&md_private_commit_held,removed,__ATOMIC_RELEASE);
        if(future)__atomic_sub_fetch(&md_private_commit_future,future,__ATOMIC_RELEASE);
        if(!(md_private_commit_rows[i].pages[0]|md_private_commit_rows[i].pages[1]|md_private_commit_rows[i].pages[2]|md_private_commit_rows[i].pages[3]))memset(&md_private_commit_rows[i],0,sizeof(md_private_commit_rows[i]));
        return;
    }
}
/* Only the VM producer may acknowledge a fully materialized fresh-zero
 * range, or rearm it before a charge-dropping native operation. Full identity
 * and the live bitmap protect partial removal, address reuse and stale calls.
 * These calls never query guest/native payload or take the graphics lock. */
static void md_private_commit_transfer(uint64_t token,uintptr_t owner,uint64_t lease,uint64_t generation,
    uintptr_t base,uint64_t bytes,int rearm) {
    if(!token || !bytes || base>UINTPTR_MAX-bytes || (base&(MD_PRIVATE_COMMIT_PAGE-1)) || (bytes&(MD_PRIVATE_COMMIT_PAGE-1)))return;
    for(unsigned i=0;i<MD_PRIVATE_COMMIT_ROWS;i++) {
        const struct md_private_commit_range *r=&md_private_commit_rows[i].id;
        if(r->token!=token)continue;
        if(md_private_commit_rows[i].pending || r->owner!=owner || r->lease!=lease || r->generation!=generation)return;
        uintptr_t lo=base>r->base?base:r->base,hi=base+bytes<r->base+r->bytes?base+bytes:r->base+r->bytes;
        uint64_t changed=0;
        for(uintptr_t p=lo;p<hi;p+=MD_PRIVATE_COMMIT_PAGE) {
            unsigned at=(unsigned)((p-r->base)/MD_PRIVATE_COMMIT_PAGE);uint64_t bit=UINT64_C(1)<<(at%64);
            if(!(md_private_commit_rows[i].pages[at/64]&bit))continue;
            if(rearm) {
                if(!(md_private_commit_rows[i].future[at/64]&bit)) {
                    md_private_commit_rows[i].future[at/64]|=bit;changed+=MD_PRIVATE_COMMIT_PAGE;
                }
            } else if(md_private_commit_rows[i].future[at/64]&bit) {
                md_private_commit_rows[i].future[at/64]&=~bit;changed+=MD_PRIVATE_COMMIT_PAGE;
            }
        }
        if(changed)md_private_commit_add(rearm?&md_private_commit_future:&md_private_commit_ready,changed);
        /* Rearm's debt publication must precede native removal/reset. The
         * release RMW above and this full fence form that producer boundary. */
        if(rearm)__atomic_thread_fence(__ATOMIC_SEQ_CST);
        return;
    }
}
__attribute__((visibility("default"),noinline))
void madeira_private_commit_materialized(uint64_t token,uintptr_t owner,uint64_t lease,uint64_t generation,uintptr_t base,uint64_t bytes) {
    md_private_commit_transfer(token,owner,lease,generation,base,bytes,0);
}
__attribute__((visibility("default"),noinline))
void madeira_private_commit_rearm(uint64_t token,uintptr_t owner,uint64_t lease,uint64_t generation,uintptr_t base,uint64_t bytes) {
    md_private_commit_transfer(token,owner,lease,generation,base,bytes,1);
}
/* Only the VM producer invokes this after successful native unmapping or
 * replacement. Also retire an interrupted unpublished group: its ledger owns
 * copied metadata, independent of the dead creator's stack or prepared rows. */
__attribute__((visibility("default"),noinline))
void madeira_private_commit_native_removed(uintptr_t base,uint64_t bytes) {
    if(!bytes || base>UINTPTR_MAX-bytes)return;
    uintptr_t lo=(base+MD_PRIVATE_COMMIT_PAGE-1)&~(uintptr_t)(MD_PRIVATE_COMMIT_PAGE-1);
    uintptr_t hi=(base+bytes)&~(uintptr_t)(MD_PRIVATE_COMMIT_PAGE-1);
    if(lo>hi || lo<base)return;
    for(unsigned i=0;i<MD_PRIVATE_COMMIT_ROWS;i++) {
        const struct md_private_commit_range *r=&md_private_commit_rows[i].id;
        if(r->token && lo<r->base+r->bytes && r->base<hi)
            madeira_private_commit_retire(r->token,r->owner,r->lease,r->generation,lo,hi-lo);
    }
}
__attribute__((visibility("default"),noinline))
void madeira_private_commit_finish(const struct md_private_commit_range *ranges,unsigned count,int success) {
    if(!ranges || count>MD_PRIVATE_COMMIT_BATCH)return;
    for(unsigned j=0;j<count;j++)for(unsigned i=0;i<MD_PRIVATE_COMMIT_ROWS;i++) {
        const struct md_private_commit_range *r=&md_private_commit_rows[i].id;
        if(!ranges[j].token || r->token!=ranges[j].token)continue;
        if(!md_private_commit_rows[i].pending || r->owner!=ranges[j].owner || r->lease!=ranges[j].lease ||
           r->generation!=ranges[j].generation || r->base!=ranges[j].base || r->bytes!=ranges[j].bytes)break;
        if(success)md_private_commit_rows[i].pending=0;
        else madeira_private_commit_retire(r->token,r->owner,r->lease,r->generation,r->base,r->bytes);
        break;
    }
}
#ifdef __cplusplus
}
#endif
#endif
