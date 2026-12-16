/* Prospective anonymous backing remains reserved through its actual native
 * lifetime, including pages not yet touched and compatibility decommit.
 * All CPU ledger writers hold Wine's virtual_mutex. Graphics readers use only
 * the atomic total. Acquisition TRY-locks the graphics mutex; finish/retirement
 * never acquire it. No blocking VM->graphics edge or graphics->VM callback.
 */
#ifndef MADEIRA_PRIVATE_COMMIT_NATIVE_H
#define MADEIRA_PRIVATE_COMMIT_NATIVE_H
#if __has_include("private_commit_protocol.h")
#include "private_commit_protocol.h"
#else
#include "../ntdll-unix/private_commit_protocol.h"
#endif
static struct {
    struct md_private_commit_range id;
    uint64_t pages[4];
    unsigned pending;
} md_private_commit_rows[MD_PRIVATE_COMMIT_ROWS];
static uint64_t md_private_commit_held, md_private_commit_next=1;
static const volatile char md_private_commit_policy[]="private-lifetime-receipts-v1";
static uint64_t __attribute__((noinline)) md_private_commit_debt(void) {
    return __atomic_load_n(&md_private_commit_held,__ATOMIC_ACQUIRE);
}
#ifdef __cplusplus
extern "C" {
#endif
__attribute__((visibility("default")))
uint64_t madeira_private_commit_reserved(void) {return md_private_commit_debt();}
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
    if(md_resource_growth_identity(&owner,&lease,0)!=1 || expected!=md_private_commit_debt() ||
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
    memset(&m,0,sizeof(m));md_memory_pressure_query_impl(&m,0);
    if(m.ret!=1)goto unlock;
    floor=md_resource_growth_floor(md_resource_growth_reserve(m.ptr+m.len));
    available=m.len>md_resource_growth_held?m.len-md_resource_growth_held:0;
    if(!floor || floor>UINT64_MAX/2 || available<2*floor ||
       expected>available-2*floor || total>available-2*floor-expected)goto unlock;
    /* Publish the entire prospective group before releasing graphics admission.
     * A native map failure cancels it; success keeps it until native retirement.
     * Residency is conservatively also present in the task's physical reading. */
    for(unsigned i=0;i<count;i++) {
        unsigned slot=free_rows[i];ranges[i].token=md_private_commit_next++;
        md_private_commit_rows[slot].id=ranges[i];md_private_commit_rows[slot].pending=1;
        memset(md_private_commit_rows[slot].pages,0,sizeof(md_private_commit_rows[slot].pages));
        for(unsigned p=0;p<ranges[i].bytes/MD_PRIVATE_COMMIT_PAGE;p++)
            md_private_commit_rows[slot].pages[p/64]|=UINT64_C(1)<<(p%64);
    }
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
        uint64_t removed=0;
        for(uintptr_t p=lo;p<hi;p+=MD_PRIVATE_COMMIT_PAGE) {
            unsigned at=(unsigned)((p-r->base)/MD_PRIVATE_COMMIT_PAGE);uint64_t bit=UINT64_C(1)<<(at%64);
            if(md_private_commit_rows[i].pages[at/64]&bit) {md_private_commit_rows[i].pages[at/64]&=~bit;removed+=MD_PRIVATE_COMMIT_PAGE;}
        }
        if(removed)__atomic_sub_fetch(&md_private_commit_held,removed,__ATOMIC_RELEASE);
        if(!(md_private_commit_rows[i].pages[0]|md_private_commit_rows[i].pages[1]|md_private_commit_rows[i].pages[2]|md_private_commit_rows[i].pages[3]))memset(&md_private_commit_rows[i],0,sizeof(md_private_commit_rows[i]));
        return;
    }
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
