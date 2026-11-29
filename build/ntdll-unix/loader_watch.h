/* Fixed observer metadata. Writers never wait, allocate, format or do I/O. */
#ifndef MADEIRA_LOADER_WATCH_H
#define MADEIRA_LOADER_WATCH_H
#include "loader_progress_abi.h"
#define MD_LOADER_SLOTS 64
struct md_loader_state {
    uint64_t owner,lease,teb,ns,seq,lock,native;
    unsigned pid,tid,phase,wait_owner,waiter,kind;
};
static struct md_loader_state md_loader_states[MD_LOADER_SLOTS];
static struct md_loader_state md_loader_waits[4];
static unsigned md_loader_gate;
static uint64_t md_loader_sequence,md_loader_drops,md_loader_reported[4],md_loader_reported_phase[4];
static int md_loader_record(struct madeira_loader_observation r,uint64_t owner,uint64_t lease,
                            unsigned pid,uint64_t teb,uint64_t ns,uint64_t native)
{
    unsigned empty=0,i,slot=0; uint64_t oldest=UINT64_MAX;
    if(!owner || !lease || !pid || !r.tid || r.version!=1 || r.size!=sizeof(r) ||
       (r.kind!=1 && r.kind!=2) || (r.kind==1 && (r.phase<1 || r.phase>6)))return 0;
    if(!__atomic_compare_exchange_n(&md_loader_gate,&empty,1,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED)) {
        __atomic_fetch_add(&md_loader_drops,1,__ATOMIC_RELAXED);return 0;
    }
    struct md_loader_state v={.owner=owner,.lease=lease,.teb=teb,.ns=ns,.seq=++md_loader_sequence,.lock=r.lock,.native=native,.pid=pid,.tid=r.tid,.phase=r.phase,.wait_owner=r.owner_tid,.waiter=r.waiter_tid,.kind=r.kind};
    for(i=0;i<MD_LOADER_SLOTS;i++) {
        if(md_loader_states[i].owner==owner && md_loader_states[i].lease==lease && md_loader_states[i].tid==r.tid){slot=i;break;}
        int pinned=0;
        for(unsigned w=0;w<4;w++)if(md_loader_waits[w].owner && md_loader_waits[w].seq && md_loader_waits[w].owner==md_loader_states[i].owner && md_loader_waits[w].lease==md_loader_states[i].lease &&
            (md_loader_waits[w].wait_owner==md_loader_states[i].tid || md_loader_waits[w].waiter==md_loader_states[i].tid))pinned=1;
        if(!pinned && md_loader_states[i].ns<oldest){oldest=md_loader_states[i].ns;slot=i;}
    }
    md_loader_states[slot]=v;
    if(r.kind==2) {
        oldest=UINT64_MAX;slot=0;
        for(i=0;i<4;i++) {
            if(md_loader_waits[i].owner==owner && md_loader_waits[i].lease==lease && md_loader_waits[i].lock==r.lock){slot=i;break;}
            if(md_loader_waits[i].ns<oldest){oldest=md_loader_waits[i].ns;slot=i;}
        }
        md_loader_waits[slot]=v;
    }
    __atomic_store_n(&md_loader_gate,0,__ATOMIC_RELEASE);return 1;
}
/* Observer-owned copy. A changed or unavailable snapshot is not guest progress. */
static int md_loader_snapshot(struct md_loader_state waits[4],struct md_loader_state phases[4])
{
    unsigned empty=0,i,j;
    if(!__atomic_compare_exchange_n(&md_loader_gate,&empty,1,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED))return 0;
    memcpy(waits,md_loader_waits,sizeof(md_loader_waits));memset(phases,0,4*sizeof(*phases));
    for(i=0;i<4;i++) for(j=0;j<MD_LOADER_SLOTS;j++)
        if(md_loader_states[j].owner==waits[i].owner && md_loader_states[j].lease==waits[i].lease &&
           md_loader_states[j].tid==waits[i].wait_owner)phases[i]=md_loader_states[j];
    __atomic_store_n(&md_loader_gate,0,__ATOMIC_RELEASE);return 1;
}
#endif /* MADEIRA_LOADER_WATCH_H */
