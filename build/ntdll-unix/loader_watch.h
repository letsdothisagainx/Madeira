/* Fixed observer metadata. Writers never wait, allocate, format or do I/O. */
#ifndef MADEIRA_LOADER_WATCH_H
#define MADEIRA_LOADER_WATCH_H
#include "loader_progress_abi.h"
#define MD_LOADER_SLOTS 64
struct md_loader_state {
    uint64_t owner,lease,teb,ns,seq,lock,native,raw_lock;
    unsigned pid,tid,phase,wait_owner,waiter,kind,abi;
};
static struct md_loader_state md_loader_states[MD_LOADER_SLOTS];
static struct md_loader_state md_loader_waits[4];
static unsigned md_loader_gate;
static uint64_t md_loader_sequence,md_loader_drops,md_loader_reported[4],md_loader_reported_phase[4],md_loader_reported_detail[4];
static int md_loader_record(struct madeira_loader_observation r,uint64_t owner,uint64_t lease,
                            unsigned pid,uint64_t teb,uint64_t ns,uint64_t native)
{
    unsigned empty=0,i,slot=0; uint64_t oldest=UINT64_MAX;
    if(!owner || !lease || !pid || !r.tid || r.version!=1 || r.size!=sizeof(r) ||
       (r.kind!=1 && r.kind!=2) || (r.kind==1 && (r.phase<1 || r.phase>11)))return 0;
    if(!__atomic_compare_exchange_n(&md_loader_gate,&empty,1,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED)) {
        __atomic_fetch_add(&md_loader_drops,1,__ATOMIC_RELAXED);return 0;
    }
    struct md_loader_state v={.owner=owner,.lease=lease,.teb=teb,.ns=ns,.seq=++md_loader_sequence,.lock=r.lock,.native=native,.pid=pid,.tid=r.tid,.phase=r.phase,.wait_owner=r.owner_tid,.waiter=r.waiter_tid,.kind=r.kind,.abi=r.classification==0x10001u?32:64,.raw_lock=r.classification==0x10001u?(uint32_t)r.lock:r.lock};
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

#ifndef MADEIRA_LOADER_WAIT_WATCH_H
#define MADEIRA_LOADER_WAIT_WATCH_H
#define MD_WAIT_SLOTS 16
struct md_wait_state {
    struct madeira_loader_wait_observation row;
    uint64_t owner,lease,teb,native,window,ns,seq,prepare_ns;
    uint64_t srw_caller,srw_lock,srw_ns,kernel_entry,park_ns;
    uint64_t selections,selection_ns,selection_queue,selection_copy,selection_caller,selection_native;
    uint64_t alerts,alert_errors,issued,alert_ns,waker_owner,waker_lease,waker_native;
    uint64_t ui_timeout;unsigned ui_timeout_known;
    unsigned pid,tid,active,srw_function,selection_count,selection_tid,api_status,waker_pid,waker_tid,srw_word,srw_word_known,kernel_known,kernel_issued;
    int kernel_result,kernel_errno;
};
static struct md_wait_state md_wait_states[MD_WAIT_SLOTS];
static unsigned md_wait_gate,md_wait_active;
static uint64_t md_wait_sequence,md_wait_drops,md_wait_capacity;
static int md_wait_enter(void)
{
    unsigned empty=0;
    if(__atomic_compare_exchange_n(&md_wait_gate,&empty,1,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED))return 1;
    __atomic_fetch_add(&md_wait_drops,1,__ATOMIC_RELAXED);return 0;
}
static void md_wait_leave(void) { __atomic_store_n(&md_wait_gate,0,__ATOMIC_RELEASE); }
static void md_wait_recount(void)
{
    unsigned n=0;for(unsigned i=0;i<MD_WAIT_SLOTS;i++)n+=md_wait_states[i].active!=0;
    __atomic_store_n(&md_wait_active,n,__ATOMIC_RELEASE);
}
static int md_wait_record(struct madeira_loader_wait_observation r,uint64_t owner,uint64_t lease,
                          unsigned pid,uint64_t teb,uint64_t native,uint64_t window,uint64_t ns)
{
    unsigned slot=MD_WAIT_SLOTS;uint64_t oldest=UINT64_MAX;
    if(!owner || !lease || !native || !pid || !r.tid || r.version!=1 || r.size!=sizeof(r) ||
       r.event<1 || r.event>8 || (r.abi!=32 && r.abi!=64) || r.flags>7)return 0;
    if(!md_wait_enter())return 0;
    if(r.event==5 || r.event==6) {
        for(unsigned i=0;i<MD_WAIT_SLOTS;i++) {
            struct md_wait_state *p=&md_wait_states[i];
            if(!p->active || p->owner!=owner || p->lease!=lease || p->row.address!=r.address ||
               (r.target_tid && p->tid!=r.target_tid))continue;
            p->selections++;p->selection_ns=ns;p->selection_queue=r.queue;p->selection_copy=r.copy;
            p->selection_caller=r.caller;p->selection_native=native;p->selection_count=r.width;p->selection_tid=r.tid;
            p->seq=++md_wait_sequence;
        }
        md_wait_leave();return 1;
    }
    for(unsigned i=0;i<MD_WAIT_SLOTS;i++) {
        struct md_wait_state *p=&md_wait_states[i];
        if(p->owner==owner && p->lease==lease && p->tid==r.tid){slot=i;break;}
        if(!p->active && p->ns<oldest){oldest=p->ns;slot=i;}
    }
    if(slot==MD_WAIT_SLOTS){md_wait_capacity++;md_wait_leave();return 0;}
    struct md_wait_state *p=&md_wait_states[slot];
    if(p->owner!=owner || p->lease!=lease || p->tid!=r.tid || p->native!=native)memset(p,0,sizeof(*p));
    p->owner=owner;p->lease=lease;p->pid=pid;p->tid=r.tid;p->teb=teb;p->native=native;p->window=window;p->ns=ns;p->seq=++md_wait_sequence;
    if(r.event==8){p->ui_timeout=r.compare_value;p->ui_timeout_known=1;}
    else if(r.event==4){p->srw_caller=r.caller;p->srw_lock=r.address;p->srw_function=r.function;p->srw_ns=ns;p->srw_word=r.observed_value;p->srw_word_known=(r.flags&1)!=0;}
    else {
        if(r.event==1 || (r.event==2 && (r.flags&2))){
            p->prepare_ns=ns;p->alerts=p->alert_errors=p->issued=p->selections=0;
            p->kernel_known=p->kernel_issued=0;p->kernel_result=p->kernel_errno=0;
            p->selection_ns=p->alert_ns=p->park_ns=p->kernel_entry=0;
            if(p->srw_lock!=r.address && (p->srw_lock>UINT64_MAX-2 || p->srw_lock+2!=r.address)){
                p->srw_caller=p->srw_ns=p->srw_function=0;p->srw_word=p->srw_word_known=0;
            }
        }
        p->row=r;p->active=r.event!=3;
    }
    md_wait_recount();md_wait_leave();return 1;
}
static int md_wait_snapshot(uint64_t owner,uint64_t lease,unsigned tid,struct md_wait_state *out)
{
    memset(out,0,sizeof(*out));if(!md_wait_enter())return -1;
    for(unsigned i=0;i<MD_WAIT_SLOTS;i++)if(md_wait_states[i].owner==owner && md_wait_states[i].lease==lease && md_wait_states[i].tid==tid){*out=md_wait_states[i];break;}
    md_wait_leave();return out->native!=0;
}
/* Existing sampler tick only: first pending browser wait, even before any
 * browser window/frame. Producer identity is revalidated before capture. */
static int md_wait_stale_ui(uint64_t now,struct md_wait_state *out)
{
    int found=0;if(!md_wait_enter())return 0;
    for(unsigned i=0;i<MD_WAIT_SLOTS;i++) {
        struct md_wait_state *p=&md_wait_states[i];
        if(p->active && (p->row.flags&2) && now>=p->ns && now-p->ns>=5000000000ull){*out=*p;found=1;break;}
    }
    md_wait_leave();return found;
}
static void md_wait_park(uint64_t owner,uint64_t lease,unsigned tid,uint64_t native,uint64_t address,uint64_t entry,uint64_t ns)
{
    if(!__atomic_load_n(&md_wait_active,__ATOMIC_ACQUIRE) || !md_wait_enter())return;
    for(unsigned i=0;i<MD_WAIT_SLOTS;i++) {
        struct md_wait_state *p=&md_wait_states[i];
        if(p->active && p->owner==owner && p->lease==lease && p->tid==tid && p->native==native && p->row.address==address){p->kernel_entry=entry;p->park_ns=ns;p->seq=++md_wait_sequence;break;}
    }
    md_wait_leave();
}
static void md_wait_alert(unsigned target,unsigned status,unsigned issued,uint64_t owner,uint64_t lease,
                          unsigned pid,unsigned tid,uint64_t native,uint64_t ns)
{
    if(!__atomic_load_n(&md_wait_active,__ATOMIC_ACQUIRE) || !md_wait_enter())return;
    for(unsigned i=0;i<MD_WAIT_SLOTS;i++) {
        struct md_wait_state *p=&md_wait_states[i];
        if(!p->active || p->tid!=target)continue;
        p->alerts++;p->alert_errors+=status!=0;p->issued+=issued!=0;p->api_status=status;
        p->alert_ns=ns;p->waker_owner=owner;p->waker_lease=lease;p->waker_pid=pid;p->waker_tid=tid;p->waker_native=native;p->seq=++md_wait_sequence;
    }
    md_wait_leave();
}
#endif
