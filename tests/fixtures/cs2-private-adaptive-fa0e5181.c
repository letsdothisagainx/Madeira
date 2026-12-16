/* One fresh native snapshot per commit decision. It never escapes virtual_mutex
 * or this invocation; only failed/no-op adaptive selection shares it with the
 * legacy fallback. A successful grant returns before another decision. */
struct ios_churn_budget {uint64_t available,floor;int queried,valid;};
static int ios_churn_budget_query(struct ios_churn_budget *budget)
{
    extern int madeira_private_commit_budget(uint64_t *,uint64_t *) __attribute__((weak));
    if(!budget->queried) {
        budget->queried=1;
        if(madeira_private_commit_budget) {
            uint64_t t0=ios_swap_now_ns();
            budget->valid=madeira_private_commit_budget(&budget->available,&budget->floor);
            MD_CHURN_ADD(queries,1);MD_CHURN_ADD(query_ns,ios_swap_now_ns()-t0);
        }
        if(!budget->valid)MD_CHURN_ADD(budget_unavailable,1);
    }
    return budget->valid;
}

/* The caller has already validated freshness and lifetime under virtual_mutex.
 * Prepare bounded accounting rows before changing a mapping. One contiguous
 * native operation can then publish many <=4-MiB rows without a partial-charge
 * failure. Partial coverage uses <=8 request-local intervals; refused intervals
 * remain ordinary file backing and never change guest commit status. */
static int __attribute__((noinline)) ios_churn_reservation_commit(void *base,size_t size,unsigned vprot,
    struct file_view *view,uintptr_t owner,uint64_t lease,struct ios_churn_budget *budget)
{
    struct md_churn_large_range plan[MD_CHURN_LARGE_INTERVALS];
    unsigned done[MD_CHURN_LARGE_INTERVALS]={0},count,completed=0;
    uint64_t selected=0;
    if(!ios_churn_budget_query(budget))return 0;
    if(md_churn_reservation_zero(owner,lease,view->ios_evidence_id,(uintptr_t)base,size)) {
        if(ios_churn_recommit_zero(owner,lease,view->ios_evidence_id,base,size,vprot,budget->available,budget->floor)) {
            MD_CHURN_ADD(reservation_reuses,1);MD_CHURN_ADD(reservation_reuse_bytes,size);ios_swap_note(IOS_SW_CHURN,size);return 1;
        }
        return -1;
    }
    uint64_t room=md_churn_adaptive_room(owner,lease,view->ios_evidence_id,2,budget->available,budget->floor);
    count=md_churn_large_ready_plan(owner,lease,view->ios_evidence_id,(uintptr_t)base,size,plan);
    if(!count)count=md_churn_large_plan((uintptr_t)view->base,view->size,(uintptr_t)base,size,room,plan);
    if(!count)return 0;
    MD_CHURN_ADD(reservation_plans,1);
    for(unsigned i=0;i<count;i++)selected+=plan[i].bytes;
    MD_CHURN_ADD(reservation_selected,selected);
    /* Give the contiguous upper range its first valid admission opportunity.
     * Keep the saved plan sorted for the file-gap producer below. No permit
     * survives a native operation: every later interval refreshes the budget. */
    for(unsigned step=0;step<count;step++) {
        unsigned i=step ? step-1:count-1;
        struct md_churn_view *rows[MD_CHURN_LARGE_RECORDS];unsigned records=0;
        if(step) {budget->queried=budget->valid=0;budget->available=budget->floor=0;}
        if(!ios_churn_budget_query(budget))continue;
        if(md_churn_reservation_zero(owner,lease,view->ios_evidence_id,plan[i].base,plan[i].bytes)) {
            if(ios_churn_recommit_zero(owner,lease,view->ios_evidence_id,(void*)plan[i].base,plan[i].bytes,vprot,budget->available,budget->floor)) {
                done[i]=1;completed++;MD_CHURN_ADD(reservation_reuses,1);MD_CHURN_ADD(reservation_reuse_bytes,plan[i].bytes);
            }
            continue;
        }
        if(plan[i].bytes>md_churn_adaptive_room(owner,lease,view->ios_evidence_id,2,budget->available,budget->floor))continue;
        uintptr_t cursor=plan[i].base;uint64_t remaining=plan[i].bytes;
        while(remaining && records<MD_CHURN_LARGE_RECORDS) {
            uint64_t bytes=remaining>MD_CHURN_MAX ? MD_CHURN_MAX:remaining;
            if(remaining>MD_CHURN_MAX && remaining-MD_CHURN_MAX<MD_CHURN_ADAPTIVE_MIN)
                bytes=(remaining/2)&~(uint64_t)(MD_CHURN_PAGE-1);
            struct md_churn_view *v=md_churn_begin(owner,lease,view->ios_evidence_id,cursor,bytes,ios_swap_now_ns(),1);
            if(!v)break;
            /* Unpublished group members cannot be evicted as old learning
             * observations while the remaining rows are being prepared. */
            v->adaptive=2;v->bulk=1;v->prepared=1;rows[records++]=v;cursor+=bytes;remaining-=bytes;
        }
        if(!remaining) {
            void *zero=anon_mmap_fixed((void*)plan[i].base,plan[i].bytes,get_unix_prot(vprot|VPROT_COMMITTED),0);
            int saved=errno;
            if(zero==(void*)plan[i].base && zero!=MAP_FAILED) {
                /* The complete group cost, every row and its identity were
                 * validated before the native map, with no lock release or
                 * callbacks. Publishing has no new admission/failure step. */
                for(unsigned r=0;r<records;r++)md_churn_publish_admission(rows[r]);
                done[i]=1;completed++;MD_CHURN_ADD(reservation_maps,1);MD_CHURN_ADD(reservation_bytes,plan[i].bytes);
            } else MD_CHURN_ADD(adaptive_map_failures,1);
            errno=saved;
        }
        for(unsigned r=0;r<records;r++)if(!rows[r]->charged)md_churn_abort_direct(rows[r]);
    }
    if(!completed)return 0;
    if(completed==1 && count==1 && plan[0].bytes==size)MD_CHURN_ADD(reservation_full,1);
    else MD_CHURN_ADD(reservation_partial,1);
    uintptr_t cursor=(uintptr_t)base,end=cursor+size;
    for(unsigned i=0;i<count;i++)if(done[i]) {
        if(plan[i].base>cursor)ios_swap_note(ios_swap_map((void*)cursor,plan[i].base-cursor,
            get_unix_prot(vprot|VPROT_COMMITTED)),plan[i].base-cursor);
        ios_swap_note(IOS_SW_CHURN,plan[i].bytes);cursor=plan[i].base+plan[i].bytes;
    }
    if(cursor<end)ios_swap_note(ios_swap_map((void*)cursor,end-cursor,get_unix_prot(vprot|VPROT_COMMITTED)),end-cursor);
    return 1;
}

/* Fully validated caller only; the pre-mutation plan and virtual_mutex remain
 * authoritative. This does not adopt an existing file extent or live payload.
 * Unknown/busy native budgets and every optional failure keep the old path.
 * Small complete commits and large fresh frontiers have distinct geometry;
 * the cold remainder uses the exact existing file producer/accounting. */
static int __attribute__((noinline)) ios_churn_adaptive_commit(void *base,size_t size,unsigned vprot,
    struct file_view *view,uintptr_t owner,uint64_t lease,struct ios_churn_budget *budget)
{
    if(view->size>=MD_CHURN_LARGE_VIEW && size>=MD_CHURN_LARGE_MIN && size<view->size)
        return ios_churn_reservation_commit(base,size,vprot,view,owner,lease,budget);
    uint64_t selected=md_churn_adaptive_size(size),available,floor;
    struct md_churn_view *v,*receipt;
    int done=0,retained;
    if(!selected)return 0;
    receipt=md_churn_retained_zero(owner,lease,view->ios_evidence_id,(uintptr_t)base,selected);
    if(receipt && !receipt->adaptive)return 0; /* Existing receipt uses its original single attempt. */
    retained=!!receipt;
    if(!retained && (MD_CHURN_GET(adaptive_held)>MD_CHURN_ADAPTIVE_CAP ||
       selected>MD_CHURN_ADAPTIVE_CAP-MD_CHURN_GET(adaptive_held))) {
        MD_CHURN_ADD(adaptive_cap_denied,1);return 0;
    }
    if(!ios_churn_budget_query(budget))return 0;
    available=budget->available;floor=budget->floor;
    if(retained)done=ios_churn_recommit_zero(owner,lease,view->ios_evidence_id,base,selected,vprot,available,floor);
    else {
        /* Avoid even a tracking row below the entry threshold. Admission does
         * its full checked cost test again before and after native success. */
        if(!floor || floor>UINT64_MAX/4 || available<4*floor) {
            MD_CHURN_ADD(adaptive_pressure_denied,1);return 0;
        }
        v=md_churn_begin(owner,lease,view->ios_evidence_id,(uintptr_t)base,selected,ios_swap_now_ns(),1);
        if(!v)return 0;
        v->adaptive=1;v->bulk=size>=MD_CHURN_ADAPTIVE_BULK_MIN;
        if(md_churn_can_admit(v,available,floor)) {
            void *zero=anon_mmap_fixed(base,selected,get_unix_prot(vprot|VPROT_COMMITTED),0);
            int saved=errno;
            if(zero==base && zero!=MAP_FAILED)done=md_churn_admit(v,available,floor);
            else MD_CHURN_ADD(adaptive_map_failures,1);
            errno=saved;
        }
        if(!v->charged)md_churn_abort_direct(v);
    }
    if(!done)return retained ? -1:0;
    ios_swap_note(IOS_SW_CHURN,selected);
    if(selected<size)ios_swap_note(ios_swap_map((char*)base+selected,size-selected,
        get_unix_prot(vprot|VPROT_COMMITTED)),size-selected);
    return 1;
}

