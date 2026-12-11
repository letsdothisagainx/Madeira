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

/* Fully validated caller only; the pre-mutation plan and virtual_mutex remain
 * authoritative. This does not adopt an existing file extent or live payload.
 * Unknown/busy native budgets and every optional failure keep the old path.
 * Small complete commits and large fresh frontiers have distinct geometry;
 * the cold remainder uses the exact existing file producer/accounting. */
static int __attribute__((noinline)) ios_churn_adaptive_commit(void *base,size_t size,unsigned vprot,
    struct file_view *view,uintptr_t owner,uint64_t lease,struct ios_churn_budget *budget)
{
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

