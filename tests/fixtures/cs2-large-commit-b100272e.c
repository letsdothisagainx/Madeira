static void ios_swap_commit( void *base, size_t size, unsigned int vprot, struct file_view *view,
                             enum ios_swap_fresh_commit fresh )
{
    int why;
    struct md_churn_view *churn = NULL;
    struct ios_churn_budget budget={0};
    if (ios_swap_fd < 0) return;
    if (!ios_swap_v2) { if (ios_swap_eligible( base, size, vprot, view )) ios_swap_back( base, size, vprot ); return; }
    MD_CHURN_ADD(decisions,1);
    if ((ios_swap_wide || ios_swap_broad) && ios_swap_n && ios_swap_overlaps( base, size ))
    { MD_CHURN_ADD(excluded,1); ios_swap_note( IOS_SW_PRESENT, size ); return; }
    why = ios_swap_why( base, size, vprot, view );
    /* Freshness is established BEFORE set_protection by the commit caller,
     * not inferred from protection flags (get_vprot_flags omits COMMITTED).
     * Small requests retain the bounded prefix path; eligible large direct
     * requests may use two bounded interior windows. All remaining fresh
     * bytes take the ordinary file path. No live bytes are migrated. */
    if (why == IOS_SW_BACKED && ios_swap_wide && host_page_size == MD_CHURN_PAGE &&
        (fresh == IOS_SWAP_FRESH_VIEW || fresh == IOS_SWAP_FRESH_SUBCOMMIT) &&
        (fresh != IOS_SWAP_FRESH_VIEW || (view->base == base && view->size == size &&
            (size <= MD_CHURN_MAX || md_churn_adaptive_size(size)))) &&
        size >= MD_CHURN_MIN && !((uintptr_t)base & host_page_mask) && !(size & host_page_mask) &&
        (uintptr_t)base >= (uintptr_t)view->base && size <= view->size &&
        (uintptr_t)base - (uintptr_t)view->base <= view->size - size &&
        size <= (uintptr_t)user_space_limit && (uintptr_t)base <= (uintptr_t)user_space_limit - size &&
        !((vprot | view->protect) & (VPROT_EXEC | VPROT_WRITECOPY | VPROT_GUARD | VPROT_WRITEWATCH | VPROT_ARM64EC)) &&
        !(view->ios_flags & IOS_VIEW_QUARANTINED) && !ios_alloc_ec_code && !FORCE_EXEC_AT(base) &&
        !ios_jit_anon_alias_overlaps(base,size,NULL,NULL) &&
        ios_cs2_current_private_owner(view->ios_evidence_owner))
    {
        extern int ios_native_current_process_identity(uintptr_t *,uint64_t *,unsigned *);
        extern int madeira_private_commit_budget(uint64_t *,uint64_t *) __attribute__((weak));
        uintptr_t owner; uint64_t lease; unsigned pid;
        size_t selected = size < MD_CHURN_MAX ? size : MD_CHURN_MAX;
        if (ios_native_current_process_identity(&owner,&lease,&pid) && owner == view->ios_evidence_owner && lease)
        {
            MD_CHURN_ADD(eligible,1);
            MD_CHURN_ADD(subcommits,fresh == IOS_SWAP_FRESH_SUBCOMMIT);
            __atomic_store_n(&md_churn_stats.owner,owner,__ATOMIC_RELAXED);
            __atomic_store_n(&md_churn_stats.lease,lease,__ATOMIC_RELAXED);
            __atomic_store_n(&md_churn_stats.decision_ns,ios_swap_now_ns(),__ATOMIC_RELAXED);
            int adaptive=ios_churn_adaptive_commit(base,size,vprot,view,owner,lease,&budget);
            if(adaptive>0)return;
            if(adaptive<0) {ios_swap_note(ios_swap_map(base,size,get_unix_prot(vprot|VPROT_COMMITTED)),size);return;}
            /* Whole-view legacy learning remains limited to its old range. */
            if(fresh==IOS_SWAP_FRESH_VIEW && size>MD_CHURN_MAX) {
                ios_swap_note(ios_swap_map(base,size,get_unix_prot(vprot|VPROT_COMMITTED)),size);return;
            }
            /* A successful decommit can have replaced these exact charged
             * pages with fresh anonymous zeros. They still consume the full
             * allowance. Do not reject their own record as a foreign overlap
             * and gratuitously install a file pager on recommit. */
            int retained=!!md_churn_retained_zero(owner,lease,view->ios_evidence_id,(uintptr_t)base,selected);
            if(!retained)
            {
                uint64_t prefix=md_churn_ready_prefix(owner,lease,view->ios_evidence_id,(uintptr_t)base,selected);
                if(prefix) {selected=prefix;retained=1;}
            }
            if (retained)
            {
                if (madeira_private_commit_budget)
                {
                    int valid=ios_churn_budget_query(&budget);
                    uint64_t available=budget.available,floor=budget.floor;
                    if (valid && ios_churn_recommit_zero(owner,lease,view->ios_evidence_id,
                                                       base,selected,vprot,available,floor))
                    {
                        ios_swap_note(IOS_SW_CHURN,selected);
                        if (selected < size)
                            ios_swap_note(ios_swap_map((char *)base+selected,size-selected,
                                                      get_unix_prot(vprot | VPROT_COMMITTED)),size-selected);
                        return;
                    }
                }
                else MD_CHURN_ADD(budget_unavailable,1);
            }
            else
            {
                if(fresh==IOS_SWAP_FRESH_SUBCOMMIT && ios_churn_interior_commit(base,size,vprot,view,owner,lease))return;
                unsigned streaming;uint64_t band;
                size_t candidate=md_churn_select(owner,lease,view->ios_evidence_id,(uintptr_t)view->base,
                    view->size,(uintptr_t)base,size,fresh == IOS_SWAP_FRESH_SUBCOMMIT,&streaming,&band);
                if(candidate)
                {
                    selected=candidate;
                    churn=md_churn_begin(owner,lease,view->ios_evidence_id,(uintptr_t)base,selected,
                                         ios_swap_now_ns(),fresh == IOS_SWAP_FRESH_SUBCOMMIT);
                    if(churn) {churn->streaming=streaming;churn->band=band;}
                }
            }
        }
        else MD_CHURN_ADD(excluded,1);
        if (md_churn_needs_budget(churn) && madeira_private_commit_budget)
        {
            int valid=ios_churn_budget_query(&budget);
            uint64_t available=budget.available,floor=budget.floor;
            if (valid && md_churn_can_admit(churn,available,floor))
            {
                /* Dropped direct rejections must not become accidental zero
                 * receipts. Only complete fresh guest/host pages reach here;
                 * establish anonymous zeros before publishing their charge.
                 * Existing committed bytes/aliases were excluded by the plan. */
                void *zero=anon_mmap_fixed(base,selected,get_unix_prot(vprot | VPROT_COMMITTED),0);
                int saved=errno;
                if(zero==base && zero!=MAP_FAILED && md_churn_admit(churn,available,floor))
                {
                    errno=saved;
                    ios_swap_note(IOS_SW_CHURN,selected);
                    if (selected < size)
                        ios_swap_note(ios_swap_map((char *)base+selected,size-selected,
                                                  get_unix_prot(vprot | VPROT_COMMITTED)),size-selected);
                    return;
                }
                if(zero!=base || zero==MAP_FAILED)MD_CHURN_ADD(admission_map_failures,1);
                errno=saved;
            }
        }
        else if (churn && !madeira_private_commit_budget) MD_CHURN_ADD(budget_unavailable,1);
        /* A rejected direct candidate never owned bytes or useful lifetime
         * learning. Drop it on every failure path before the file fallback. */
        if(churn && churn->direct && !churn->charged) {md_churn_abort_direct(churn);churn=NULL;}
    }
    else MD_CHURN_ADD(excluded,1);
    if (why == IOS_SW_BACKED) why = ios_swap_map( base, size, get_unix_prot( vprot | VPROT_COMMITTED ) );   /* ml1082 */
    if (churn && why == IOS_SW_BACKED) churn->learned = 1;
    ios_swap_note( why, size );
}
