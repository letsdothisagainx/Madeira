static void ios_swap_commit( void *base, size_t size, unsigned int vprot, struct file_view *view )
{
    int why;
    struct md_churn_view *churn = NULL;
    if (ios_swap_fd < 0) return;
    if (!ios_swap_v2) { if (ios_swap_eligible( base, size, vprot, view )) ios_swap_back( base, size, vprot ); return; }
    if ((ios_swap_wide || ios_swap_broad) && ios_swap_n && ios_swap_overlaps( base, size )) { ios_swap_note( IOS_SW_PRESENT, size ); return; }
    why = ios_swap_why( base, size, vprot, view );
    /* This is a backing choice for an already valid fresh anonymous commit,
     * not a new mapping or a migration. Only whole private views qualify;
     * reservation subcommits and every existing backing remain unchanged. */
    if (why == IOS_SW_BACKED && ios_swap_wide && host_page_size == MD_CHURN_PAGE && (vprot & VPROT_COMMITTED) &&
        size >= MD_CHURN_MIN && size <= MD_CHURN_MAX &&
        view->base == base && view->size == size && size <= (uintptr_t)user_space_limit &&
        (uintptr_t)base <= (uintptr_t)user_space_limit - size && !(view->ios_flags & IOS_VIEW_QUARANTINED) &&
        !ios_jit_anon_alias_overlaps(base,size,NULL,NULL) &&
        ios_cs2_current_private_owner(view->ios_evidence_owner))
    {
        extern int ios_native_current_process_identity(uintptr_t *,uint64_t *,unsigned *);
        extern int madeira_private_commit_budget(uint64_t *,uint64_t *) __attribute__((weak));
        uintptr_t owner; uint64_t lease; unsigned pid;
        if (ios_native_current_process_identity(&owner,&lease,&pid))
            churn = md_churn_begin(owner,lease,view->ios_evidence_id,(uintptr_t)base,size,ios_swap_now_ns());
        if (md_churn_needs_budget(churn) && madeira_private_commit_budget)
        {
            uint64_t available=0,floor=0,t0=ios_swap_now_ns();
            int valid=madeira_private_commit_budget(&available,&floor);
            MD_CHURN_ADD(queries,1); MD_CHURN_ADD(query_ns,ios_swap_now_ns()-t0);
            if (!valid) MD_CHURN_ADD(budget_unavailable,1);
            if (valid && md_churn_admit(churn,available,floor))
            { ios_swap_note(IOS_SW_CHURN,size); return; }
        }
    }
    if (why == IOS_SW_BACKED) why = ios_swap_map( base, size, get_unix_prot( vprot | VPROT_COMMITTED ) );   /* ml1082 */
    if (churn && why == IOS_SW_BACKED) churn->learned = 1;
    ios_swap_note( why, size );
}
