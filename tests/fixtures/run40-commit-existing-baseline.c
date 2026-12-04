static NTSTATUS ios_commit_existing_view( struct file_view *view, void *base, size_t size, ULONG protect )
{
    const char *pg;
    int any_committed = 0;
    NTSTATUS status;
    unsigned int sv;
    for (pg = base; pg < (const char *)base + size; pg += page_size)
        if (get_page_vprot(pg) & VPROT_COMMITTED) { any_committed = 1; break; }
    if ((status = set_protection(view,base,size,protect))) return status;
    ios_swap_init();
    if (any_committed) ios_swap_note(IOS_SW_RECOMMIT,size);
    else if (!get_vprot_flags(protect,&sv,0))
        ios_swap_commit(base,size,sv,view,IOS_SWAP_FRESH_SUBCOMMIT);
    return STATUS_SUCCESS;
}
