static void ios_register_proc_socket(void *peb_id, int fd)
{
    int idx = __sync_fetch_and_add(&ios_proc_socket_count, 1);
    if (idx >= IOS_MAX_PROC_SOCKETS)
    {
        wine_log_write("[Wine child] proc-socket table FULL (%d)!", idx);
        return;
    }
    ios_fdt_reg( fd, FDT_MASTER, peb_id );
    ios_proc_sockets[idx].fd = fd;
    ios_proc_sockets[idx].exiting = FALSE;
    { int d; for (d = 0; d < IOS_DEAD_PEB_MAX; d++) if (ios_dead_pebs[d] == peb_id) ios_dead_pebs[d] = NULL; }
    __sync_synchronize();
    ios_proc_sockets[idx].peb = peb_id;
}
