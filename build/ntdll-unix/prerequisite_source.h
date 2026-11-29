/* Called only for an already-decoded, already-selected guest-log line. */
static void ios_prerequisite_source(int fd,const char *path,const unsigned char *line,unsigned n,unsigned written)
{
    static unsigned records;
    const char *name=strrchr(path,'/');name=name?name+1:path;
    const char *source=NULL;char stamp[18]="unknown";struct stat st;struct timespec ts;
    if(!strcasecmp(name,"dxerror.log"))source="dxerror";
    else if(!strcasecmp(name,"dxinstall.log"))source="dxinstall";
    else return;
    uintptr_t owner=(uintptr_t)NtCurrentTeb()->Peb;
    unsigned pid=(unsigned)(uintptr_t)NtCurrentTeb()->ClientId.UniqueProcess;
    extern unsigned long long ios_thread_process_try_observation_lease(void *,unsigned);
    unsigned long long lease=ios_thread_process_try_observation_lease((void *)owner,pid);
    if(__atomic_fetch_add(&records,1,__ATOMIC_RELAXED)>=64 || fstat(fd,&st))return;
    /* Only the finite timestamp syntax survives; no arbitrary path or text. */
    if(n>=17 && line[2]=='/' && line[5]=='/' && line[8]==' ' && line[11]==':' && line[14]==':') {
        unsigned i;for(i=0;i<17;i++)if(i!=2 && i!=5 && i!=8 && i!=11 && i!=14 && (line[i]<'0'||line[i]>'9'))break;
        if(i==17){memcpy(stamp,line,17);stamp[8]='T';stamp[17]=0;}
    }
    clock_gettime(CLOCK_MONOTONIC,&ts);
    dprintf(2,"[prerequisite-source-v1] source=%s owner=0x%llx lease=%llu pid=%04x tid=%04x dev=%llu ino=%llu source-bytes=%llu write-bytes=%u fd-position=%lld mtime=%llu observed-ns=%llu embedded=%s byte-range=unknown observation=completed-write outcome=unverified\n",
        source,(unsigned long long)owner,lease,pid,(unsigned)(uintptr_t)NtCurrentTeb()->ClientId.UniqueThread,(unsigned long long)st.st_dev,(unsigned long long)st.st_ino,(unsigned long long)st.st_size,written,
        (long long)lseek(fd,0,SEEK_CUR),(unsigned long long)st.st_mtime,
        (unsigned long long)ts.tv_sec*1000000000ull+ts.tv_nsec,stamp);
}
