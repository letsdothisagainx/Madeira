/* Private typed observation; never changes synchronization results. */
#ifndef MADEIRA_LOADER_PROGRESS_ABI_H
#define MADEIRA_LOADER_PROGRESS_ABI_H
#define MADEIRA_LOADER_PROGRESS_CLASS 0x4d4c4701u
struct madeira_loader_observation {
    unsigned size, version, kind, phase, tid, owner_tid, waiter_tid, classification;
    unsigned long long lock;
};
#ifdef MADEIRA_LOADER_PE
static void madeira_loader_send(unsigned kind,unsigned phase,void *lock,unsigned owner)
{
    ULONG error=NtCurrentTeb()->LastErrorValue, status=NtCurrentTeb()->LastStatusValue;
    struct madeira_loader_observation row={sizeof(row),1,kind,phase,
        (unsigned)(ULONG_PTR)NtCurrentTeb()->ClientId.UniqueThread,owner,
        (unsigned)(ULONG_PTR)NtCurrentTeb()->ClientId.UniqueThread,1,(ULONG_PTR)lock};
    /* Fixed stack metadata; no payload, formatting, files or extra suspension. */
    NtSetInformationProcess(NtCurrentProcess(),(PROCESSINFOCLASS)MADEIRA_LOADER_PROGRESS_CLASS,&row,sizeof(row));
    NtCurrentTeb()->LastErrorValue=error;NtCurrentTeb()->LastStatusValue=status;
}
static void madeira_loader_phase(unsigned phase) { madeira_loader_send(1,phase,NtCurrentTeb()->Peb->LoaderLock,0); }
static void madeira_loader_wait(void *lock,unsigned owner) { madeira_loader_send(2,0,lock,owner); }
#endif
#endif
