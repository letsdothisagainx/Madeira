/* Private typed observation; never changes synchronization results. */
#ifndef MADEIRA_LOADER_PROGRESS_ABI_H
#define MADEIRA_LOADER_PROGRESS_ABI_H
#define MADEIRA_LOADER_PROGRESS_CLASS 0x4d4c4701u
#define MADEIRA_LOADER_WAIT_CLASS 0x4d4c4702u
struct madeira_loader_observation {
    unsigned size, version, kind, phase, tid, owner_tid, waiter_tid, classification;
    unsigned long long lock;
};
/* Separate fixed-width record. V1 loader observations remain exactly 40 bytes. */
struct madeira_loader_wait_observation {
    unsigned size, version, event, tid, width, status, abi, function, target_tid, flags;
    unsigned long long address, queue, copy, caller, entry, compare_value, observed_value;
};
typedef char madeira_loader_v1_size[(sizeof(struct madeira_loader_observation)==40)?1:-1];
typedef char madeira_loader_wait_v1_size[(sizeof(struct madeira_loader_wait_observation)==96)?1:-1];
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
/* Metadata only: use the existing comparison's values, never load the payload
 * again. Calls are made outside the PE queue spinlock; errors/status survive. */
static int madeira_loader_owned(void)
{
    if(!NtCurrentTeb() || !NtCurrentTeb()->Peb)return 0;
    RTL_CRITICAL_SECTION *lock=NtCurrentTeb()->Peb->LoaderLock;
    return lock && lock->OwningThread==NtCurrentTeb()->ClientId.UniqueThread;
}
static void madeira_wait_send(struct madeira_loader_wait_observation *row)
{
    /* Native wake callers may have no Wine TEB. Observation must not prevent
     * the real wake, whose target TID does not require a sender TEB. */
    if(!NtCurrentTeb())return;
    ULONG error=NtCurrentTeb()->LastErrorValue,status=NtCurrentTeb()->LastStatusValue;
    row->size=sizeof(*row);row->version=1;
    row->tid=(unsigned)(ULONG_PTR)NtCurrentTeb()->ClientId.UniqueThread;
    row->abi=sizeof(void*)*8;
    NtSetInformationProcess(NtCurrentProcess(),(PROCESSINFOCLASS)MADEIRA_LOADER_WAIT_CLASS,row,sizeof(*row));
    NtCurrentTeb()->LastErrorValue=error;NtCurrentTeb()->LastStatusValue=status;
}
static void *volatile madeira_wait_addresses[4];
static LONG madeira_wait_address_next;
static void madeira_wait_track(const void *address)
{
    unsigned i=(unsigned)InterlockedIncrement(&madeira_wait_address_next)&3;
    InterlockedExchangePointer(&madeira_wait_addresses[i],(void *)address);
}
static int madeira_wait_known(const void *address)
{
    unsigned i;
    for(i=0;i<4;i++)if(address && ReadPointerAcquire(&madeira_wait_addresses[i])==address)return 1;
    return 0;
}

extern ULONG MadeiraUIWaitThreadV1;
#ifdef __i386__
/* Guest32 observer data is ordinary private RW memory, outside the native
 * executable pool. No new writer/protection contract is introduced. */
static int madeira_wait_ui_thread(void)
{ return MadeiraUIWaitThreadV1 && MadeiraUIWaitThreadV1==(ULONG)(ULONG_PTR)NtCurrentTeb()->ClientId.UniqueThread; }
static void madeira_wait_ui_initialize(void)
{
    const UNICODE_STRING *name=&NtCurrentTeb()->Peb->ProcessParameters->ImagePathName;
    static const char want[]="steamwebhelper.exe";unsigned i,start=0,n=name->Length/sizeof(WCHAR);
    if(!name->Buffer || n>32768)return;
    for(i=0;i<n;i++)if(name->Buffer[i]=='/'||name->Buffer[i]=='\\')start=i+1;
    for(i=0;start+i<n && want[i];i++){WCHAR c=name->Buffer[start+i];if(c>='A'&&c<='Z')c+=32;if(c!=want[i])return;}
    if(start+i==n && !want[i])MadeiraUIWaitThreadV1=(ULONG)(ULONG_PTR)NtCurrentTeb()->ClientId.UniqueThread;
}
#else
static int madeira_wait_ui_thread(void){return 0;}
static void madeira_wait_ui_initialize(void){}
#endif
static void madeira_wait_srw(const void *address,unsigned function,const void *caller,unsigned word)
{
    struct madeira_loader_wait_observation row={0};
    if(!madeira_loader_owned() && !madeira_wait_ui_thread())return;
    if(madeira_wait_ui_thread())row.flags=2;
    row.event=4;row.function=function;row.address=(ULONG_PTR)address;row.caller=(ULONG_PTR)caller;
    row.flags|=1;row.width=4;row.observed_value=word;
    madeira_wait_send(&row);
}
#endif
#endif
