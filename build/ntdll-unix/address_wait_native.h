/* i386 uses the same native-layout queue as A64/EC. Stack nodes never cross
 * the WoW64 ABI. Contents are compared only as part of the real wait. */
#include "address_wait_abi.h"
#include "loader_progress_abi.h"
#include "wine/list.h"
static const char madeira_address_wait_policy[] __attribute__((used))="[address-wait-bridge-v1]";
struct md_address_entry { struct list entry; const void *addr; DWORD tid,md_watch; };
C_ASSERT(sizeof(struct md_address_entry)==32);
C_ASSERT(offsetof(struct md_address_entry,md_watch)==28);
C_ASSERT(sizeof(struct ios_shared_futex_queue)==24);
static void md_address_lock(LONG *p) { while(InterlockedCompareExchange(p,-1,0))YieldProcessor(); }
static void md_address_unlock(LONG *p) { InterlockedExchange(p,0); }
static int md_address_compare(const void *a,const void *b,unsigned n,ULONGLONG *av,ULONGLONG *bv)
{
    switch(n) {
    case 1:*av=*(const UCHAR*)a;*bv=*(const UCHAR*)b;break;
    case 2:*av=*(const USHORT*)a;*bv=*(const USHORT*)b;break;
    case 4:*av=*(const ULONG*)a;*bv=*(const ULONG*)b;break;
    case 8:*av=*(const ULONGLONG*)a;*bv=*(const ULONGLONG*)b;break;
    default:return 0;
    }
    return *av==*bv;
}
static void md_address_observe(struct madeira_loader_wait_observation *row)
{
    extern NTSTATUS ios_loader_wait_observe(const void *,unsigned);
    extern void ios_loader_wait_selection_observe(const void *,unsigned);
    int saved=errno;
    row->size=sizeof(*row);row->version=1;row->abi=32;
    row->tid=(unsigned)(ULONG_PTR)NtCurrentTeb()->ClientId.UniqueThread;
    if(row->event==5 || row->event==6)ios_loader_wait_selection_observe(row,sizeof(*row));
    else ios_loader_wait_observe(row,sizeof(*row));
    errno=saved;
}
int ios_address_queue_valid(ULONG_PTR p)
{
    ULONG_PTR base=(ULONG_PTR)ios_shared_futex_queues;
    return p>=base && p-base<sizeof(ios_shared_futex_queues) &&
           !((p-base)%sizeof(ios_shared_futex_queues[0]));
}
NTSTATUS ios_address_wait_dispatch(const void *data,ULONG size)
{
    struct madeira_address_wait r;
    struct madeira_loader_wait_observation row={0};
    TEB *teb=NtCurrentTeb();
    extern ULONG_PTR ios_wow_base_for_peb(void *);
    if(!data || size!=sizeof(r))return STATUS_INFO_LENGTH_MISMATCH;
    memcpy(&r,data,sizeof(r));
    if(r.size!=sizeof(r) || r.version!=1 || r.operation<1 || r.operation>3 ||
       r.timeout_present>1 || r.watch>3 || !teb || !teb->Peb)return STATUS_INVALID_PARAMETER;
    if(r.operation==1) {
        if(r.width!=1 && r.width!=2 && r.width!=4 && r.width!=8)return STATUS_INVALID_PARAMETER;
        /* Preserve the wait cancellation boundary even after its process
         * window has retired. Otherwise an SRW retry could loop on rejected
         * metadata without ever reaching NtWait's existing checkpoint. */
        ios_native_cancel_checkpoint();
    }
    ULONGLONG base=ios_wow_base_for_peb(teb->Peb);
    if(!base || (base&0xffffffffull))return STATUS_INVALID_PARAMETER;
    /* The receiver checks the canonical window again. Never add it twice. */
    if((r.address && (r.address<base || r.address-base>0xffffffffull)) ||
       (r.compare && (r.compare<base || r.compare-base>0xffffffffull)) ||
       (r.caller && (r.caller<base || r.caller-base>0xffffffffull)) ||
       (r.copy && (r.copy<base || r.copy-base>0xffffffffull)))return STATUS_INVALID_PARAMETER;
    const void *addr=(const void *)(ULONG_PTR)r.address;
    struct ios_shared_futex_queue *queue=&ios_shared_futex_queues[(r.address>>4)%256];
    struct list *head=(struct list*)queue;
    row.address=r.address;row.queue=(ULONG_PTR)queue;row.copy=r.copy;row.caller=r.caller;
    row.flags=4 | ((r.watch&2)?2:0); /* bit4: native queue/entry, guest32 caller */
    if(r.operation==1) {
        if(r.address && r.address-base>0x100000000ull-r.width)return STATUS_INVALID_PARAMETER;
        if(r.compare && r.compare-base>0x100000000ull-r.width)return STATUS_INVALID_PARAMETER;
        struct md_address_entry entry={{0},addr,(DWORD)(ULONG_PTR)teb->ClientId.UniqueThread,r.watch};
        ULONGLONG av=0,bv=0;NTSTATUS status;LARGE_INTEGER timeout;timeout.QuadPart=r.timeout;
        row.entry=(ULONG_PTR)&entry;row.width=r.width;
        if(r.watch&1){row.event=1;md_address_observe(&row);}
        md_address_lock(&queue->lock);
        int equal=md_address_compare(addr,(const void*)(ULONG_PTR)r.compare,r.width,&av,&bv);
        if(equal){if(!head->next)list_init(head);list_add_tail(head,&entry.entry);}
        md_address_unlock(&queue->lock);
        row.compare_value=bv;row.observed_value=av;row.flags|=1;
        if(!equal){if(r.watch&1){row.event=3;row.status=STATUS_SUCCESS;md_address_observe(&row);}return STATUS_SUCCESS;}
        if(r.watch){
            if(r.watch&2){struct madeira_loader_wait_observation timing=row;timing.event=8;timing.compare_value=r.timeout_present?r.timeout:0;md_address_observe(&timing);}
            row.event=2;md_address_observe(&row);
        }
        status=NtWaitForAlertByThreadId(addr,r.timeout_present?&timeout:NULL);
        /* Join even after a timeout or unrelated alert. A cleared addr alone
         * does not establish that the selecting waker is done with this node. */
        md_address_lock(&queue->lock);
        if(entry.addr)list_remove(&entry.entry);
        md_address_unlock(&queue->lock);
        if(r.watch){row.event=3;row.status=status;md_address_observe(&row);}
        return status==STATUS_ALERTED?STATUS_SUCCESS:status;

    }
    if(!addr)return STATUS_SUCCESS;
    /* Same FIFO selection as the PE producers. Remove under lock, alert
     * outside it. A pending native alert closes wake-before-park races. */
    HANDLE tids[256];unsigned count=0;
    struct md_address_entry *e,*next;
    md_address_lock(&queue->lock);
    if(!head->next)list_init(head);
    LIST_FOR_EACH_ENTRY_SAFE(e,next,head,struct md_address_entry,entry) {
        if(e->addr!=addr)continue;
        e->addr=NULL;list_remove(&e->entry);
        if(count==ARRAY_SIZE(tids)){NtAlertMultipleThreadByThreadId(tids,count,NULL,NULL);count=0;}
        tids[count++]=(HANDLE)(ULONG_PTR)e->tid;
        if(r.operation==2)break;
    }
    md_address_unlock(&queue->lock);
    row.event=r.operation==2?5:6;row.target_tid=r.operation==2 && count?(ULONG_PTR)tids[0]:0;row.width=count;
    /* The observer selects only already tracked live addresses. No payload
     * read, formatting, I/O or observation occurs under the queue lock. */
    md_address_observe(&row);
    if(count)NtAlertMultipleThreadByThreadId(tids,count,NULL,NULL);
    return STATUS_SUCCESS;
}
