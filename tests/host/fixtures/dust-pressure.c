/* Shared payload for the two separately extracted production callers.
 * A retained, live startup population matches the Dec 19 census. Reconstruct
 * the observed lane totals, not the unknowable original commit sequence. */
#define U(x) ((unsigned long long)(x))
#define GPU (16*M)
#define FLOOR (192*M)
#define ORDINARY (21*M+M/4)
#define BODY (32*M)
#define FRAGMENT (M/2)

static void startup(void) {
    select_view(0);
    for(unsigned i=0;i<6;++i) {
        void *p=(void *)(reservation+i*8*M);
        size_t bytes=i==5 ? M+M/4 : 4*M;
        struct file_view v={p,i>=4 ? 8*M : bytes,3,0,owner,++now,NULL,NULL};
        fixture_lookup=&v;
        ios_swap_commit(p,bytes,3|VPROT_COMMITTED,&v,
                        i>=4 ? IOS_SWAP_FRESH_SUBCOMMIT : IOS_SWAP_FRESH_VIEW);
        fixture_lookup=NULL;
    }
    assert(MD_CHURN_GET(ordinary_held)==ORDINARY);
    for(unsigned i=1;i<=4;++i) commit_at(i,96*M,96*M);
    assert(MD_CHURN_GET(reservation_held)==16*M);
    for(unsigned i=3;i<=4;++i) {
        commit_at(i,0,96*M);
        for(unsigned j=0;j<64;++j) commit_at(i,(576+j)*M,FRAGMENT);
    }
    for(unsigned j=0;j<4;++j) commit_at(3,(192+j*8)*M,8*M);
    commit_at(4,192*M,BODY);
    assert(MD_CHURN_GET(reservation_held)==80*M);
    assert(MD_CHURN_GET(growing_full)==5 && MD_CHURN_GET(growing_bytes)==64*M);
    assert(MD_CHURN_GET(ordinary_held)==ORDINARY);
    assert(fixture_private_debt()==MD_CHURN_GET(held)+ORDINARY+80*M);
    population();
}

#ifdef __APPLE__
#include <mach/vm_statistics.h>
#endif

/* Physical pages are measured before correctness reads. File/guest flags
 * come from the adapter, counted once per complete 16 KiB host page. */
enum { DEEP=1, BULK, PIECES };
struct span { size_t at, len, stride; unsigned count; };
static const struct span spans[]={
    [DEEP]={0,96*M,0,1}, [BULK]={448*M,BODY,0,1},
    [PIECES]={832*M,FRAGMENT,M,64}
};

static size_t address(unsigned id,size_t offset) {
    const struct span *s=&spans[id];
    return s->at+offset/s->len*s->stride+offset%s->len;
}

static size_t bytes_of(unsigned id) {
    return spans[id].len*spans[id].count;
}

static void pages(unsigned id,const char *stage) {
#ifdef __APPLE__
    unsigned present=0,dirty=0;
    /* A subrange can be split or coalesced by Mach. Query each page
     * individually, with no reads from the measured payload. */
    for(size_t at=0;at<bytes_of(id);at+=P) {
        integer_t disposition=0,refs=0;
        assert(mach_vm_page_query(mach_task_self(),reservation+address(id,at),
                                 &disposition,&refs)==KERN_SUCCESS);
        present+=!!(disposition & VM_PAGE_QUERY_PAGE_PRESENT);
        dirty+=!!(disposition & VM_PAGE_QUERY_PAGE_DIRTY);
    }
    printf("REGION workload=%u stage=%s pages=%zu resident=%u dirty=%u\n",
        id,stage,bytes_of(id)/P,present,dirty);
#else
    (void)id; (void)stage;
#endif
}

static size_t private_bytes(unsigned id) {
    size_t total=0;
    for(size_t p=0;p<bytes_of(id);p+=P) {
        size_t at=address(id,p);
        for(size_t j=at;j<at+P;j+=page_size) {
            assert(guest[j/page_size]&VPROT_COMMITTED);
            assert(file[j/page_size]==file[at/page_size]);
        }
        if(!file[at/page_size]) total+=P;
    }
    return total;
}

static size_t place(unsigned id) {
    const struct span *s=&spans[id];
    select_view(id==BULK?4:3);
    workload=id;
    uint64_t lat[64], paid=fixture_private_debt(), external=mapped_bytes;
    hint_count=0;
    struct counters before=counters();
    for(unsigned n=0;n<s->count;++n) {
        uint64_t begin=ns();
        void *p=(void *)(reservation+s->at+s->stride*n);
        assert(!pthread_mutex_lock(&vm_lock));
        assert(!ios_commit_existing_view(&view,p,s->len,PAGE_READWRITE));
        assert(!pthread_mutex_unlock(&vm_lock));
        lat[n]=ns()-begin;
    }
    struct counters after=counters();
    result("commit",BODY,before,after,lat,s->count,0);
    size_t covered=private_bytes(id);
    assert(mapped_bytes-external+covered==BODY && fixture_private_debt()==paid+covered);
    assert(MD_CHURN_GET(ordinary_held)<=48*M && MD_CHURN_GET(reservation_held)<=80*M);
    assert(fixture_private_debt()==MD_CHURN_GET(adaptive_held)+MD_CHURN_GET(held));
    pages(id,"committed");
    return covered;
}

enum phase { ANIMATION, RETOUCH, SPARSE, SCATTERED, HOT, REDIRTY };
static const char *phases[]={"deep","deep-again","sparse","scattered","hot","redirty"};
static uint64_t tag(unsigned id,unsigned phase,size_t w) {
    return ((uint64_t)id<<56)|((uint64_t)(phase+1)<<48)|w;
}

/* Enumerate three bands of the earlier cold body, not just the handful of
 * exact captured addresses. Other stages cover independent fresh bodies. */
static size_t deep_offset(size_t n) {
    size_t p=(n*257)%(8*M/P);
    return (p*P+(p<5*M/P ? 27*M : p<6*M/P ? 39*M : 59*M))/8;
}

static void stores(unsigned id,enum phase phase) {
    size_t visits, width=1;
    if(phase<=RETOUCH) visits=8*M/P;
    else if(phase==SPARSE) visits=BODY/P/8;
    else if(phase==SCATTERED) visits=BODY/8;
    else {visits=BODY/P*8; width=8;}
    const unsigned chunks=128;
    uint64_t lat[chunks];
    workload=id;
    pthread_t worker;
    uint64_t initial=atomic_load(&pressure_cycles),warm=atomic_load(&pressure_bytes);
    atomic_store(&go,0); atomic_store(&stop,0); atomic_store(&fixture_pressure_start,0);
    assert(!pthread_create(&worker,NULL,pressure,NULL));
    atomic_store(&go,1);
    while(atomic_load(&pressure_cycles)==initial || atomic_load(&pressure_bytes)==warm) sched_yield();
    struct counters before=counters();
    atomic_store(&fixture_pressure_start,1);
    for(unsigned k=0;k<chunks;++k) {
        uint64_t begin=ns();
        for(size_t n=k*visits/chunks;n<(k+1)*visits/chunks;++n) {
            size_t start=phase<=RETOUCH ? deep_offset(n) :
                phase==SCATTERED ? (n*65537)%(BODY/8) : ((n*257)%(BODY/P))*(P/8);
            size_t pass=phase>=HOT ? n/(BODY/P) : 0;
            _Atomic uint64_t *p=(_Atomic uint64_t *)(reservation+address(id,start*8));
            for(size_t j=0;j<width;++j)
                atomic_store_explicit(p+j,tag(id,phase,start+j)+pass,memory_order_release);
        }
        lat[k]=ns()-begin;
    }
    struct counters after=counters();
    assert(!pthread_join(worker,NULL));
    struct counters drained=counters();
    ios_swap_fd=fds[0];
    assert(atomic_load(&pressure_cycles)-initial==8);
    pages(id,phases[phase]);
    result(phases[phase],bytes_of(id),before,after,lat,chunks,visits*width*8);
    // Separate inclusive row. Do not add this to the foreground counters.
    char label[64];
    assert(snprintf(label,sizeof(label),"%s-drained",phases[phase])<64);
    uint64_t elapsed=drained.wall-before.wall;
    result(label,bytes_of(id),before,drained,&elapsed,1,visits*width*8);
}

static void verify(unsigned id,enum phase phase) {
    if(phase<=RETOUCH) {
        for(size_t n=0;n<8*M/P;++n) {
            size_t w=deep_offset(n);
            assert(*(uint64_t *)(reservation+w*8)==tag(id,phase,w));
        }
    } else if(phase==SPARSE) {
        // Leave all unvisited pages cold until the scattered pass.
        for(size_t n=0;n<BODY/P/8;++n) {
            size_t w=((n*257)%(BODY/P))*(P/8);
            assert(*(uint64_t *)(reservation+address(id,w*8))==tag(id,phase,w));
        }
    } else {
        for(size_t w=0;w<BODY/8;++w) {
            uint64_t expected=phase>=HOT && (w%(P/8))<8 ?
                tag(id,phase,w)+7 : tag(id,SCATTERED,w);
            assert(*(uint64_t *)(reservation+address(id,w*8))==expected);
        }
    }
}

/* Controlled, explicit cleaning on this fixture's file spans only. Do not
 * infer spontaneous cleaning or storage writes from the result of msync. */
static void clean(unsigned id) {
    const struct span *s=&spans[id];
    uint64_t cleaned=0;
    struct counters before=counters();
    for(unsigned i=0;i<s->count;++i) {
        size_t first=s->at+i*s->stride, end=first+s->len;
        for(size_t at=first;at<end;) {
            if(!file[at/page_size]) {at+=P;continue;}
            size_t start=at;
            while(at<end && file[at/page_size]) at+=P;
            assert(!msync((void *)(reservation+start),at-start,MS_SYNC));
            cleaned+=at-start;
            atomic_fetch_add(&flushes,1);
        }
    }
    struct counters after=counters();
    assert(cleaned+private_bytes(id)==BODY);
    uint64_t elapsed=after.wall-before.wall;
    result("sync-control",BODY,before,after,&elapsed,1,0);
}

int main(int argc,char **argv) {
    assert(argc==3);
#ifdef __APPLE__
    assert(sysconf(_SC_PAGESIZE)==(long)P);
#endif
    setvbuf(stdout,NULL,_IOLBF,0);
    uint64_t raw=strtoull(argv[2],NULL,10);
    int reverse=!strcmp(argv[1],"fragments");
    worker_fd=!strcmp(argv[1],"isolated");
    setup(0);
    startup();
    fds[1]=contexts[5].fd;
    for(unsigned i=0;i<32;++i)(void)counters();
    fixture_set_available(raw);
    uint64_t debt=fixture_private_debt(), future=fixture_future_debt();
    uint64_t gpu=fixture_graphics_acquire(GPU), adjusted=0, floor=0;
    assert(gpu && madeira_private_commit_budget(&adjusted,&floor));
    assert(adjusted+GPU==raw && floor==FLOOR && future==0);
    size_t coverage[4]={0};
    for(unsigned i=0;i<2;++i) {
        unsigned id=(i==0)==reverse ? PIECES : BULK;
        coverage[id]=place(id);
    }
    assert(madeira_private_commit_budget(&adjusted,&floor));
    uint64_t granted=fixture_private_debt()-debt;
    assert(granted==coverage[BULK]+coverage[PIECES] && adjusted+granted+GPU==raw);
    assert(!fixture_future_debt() && floor==FLOOR);
    assert(!granted || adjusted>=2*floor);
    // A new independent texture-sized reservation fits, oversubscription fails.
    uint64_t second=fixture_graphics_acquire(32*M);
    assert(second && adjusted>=32*M+floor);
    assert(!fixture_graphics_acquire(adjusted-floor-32*M+1));
    fixture_graphics_release(second);
    printf("COVERAGE available=%llu adjusted=%llu gpu=%zu floor=%llu legacy=%llu "
           "initial-ordinary=%zu initial-growing=%zu bulk=%zu fragments=%zu "
           "external=%llu graphics-admitted=1 overcommit-admitted=0\n",
           U(raw),U(adjusted),GPU,U(floor),U(MD_CHURN_GET(held)),ORDINARY,80*M,
           coverage[BULK],coverage[PIECES],U(2*BODY-granted));

    select_view(4);
    assert(!private_bytes(DEEP));
    stores(DEEP,ANIMATION);
    verify(DEEP,ANIMATION);
    for(unsigned i=0;i<2;++i) {
        unsigned id=(i==0)==reverse ? PIECES : BULK;
        select_view(id==BULK?4:3);
        stores(id,SPARSE);
        verify(id,SPARSE);
        stores(id,SCATTERED);
        verify(id,SCATTERED);
        stores(id,HOT);
        verify(id,HOT);
        clean(id);
        stores(id,REDIRTY);
        verify(id,REDIRTY);
    }
    select_view(4);
    verify(DEEP,ANIMATION);
    stores(DEEP,RETOUCH);
    verify(DEEP,RETOUCH);
    verify(BULK,REDIRTY);
    select_view(3);
    verify(PIECES,REDIRTY);
    fixture_graphics_release(gpu);
    for(unsigned i=0;i<6;++i) {
        retire(i);
        assert(!close(contexts[i].fd) && !unlink(contexts[i].name));
    }
    assert(!munmap(legacy,32*M));
    md_churn_unmapped((uintptr_t)legacy,32*M,++now);
    assert(!MD_CHURN_GET(adaptive_held) && !MD_CHURN_GET(held) && !fixture_private_debt() && !ios_swap_n);
    puts("PASS contents-and-teardown");
    return 0;
}
