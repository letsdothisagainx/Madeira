/* Compiled after the extracted VM producer. All addresses are owned RW data. */
#define MiB ((size_t)1<<20)
#define H ((size_t)MD_CHURN_PAGE)
#define G ((size_t)4096)
#define span_bytes (48*MiB)
#define file_bytes (256*MiB)
static char *region;
static struct file_view view;
static uint64_t generation;
static uint64_t held(void)
{
    uint64_t b=madeira_private_commit_reserved();
    assert(b==MD_CHURN_GET(held)+MD_CHURN_GET(adaptive_held));
    return b;
}
static uint64_t future(void) { return madeira_private_commit_unmaterialized(); }
static void bytes(size_t offset,size_t len,unsigned char value)
{
    for(size_t i=0;i<len;i++)assert((unsigned char)region[offset+i]==value);
}
static void check_extents(void)
{
    size_t total=0;
    for(unsigned i=0;i<ios_swap_n;i++) {
        const struct ios_swap_extent *a=&ios_swap_ext[i];
        assert(a->len && !((a->off|a->len|(uintptr_t)a->va)&(H-1)));
        assert(a->off+a->len<=file_bytes);
        total+=a->len;
        for(unsigned j=0;j<i;j++) {
            const struct ios_swap_extent *b=&ios_swap_ext[j];
            assert(a->va+a->len<=b->va || b->va+b->len<=a->va);
            assert(a->off+a->len<=b->off || b->off+b->len<=a->off);
        }
    }
    assert(total==ios_swap_bytes);
}
static void fresh(void)
{
    assert(!held() && !future() && !ios_swap_n);
    memset(coverage_guest,0,sizeof(coverage_guest));
    view=(struct file_view){.base=region,.size=span_bytes,.protect=3,
                            .ios_evidence_owner=coverage_owner,.ios_evidence_id=++generation};
    coverage_view=&view;
    coverage_cs2=1;
    coverage_lease++;
    fixture_set_available(768*MiB);
}
static void close_lifetime(void)
{
    check_extents();
    assert(anon_mmap_fixed(region,span_bytes,PROT_READ|PROT_WRITE,0)==region);
    ios_swap_release_range(region,span_bytes,0);
    md_churn_unmapped((uintptr_t)region,span_bytes,ios_swap_now_ns());
    assert(!held() && !future() && !ios_swap_bytes && !ios_swap_n);
}
static void commit(size_t at,size_t len)
{
    assert(!ios_private_recommit(&view,region+at,len,PAGE_READWRITE));
    assert(!ios_commit_existing_view(&view,region+at,len,PAGE_READWRITE));
    uint64_t h,f;
    assert(madeira_private_commit_budget(&h,&f) && f==192*MiB);
    check_extents();
}
static void decommit(size_t at,size_t len)
{
    assert(!decommit_pages_evidence_impl(&view,region+at,len));
    check_extents();
}
static void paired(int installed)
{
    fresh();
    const size_t hot=2*MiB, cold=40*MiB;
    commit(0,hot);
    for(size_t i=0;i<cold;i+=4*MiB)commit(hot+i,4*MiB);
    assert(held()==hot+cold && !future());
    memset(region,0x72,hot+cold);
    /* 6e4144f8's exact non-reservation, aligned non-alias decommit branch
     * calls the same producers, without the new sparse transition. */
    for(unsigned i=0;i<2;i++){
        size_t off=i?hot:0,n=i?cold:hot;
        if(installed){
            md_churn_zero_begin((uintptr_t)region+off,n,view.ios_evidence_id);
            assert(!ios_swap_punch_resv(region+off,n));
            ios_swap_release_range(region+off,n,0);
            assert(ios_churn_decommit_zero(&view,region+off,n)==region+off);
            set_page_vprot_bits(region+off,n,0,VPROT_COMMITTED);
        } else decommit(off,n);
        bytes(off,n,0);
        memset(region+off,0xa5,n); /* RW compatibility writes after decommit */
    }
    bytes(0,hot,0xa5); /* unrelated decommit cannot evict/revisit the hot range */
    assert(future()==held() && held()==(installed?hot+cold:hot));
    assert(ios_swap_bytes==(installed?0:cold));
    if(!installed) assert(MD_CHURN_GET(sparse_retired_bytes)==cold);
    fixture_set_available(253806704);
    uint64_t token=fixture_graphics_acquire(16842752);
    assert((token!=0)==!installed);
    printf("%s synthetic 42 MiB decommit: held=%llu U=%llu file=%llu; request 25552 %s under modeled H\n",
           installed?"6e4144f8":"candidate",(unsigned long long)held(),(unsigned long long)future(),
           ios_swap_bytes,token?"admitted":"refused");
    if(token)fixture_graphics_release(token);
    if(!installed){
        fixture_set_available(768*MiB);
        uint64_t reuses=MD_CHURN_GET(retained_reuses);
        commit(0,hot);
        assert(MD_CHURN_GET(retained_reuses)==reuses+1);
        bytes(0,hot,0);
        bytes(hot,cold,0xa5);
        fixture_set_available(253806704);
        commit(hot,cold);
        bytes(hot,cold,0);
    }
    close_lifetime();
}
static void partial(void)
{
    fresh();
    commit(0,4*MiB);
    memset(region,0x61,4*MiB);
    decommit(G,G);
    assert(!future() && held()==4*MiB);
    bytes(0,G,0x61); bytes(G,G,0); bytes(2*G,H-2*G,0x61);
    commit(G,G);
    memset(region,0xb2,4*MiB);
    decommit(G,4*MiB-2*G);
    bytes(0,G,0xb2); bytes(G,4*MiB-2*G,0); bytes(4*MiB-G,G,0xb2);
    assert(!future() && held()==2*H && ios_swap_bytes==4*MiB-2*H);
    memset(region+H,0xa7,4*MiB-2*H);
    commit(MiB,MiB);
    bytes(MiB,MiB,0); bytes(H,MiB-H,0xa7); bytes(2*MiB,2*MiB-H,0xa7);
    memset(region+MiB,0x42,MiB);
    commit(G,4*MiB-2*G);
    bytes(0,G,0xb2); bytes(G,MiB-G,0); bytes(MiB,MiB,0x42);
    bytes(2*MiB,2*MiB-G,0); bytes(4*MiB-G,G,0xb2);
    close_lifetime();
    puts("PASS partial 4 KiB disjoint edges, exact 16 KiB bitmap retirement, RW poison, live sibling and mixed recommit");
}
static void mixed(void)
{
    fresh();
    commit(0,4*MiB);commit(5*MiB,4*MiB);
    fixture_set_available(254*MiB);
    commit(4*MiB,MiB);
    assert(held()==8*MiB && ios_swap_bytes==MiB);
    memset(region,0x53,9*MiB);
    decommit(0,9*MiB);
    assert(!held() && !future() && ios_swap_bytes==8*MiB);
    bytes(0,9*MiB,0);
    memset(region,0x64,4*MiB);memset(region+5*MiB,0x64,4*MiB);
    commit(0,9*MiB);
    bytes(0,9*MiB,0);
    close_lifetime();
    puts("PASS disjoint charged rows separated by ordinary file extent, low-headroom recommit");
}
static void unavailable(void)
{
    fresh();
    commit(0,4*MiB);
    uint64_t saved=ios_swap_logical;
    size_t taken=(size_t)ios_swap_bump;
    assert(!ios_swap_nfree);
    ios_swap_logical=taken; /* Ordinary offset exhaustion, no injected failure. */
    decommit(0,4*MiB);
    assert(held()==4*MiB && future()==4*MiB && !ios_swap_n);
    ios_swap_logical=saved;
    bytes(0,4*MiB,0);memset(region,0x98,4*MiB);
    commit(0,4*MiB);
    bytes(0,4*MiB,0);
    assert(held()==4*MiB && !future());
    close_lifetime();
    puts("PASS unavailable file offsets do not refund anonymous debt or break zero reuse");
}
/* The successful first replacement is irrevocable. The exhausted second
 * offset must instead leave every anonymous receipt covered by U. */
static void mixed_capacity(void)
{
    fresh();
    commit(0,4*MiB);commit(5*MiB,4*MiB);
    uint64_t old=ios_swap_logical, retired_before=MD_CHURN_GET(sparse_retired_bytes);
    uint64_t failed_before=MD_CHURN_GET(sparse_failures);
    assert(!ios_swap_nfree);
    ios_swap_logical=ios_swap_bump+4*MiB;
    decommit(0,9*MiB);
    ios_swap_logical=old;
    assert(ios_swap_bytes==4*MiB && held()==4*MiB && future()==4*MiB);
    assert(MD_CHURN_GET(sparse_failures)==failed_before+1);
    assert(MD_CHURN_GET(sparse_retired_bytes)==retired_before+4*MiB);
    bytes(0,9*MiB,0);
    memset(region,0x51,4*MiB);
    memset(region+5*MiB,0x52,4*MiB);
    commit(0,4*MiB);commit(5*MiB,4*MiB);
    bytes(0,9*MiB,0);
    assert(!future());
    close_lifetime();
    puts("PASS mixed success and offset exhaustion retain exactly one anonymous receipt and one parked extent");
}

static void fragmented(void)
{
    const size_t n=IOS_PRIVATE_PARK_RUNS+4, width=MiB/4;
    assert(n*2*width<=span_bytes);
    fresh();
    for(size_t i=0;i<n;i++)commit(i*2*width,width);
    assert(held()==n*width);
    /* Every other 256 KiB interval is reserved, never committed. */
    decommit(0,n*2*width);
    assert(ios_swap_n==IOS_PRIVATE_PARK_RUNS);
    assert(ios_swap_bytes==IOS_PRIVATE_PARK_RUNS*width);
    assert(held()==4*width && future()==held());
    for(size_t i=0;i<n;i++)
        assert(!ios_swap_overlaps(region+(2*i+1)*width,width));
    close_lifetime();
    puts("PASS bounded sparse replacements leave excess fragments charged and never-committed holes alone");
}

static void small(void)
{
    fresh();
    /* No partial host is parked or exposed to a second retirement. */
    for(unsigned i=0;i<8;i++)commit(i*MiB/2,MiB/2);
    memset(region,0x52,4*MiB);
    decommit(0,4*MiB);
    assert(ios_swap_bytes==4*MiB && !held() && !future());
    memset(region,0x21,4*MiB);
    assert(ios_private_recommit(&view,region,MiB,PAGE_WRITECOPY)==STATUS_INVALID_PAGE_PROTECTION);
    coverage_lease++;
    assert(ios_private_recommit(&view,region,MiB,PAGE_READWRITE)==STATUS_NO_MEMORY);
    coverage_lease--;
    view.ios_evidence_id++;
    assert(ios_private_recommit(&view,region,MiB,PAGE_READWRITE)==STATUS_NO_MEMORY);
    view.ios_evidence_id--;
    assert(ios_swap_bytes==4*MiB);
    bytes(0,4*MiB,0x21);
    commit(G,G);
    bytes(G,G,0);
    memset(region+G,0xba,G);
    memset(region+2*G,0x29,G); /* write through a still-dead sibling */
    commit(2*G,G);
    bytes(G,G,0xba);bytes(2*G,G,0);
    commit(0,MiB/4);
    bytes(0,G,0);bytes(G,G,0xba);bytes(2*G,MiB/4-2*G,0);
    bytes(MiB/4,4*MiB-MiB/4,0x21);
    close_lifetime();
    fresh();
    commit(0,4*MiB);
    decommit(0,4*MiB);
    memset(region,0xb4,4*MiB);
    decommit(0,4*MiB);
    bytes(0,4*MiB,0);
    memset(region,0x7f,4*MiB);
    commit(G,G);
    bytes(G,G,0);
    memset(region+G,0x55,G); /* committed sentinel */
    memset(region+3*G,0xca,G);
    commit(3*G,G);
    bytes(3*G,G,0);bytes(G,G,0x55);
    decommit(0,H);
    memset(region,0xef,H);
    commit(G,G);
    bytes(G,G,0);
    close_lifetime();
    puts("PASS adjacent 512 KiB grants, stale lease and generation rejection, repeated decommit and poisoned 4 KiB sibling commits");
}

/* Normal parallel dirtying on an independently owned mapping. It has no
 * access to the controlled headroom adapter, VM ledger or guest payload. */
static atomic_uint dirty_target, dirty_cycles;
static void *populate(void *unused)
{
    (void)unused;
    for(unsigned cycle=1;cycle<=8;cycle++){
        while(atomic_load(&dirty_target)<cycle)usleep(100);
        unsigned char *p=mmap(NULL,16*MiB,PROT_READ|PROT_WRITE,MAP_ANONYMOUS|MAP_PRIVATE,-1,0);
        assert(p!=MAP_FAILED);
        for(size_t i=0;i<16*MiB;i+=G)
            atomic_store_explicit((_Atomic unsigned char *)(p+i),cycle,memory_order_release);
        for(size_t i=0;i<16*MiB;i+=G)
            assert(atomic_load_explicit((_Atomic unsigned char *)(p+i),memory_order_acquire)==cycle);
        assert(!munmap(p,16*MiB));
        atomic_store(&dirty_cycles,cycle);
    }
    return NULL;
}
static void turnover(void)
{
    pthread_t worker;
    assert(!pthread_create(&worker,NULL,populate,NULL));
    for(unsigned i=1;i<=8;i++){
        fresh();
        commit(0,4*MiB);commit(4*MiB,4*MiB);
        uint64_t g=fixture_graphics_acquire(16*MiB);
        assert(g);
        atomic_store(&dirty_target,i);
        decommit(0,8*MiB);
        assert(!held() && !future() && ios_swap_bytes==8*MiB);
        memset(region,0x40+i,8*MiB);
        commit(0,8*MiB);
        bytes(0,8*MiB,0);
        while(atomic_load(&dirty_cycles)<i)usleep(100);
        fixture_graphics_release(g);
        close_lifetime();
    }
    assert(!pthread_join(worker,NULL));
    puts("PASS eight lifetimes with live graphics credit and 128 MiB cumulative concurrent dirty turnover");
}
static void exclusions(void)
{
    for(unsigned i=0;i<8;i++){
        fresh();
        commit(0,4*MiB);
        switch(i){
        case 0:view.ios_evidence_owner++;break;
        case 1:coverage_lease++;break;
        case 2:view.ios_evidence_id++;break;
        case 3:view.ios_flags=IOS_VIEW_QUARANTINED;break;
        case 4:coverage_alias=1;break; /* metadata exclusion, no JIT alias in this mapping */
        case 5:view.protect|=VPROT_GUARD;break;
        case 6:view.protect|=VPROT_EXEC;break;
        case 7:view.ios_fex_owner=&view;break;
        }
        decommit(0,4*MiB);
        assert(held()==4*MiB && !ios_swap_n);
        coverage_alias=0;
        close_lifetime();
    }
    puts("PASS mismatched process/lease/generation, quarantine, alias, guard, executable and FEX exclusions");
}
int main(void)
{
    assert(md_churn_private_receipts());
    char name[]="decommit-XXXXXX";
    ios_swap_fd=mkstemp(name);assert(ios_swap_fd>=0);
    assert(!unlink(name) && !ftruncate(ios_swap_fd,file_bytes));
    ios_swap_cap=ios_swap_logical=file_bytes;
    ios_swap_v2=ios_swap_wide=1;
    ios_swap_min=MD_CHURN_MIN;
    void *raw=mmap(NULL,span_bytes+H,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(raw!=MAP_FAILED);
    region=(char*)(((uintptr_t)raw+H-1)&~(uintptr_t)(H-1));
    size_t prefix=region-(char*)raw;
    if(prefix)assert(!munmap(raw,prefix));
    if(prefix<H)assert(!munmap(region+span_bytes,H-prefix));
    /* Under virtual_mutex, queued offsets never become available until a
     * real successful punch and the worker's post-punch return. */
    assert(!pthread_mutex_lock(&virtual_mutex));
    unavailable();
    paired(1);paired(0);
    partial();
    mixed();
    mixed_capacity();
    small();
    fragmented();
    turnover();
    exclusions();
    assert(!ios_swap_nfree && !ios_swap_punch_leaks);
    uint64_t queued=ios_swap_releases;
    assert(!pthread_mutex_unlock(&virtual_mutex));
    for(unsigned i=0;i<10000;i++){
        assert(!pthread_mutex_lock(&virtual_mutex));
        int done=ios_swap_pq_done>=queued;
        assert(!pthread_mutex_unlock(&virtual_mutex));
        if(done)break;
        usleep(1000);
    }
    assert(!pthread_mutex_lock(&virtual_mutex));
    assert(!ios_swap_bump && !ios_swap_nfree && !ios_swap_punch_leaks);
    assert(!munmap(region,span_bytes) && !close(ios_swap_fd));
    assert(!pthread_mutex_unlock(&virtual_mutex));
    puts("PASS real sparse-offset retirement and worker quarantine under VM serialization, no outstanding private debt");
}
