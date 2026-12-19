/* Same startup and ordinary mappings as dust-pressure.c. Only metadata,
 * owner, availability and injected refusals are fixtures. Both trees run
 * their own receipt controller, Wine commit caller and mapping producers. */
#define DEBT (20*M)
#define BULK_AT (384*M)
#define CENTER (BULK_AT+8*M)
#define SMALL_AT (672*M)
#define SMALL_VIEW 3
#define LARGE_VIEW 4

static uint64_t adjusted(void) {
    uint64_t available, floor;
    assert(madeira_private_commit_budget(&available,&floor) && floor==FLOOR);
    return available;
}

// A grant counts only when committed guest metadata, mapping producer,
// ordinary accounting and the real native receipts all agree.
static size_t place(unsigned i, size_t offset, size_t bytes) {
    uint64_t before=mapped_bytes, held=fixture_private_debt();
    commit_at(i,offset,bytes);
    size_t anon=0;
    for (size_t p=offset;p<offset+bytes;p+=P) {
        for (size_t q=p;q<p+P;q+=page_size) {
            assert(guest[q/page_size]==(VPROT_COMMITTED|VPROT_READ|VPROT_WRITE));
            assert(file[q/page_size]==file[p/page_size]);
        }
        if (!file[p/page_size]) anon+=P;
    }
    assert(mapped_bytes-before+anon==bytes && fixture_private_debt()==held+anon);
    assert(MD_CHURN_GET(held)==32*M && MD_CHURN_GET(reservation_held)==80*M);
    assert(MD_CHURN_GET(ordinary_held)<=48*M && MD_CHURN_GET(adaptive_held)<=128*M);
    unsigned char *b=(void *)(reservation+offset);
    assert(!b[0] && !b[bytes-1]);
    b[0]=0x23;
    b[bytes-1]=0xab;
    return anon;
}

static void guards(void) {
    fixture_set_available(516*M);
    uint64_t initial=fixture_private_debt();
    uint64_t attempts=MD_CHURN_GET(private_attempts);
#if DUST_CANDIDATE
    // The same history slot or base does not identify a lifetime. Check
    // this with both pools empty, before other denials could mask a bug.
    select_view(SMALL_VIEW);
    uint64_t gen=view.ios_evidence_id;
    assert(md_churn_backfill_room(owner,lease,gen,reservation,view.size,FRAGMENT)==FRAGMENT);
    assert(!md_churn_backfill_room(owner+1,lease,gen,reservation,view.size,FRAGMENT));
    assert(!md_churn_backfill_room(owner,lease+1,gen,reservation,view.size,FRAGMENT));
    assert(!md_churn_backfill_room(owner,lease,gen+64,reservation,view.size,FRAGMENT));
    assert(!md_churn_backfill_room(owner,lease,gen,reservation+P,view.size,FRAGMENT));
    assert(!md_churn_backfill_room(owner,lease,gen,reservation,view.size-P,FRAGMENT));
    assert(!md_churn_backfill_room(owner,lease,gen,reservation,view.size,FRAGMENT+1));
#endif
    // Cold peer, insufficient graphics-adjusted room, unavailable task
    // reading, foreign owner and alias. None can acquire new CPU receipts.
    assert(!place(1,256*M,BODY));
    assert(!place(2,256*M,FRAGMENT));
    uint64_t gpu=fixture_graphics_acquire(128*M);
    assert(gpu && adjusted()==388*M);
    assert(!place(LARGE_VIEW,256*M,BODY));
    assert(!place(SMALL_VIEW,256*M,FRAGMENT));
    fixture_graphics_release(gpu);
    budget_valid=0;
    assert(!place(LARGE_VIEW,288*M,BODY));
    budget_valid=1;
    alias=1;
    commit_at(SMALL_VIEW,260*M,FRAGMENT);
    alias=0;
    force_exec=1;
    commit_at(SMALL_VIEW,262*M,FRAGMENT);
    force_exec=0;
    uintptr_t prior=owner;
    owner++;
    commit_at(SMALL_VIEW,261*M,FRAGMENT);
    owner=prior;
    select_view(LARGE_VIEW);
    uint64_t old_maps=maps;
    protection_result=STATUS_INVALID_PAGE_PROTECTION;
    assert(ios_commit_existing_view(&view,(void *)(reservation+BULK_AT),BODY,PAGE_READWRITE)
           ==STATUS_INVALID_PAGE_PROTECTION);
    protection_result=0;
    assert(maps==old_maps && !guest[BULK_AT/page_size]);
    assert(MD_CHURN_GET(private_attempts)==attempts);
    assert(fixture_private_debt()==initial && fixture_future_debt()==DEBT);

    // Force the actual admission race deterministically. A GPU reservation
    // intervenes between the initial budget and final native acquisition.
    struct ios_churn_budget budget={0};
    assert(ios_churn_budget_query(&budget) && budget.available==516*M);
    gpu=fixture_graphics_acquire(128*M);
    uint64_t denied=MD_CHURN_GET(private_denied);
    assert(gpu && !ios_churn_adaptive_commit((void *)(reservation+BULK_AT),BODY,3,&view,owner,lease,&budget));
    assert(MD_CHURN_GET(private_denied)==denied+DUST_CANDIDATE);
    fixture_graphics_release(gpu);
    assert(maps==old_maps && fixture_private_debt()==initial && fixture_future_debt()==DEBT);

    // Fresh private map refusal cancels all prepared rows. File-backed
    // fallback is still committed, writable and initially zero.
    uint64_t failures=MD_CHURN_GET(private_map_failures);
    native_refuse=1;
    assert(!place(LARGE_VIEW,320*M,BODY));
    assert(!place(SMALL_VIEW,264*M,FRAGMENT));
    native_refuse=0;
    assert(MD_CHURN_GET(private_map_failures)==failures+2*DUST_CANDIDATE);
    for (unsigned i=0;i<MD_CHURN_VIEWS;i++) assert(!md_churn_views[i].prepared);
    assert(fixture_private_debt()==initial && fixture_future_debt()==DEBT);
    printf("GUARDS variant=%s stale-budget-refusals=%u rolled-back=%u\n",
           BENCH_VARIANT,DUST_CANDIDATE,2*DUST_CANDIDATE);
}

static void fill(void) {
    fixture_set_available(516*M);
    uint64_t gpu=fixture_graphics_acquire(GPU);
    assert(gpu);
    size_t body=place(LARGE_VIEW,BULK_AT,BODY);
    assert(body==DUST_CANDIDATE*16*M);
    for (size_t at=BULK_AT;at<BULK_AT+BODY;at+=P)
        assert((!file[at/page_size])==(DUST_CANDIDATE && at>=CENTER && at<CENTER+16*M));
    unsigned char *b=(void *)(reservation+BULK_AT);
    memset(b,0xfa,BODY);
    uint64_t before=fixture_private_debt(),old_maps=maps;
    commit_at(LARGE_VIEW,BULK_AT,BODY);  // already live and mixed
    assert(fixture_private_debt()==before && old_maps==maps);
    for (size_t p=0;p<BODY;p++) assert(b[p]==0xfa);
    size_t small=0;
    for (size_t i=0;i<16;i++) small+=place(SMALL_VIEW,SMALL_AT+i*M,FRAGMENT);
    assert(small==DUST_CANDIDATE*8*M);
    assert(!place(LARGE_VIEW,432*M,BODY));
    assert(!place(SMALL_VIEW,704*M,FRAGMENT));
    assert(adjusted()+GPU+small+body==516*M && fixture_future_debt()==DEBT);
    assert(MD_CHURN_GET(ordinary_held)==ORDINARY+body+small);
    fixture_graphics_release(gpu);
    uint64_t limit=adjusted()-FLOOR-DEBT;
    assert(!fixture_graphics_acquire(limit+1));
    gpu=fixture_graphics_acquire(limit);
    assert(gpu && adjusted()==FLOOR+DEBT);
    fixture_graphics_release(gpu);
    printf("COVERAGE variant=%s private-bulk=%zu private-fragments=%zu adjusted-graphics-limit=%llu\n",
           BENCH_VARIANT,body,small,U(limit));
}

#if DUST_CANDIDATE
static void retained(unsigned i, size_t at, size_t bytes) {
    select_view(i);
    unsigned char *b=(void *)(reservation+at);
    const uint64_t prior=fixture_private_debt(),availability=adjusted(),old_maps=maps;
    const uint64_t gen=view.ios_evidence_id, reuses=MD_CHURN_GET(retained_reuses);
    const unsigned char left=b[-1],right=b[bytes];
    md_churn_zero_begin((uintptr_t)b,bytes,gen);
    assert(ios_churn_decommit_zero(&view,b,bytes)==b);
    assert(fixture_future_debt()==DEBT+bytes);
    memset(guest+at/page_size,0,bytes/page_size);
    memset(b,0xb5,bytes); // Compatibility stores after MEM_DECOMMIT.
    assert(!md_churn_reuse_zero(owner+1,lease,gen,(uintptr_t)b,bytes,availability,FLOOR));
    assert(!md_churn_reuse_zero(owner,lease+1,gen,(uintptr_t)b,bytes,availability,FLOOR));
    assert(!md_churn_reuse_zero(owner,lease,gen+1,(uintptr_t)b,bytes,availability,FLOOR));
    if (bytes==FRAGMENT) {
        // Combine fresh 8 MiB with the retained tail in one larger
        // subcommit. Never buy a second receipt or file-map that tail.
        struct md_churn_large_range plan[MD_CHURN_LARGE_INTERVALS];
        const size_t prefix=8*M;
        assert(md_churn_large_ready_plan(owner,lease,gen,(uintptr_t)b-prefix,bytes+prefix,plan)==1);
        assert(plan[0].base==(uintptr_t)b && plan[0].bytes==bytes);
        assert(md_churn_reservation_zero(owner,lease,gen,(uintptr_t)b,bytes));
        assert(!md_churn_reservation_zero(owner,lease,gen,(uintptr_t)b-P,bytes+P));
        uint64_t previous=mapped_bytes;
        commit_at(i,at-prefix,bytes+prefix);
        assert(maps==old_maps+1 && mapped_bytes==previous+prefix);
        assert(file[(at-P)/page_size] && !file[at/page_size]);
    } else {
        commit_at(i,at,bytes);
        assert(maps==old_maps);
    }
    assert(MD_CHURN_GET(retained_reuses)==reuses+1);
    assert(fixture_private_debt()==prior && adjusted()==availability && fixture_future_debt()==DEBT);
    for (size_t p=0;p<bytes;p++) assert(!b[p]);
    assert(b[-1]==left && b[bytes]==right);
}

// Simulated successful native retirement. Issue a duplicate receipt too.
// Make the dead pages fresh before offering them for guest reuse.
static void remove_owned(size_t at,size_t len) {
    void *p=(void *)(reservation+at);
    uint64_t prior=fixture_private_debt();
    assert(anon_mmap_fixed(p,len,PROT_READ|PROT_WRITE,0)==p);
    md_churn_unmapped((uintptr_t)p,len,++now);
    md_churn_unmapped((uintptr_t)p,len,++now);
    memset(guest+at/page_size,0,len/page_size);
    assert(fixture_private_debt()==prior-len);
}

static void retirement(void) {
    retained(LARGE_VIEW,CENTER,16*M);
    retained(SMALL_VIEW,SMALL_AT,FRAGMENT);
    select_view(SMALL_VIEW);
    uintptr_t at=reservation+SMALL_AT;
    uint64_t gen=view.ios_evidence_id;
    struct md_churn_view *row=NULL;
    assert(md_churn_coverage(owner,lease,gen,at,FRAGMENT,0,&row)==1);
    assert(row && row->backfill && row->adaptive==1 && row->private_token);
    uint64_t token=row->private_token;
    assert(!md_churn_begin(owner,lease,gen,at,FRAGMENT,++now,1));
    ((unsigned char*)at)[FRAGMENT-1]=0x8f;
    remove_owned(SMALL_AT,FRAGMENT/2);
    assert(((unsigned char*)at)[FRAGMENT-1]==0x8f);
    assert(MD_CHURN_GET(backfill_small_held)==8*M-FRAGMENT/2);
    assert(!place(SMALL_VIEW,705*M,FRAGMENT)); // Only half a fragment free.
    remove_owned(SMALL_AT+FRAGMENT/2,FRAGMENT/2);
    assert(place(SMALL_VIEW,SMALL_AT,FRAGMENT)==FRAGMENT);
    uint64_t live=fixture_private_debt();
    madeira_private_commit_retire(token,owner,lease,gen,at,FRAGMENT);
    assert(fixture_private_debt()==live && MD_CHURN_GET(backfill_small_held)==8*M);
    assert(md_churn_coverage(owner,lease,gen,at,FRAGMENT,0,&row)==1 && row->private_token!=token);
    assert(*(unsigned char *)at==0x23);
    select_view(LARGE_VIEW);
    remove_owned(CENTER,16*M);
    assert(!MD_CHURN_GET(backfill_bulk_held));
    assert(place(LARGE_VIEW,480*M,BODY)==16*M);
    assert(*(unsigned char *)(reservation+BULK_AT)==0xfa);
    assert(*(unsigned char *)(reservation+BULK_AT+BODY-1)==0xfa);
    printf("REUSE variant=%s retained-bytes=%llu partial-refund=%llu stale-token-rejected=1\n",
           BENCH_VARIANT,U(16*M+FRAGMENT),U(FRAGMENT/2));
}
#endif

int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    setup(0);
    startup();
    fixture_set_available(516*M);
    md_churn_private_rearm_range((uintptr_t)legacy,DEBT,0);
    assert(fixture_future_debt()==DEBT);
    guards();
    fill();
#if DUST_CANDIDATE
    retirement();
#endif
    // Materialization transfers to physical charge on the next native query.
    assert(adjusted() >= 2*FLOOR && fixture_future_debt()==DEBT);
    for (unsigned i=0;i<6;i++) {
        retire(i);
        assert(!close(contexts[i].fd) && !unlink(contexts[i].name));
    }
    assert(!munmap(legacy,32*M));
    md_churn_unmapped((uintptr_t)legacy,32*M,++now);
    assert(!MD_CHURN_GET(held) && !MD_CHURN_GET(adaptive_held));
    assert(!fixture_private_debt() && !fixture_future_debt() && !ios_swap_n);
#if DUST_CANDIDATE
    assert(!MD_CHURN_GET(backfill_bulk_held) && !MD_CHURN_GET(backfill_small_held));
#endif
    printf("TEARDOWN variant=%s remaining=0\n",BENCH_VARIANT);
    return 0;
}
