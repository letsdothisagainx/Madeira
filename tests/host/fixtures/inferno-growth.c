/* Compiled after the private-receipts fixture in each tree. Real mappings,
 * production commit caller and native controller. Availability, receipt
 * lifetimes and competing allocations below are controlled inputs. */
#define U(x) ((unsigned long long)(x))
#define DEBT UINT64_C(2048000)
#define FLOOR (192*M)
#define GPU (16*M)
static int baseline;
static const size_t sizes[] = {32*M, 64*M, 96*M, 128*M};

/* Dec 18, Inferno. Raw foreground availability between hooks 3678 and
 * 3679, in receipt order. The recorded memory counters are process-wide. */
static const uint64_t observed[] = {
    238831824, 240257232, 288852176, 288721104, 286247120, 286460112, 285264080,
    283691216, 284723408, 285149392, 284903632, 286836944, 287017144, 286673080,
    287639736, 286329016, 286148792, 286935224, 285935800, 286967992, 286460088,
    286148792, 285427896, 284068024, 292112568, 291735736, 291195064, 290736312,
    291195064, 290556088, 300533632, 318818152, 318441320, 317933416, 316311400,
    315672448, 314525568, 315377536, 314443648, 314771328, 315393920, 315426688,
    314804096, 315131776, 314525568, 314541952, 315475840, 314886016, 315017088,
    315082624, 314656640, 316163968, 316147584, 315705216, 314918784, 314328960,
    314410880, 313575296, 313984896, 313116544, 271976224, 290342688, 290375456,
    290735904, 290637600, 289900320, 290719520, 290211616, 289457952, 290391840,
    288622368, 288753464, 289507128, 288819000, 287606584, 288065336, 288180024,
    288261944, 288245560, 287852344, 287082296, 286951224, 287442744, 285984568,
    280954704, 268666704, 285214544,
};
_Static_assert(ARRAY_SIZE(observed)==87, "complete foreground history");

static const struct request {
    uint64_t id, raw, destination, upload;
} requests[] = {
    {27478, 207587608, 10485760, 65536},
    {27479, 207587608, 22020096, 65536},
    {27743, 189318824, 12288, 65536},
    {27744, 189302440, 676, 676},
    {27745, 200459944, 676, 676}
};

static void settle(uint64_t raw) {
    fixture_set_available(raw);
    assert(fixture_future_debt()==DEBT);
}

static unsigned graphics(unsigned count, uint64_t extra) {
    uint64_t retained=0;
    unsigned admitted=0;
    for (unsigned i=0; i<count; ++i) {
        const struct request *r=&requests[i];
        const uint64_t bytes=r->destination+r->upload, raw=r->raw+extra-retained;
        settle(raw);
        uint64_t token=fixture_graphics_acquire(bytes);
        assert(!!token==(raw>=FLOOR+DEBT+bytes));
        if (token) {
            fixture_graphics_release(token);
            // Conservative model. Keep every admitted charge across snapshots.
            retained+=bytes;
            ++admitted;
        }
    }
    return admitted;
}

static void graphics_limits(void) {
    uint64_t retained=0, need=0;
    assert(!graphics(ARRAY_SIZE(requests),0));
    for (unsigned i=0; i<ARRAY_SIZE(requests); ++i) {
        const struct request *r=&requests[i];
        assert(r->raw<FLOOR+r->destination+r->upload);
        retained+=r->destination+r->upload;
        uint64_t gap=FLOOR+DEBT+retained-r->raw;
        if (gap>need) need=gap;
        assert(graphics(i+1,need)==i+1 && graphics(i+1,need-1)<i+1);
        if (i==1 || i==4)
            printf("GRAPHICS variant=%s through=%llu recorded-grants=0 "
                   "retaining-all-extra-bytes=%llu\n",BENCH_VARIANT,U(r->id),U(need));
    }
}

static void renew(unsigned i) {
    uint64_t generation=contexts[i].v.ios_evidence_id;
    retire(i);
    remake(i,(size_t)1<<30);
    assert(contexts[i].v.ios_evidence_id!=generation);
}

/* Count actual guest coverage and check against the native file producer
 * and private receipt transfer. Probe both boundaries without populating
 * gigabytes of cold file pages. The Darwin pressure gate exercises payloads. */
static size_t place(unsigned i, size_t at, size_t bytes) {
    uint64_t before=mapped_bytes, held=fixture_private_debt();
    commit_at(i,at,bytes);
    size_t anon=0;
    for (size_t p=at; p<at+bytes; p+=P) {
        for (size_t j=p; j<p+P; j+=page_size) {
            assert(guest[j/page_size]&VPROT_COMMITTED);
            assert(file[j/page_size]==file[p/page_size]);
        }
        if (!file[p/page_size]) anon+=P;
    }
    assert(mapped_bytes-before+anon==bytes && fixture_private_debt()==held+anon);
    assert(MD_CHURN_GET(reservation_held)<=80*M && MD_CHURN_GET(ordinary_held)<=48*M);
    assert(MD_CHURN_GET(held)<=32*M);
    unsigned char *p=(unsigned char *)(reservation+at);
    assert(!p[0] && !p[bytes-1]);
    p[0]=0xfa;
    p[bytes-1]=0x6b;
    return anon;
}

// A test allocator returns a dead, completely private native interior to
// fresh owned storage. Verify retirement and duplicate-removal accounting.
static void release_private(unsigned i, size_t at, size_t len) {
    select_view(i);
    uintptr_t dead=reservation+at;
    uint64_t held=MD_CHURN_GET(reservation_held);
    assert(held>=len);
    for (size_t p=at; p<at+len; p+=page_size)
        assert(!file[p/page_size] && (guest[p/page_size]&VPROT_COMMITTED));
    memset(guest+at/page_size,0,len/page_size);
    assert(anon_mmap_fixed((void *)dead,len,PROT_READ|PROT_WRITE,0)==(void *)dead);
    md_churn_unmapped(dead,len,++now);
    md_churn_unmapped(dead,len,++now);
    assert(MD_CHURN_GET(reservation_held)==held-len);
}

static void startup(void) {
    settle(1024*M);
    // Model the retained ordinary lane including a 512 KiB medium-heap slice.
    select_view(0);
    for (unsigned i=0; i<5; ++i) {
        void *p=(void *)(reservation+i*4*M);
        struct file_view v={p,i==4 ? 8*M:4*M,3,0,owner,++now,NULL,NULL};
        fixture_lookup=&v;
        ios_swap_commit(p,i==4 ? M/2:4*M,3|VPROT_COMMITTED,&v,
                        i==4 ? IOS_SWAP_FRESH_SUBCOMMIT:IOS_SWAP_FRESH_VIEW);
        fixture_lookup=NULL;
    }
    assert(MD_CHURN_GET(ordinary_held)==17301504);
    // Three siblings with short mixed startup runs. This is a reproducer
    // of observed occupancy, not a reconstruction of uncaptured commits.
    for (unsigned i=1; i<=3; ++i) {
        commit_at(i,96*M,96*M);
        for (unsigned j=0; j<16; ++j) commit_at(i,192*M+j*M/2,M/2);
        place(i,200*M,i==3 ? 8*M:32*M);
    }
    release_private(1,96*M,8*P);
    assert(MD_CHURN_GET(reservation_held)==(baseline ? 79560704:20840448));
    assert(MD_CHURN_GET(growing_full)==(baseline ? 3u:1u));
    assert(MD_CHURN_GET(growing_bytes)==(baseline ? 72:8)*M);
    printf("STARTUP variant=%s ordinary=%llu reservation=%llu full=%llu full-bytes=%llu\n",
           BENCH_VARIANT,U(MD_CHURN_GET(ordinary_held)),U(MD_CHURN_GET(reservation_held)),
           U(MD_CHURN_GET(growing_full)),U(MD_CHURN_GET(growing_bytes)));
}

/* Replay raw snapshots, with and without earlier live occupants. Hold a
 * graphics credit as an additional pressure guard on alternating requests.
 * Every attempted mapping has its own fresh guest range. */
static void pressure_replay(void) {
    uint64_t held=MD_CHURN_GET(reservation_held), prior=fixture_private_debt();
    size_t pos=0;
    for (unsigned i=0; i<ARRAY_SIZE(observed); ++i) {
        size_t bytes=sizes[i%ARRAY_SIZE(sizes)];
        if (pos+bytes>1024*M) {
            renew(5);
            pos=0;
        }
        settle(observed[i]);
        uint64_t gpu=i%2 ? fixture_graphics_acquire(GPU):0;
        assert(!!gpu==i%2);
        uint64_t adjusted=0,floor=0;
        assert(madeira_private_commit_budget(&adjusted,&floor));
        assert(floor==FLOOR && adjusted+(gpu ? GPU:0)==observed[i]);
        assert(!md_churn_adaptive_room(owner,lease,contexts[5].v.ios_evidence_id,2,adjusted,floor));
        assert(!place(5,pos,bytes));
        pos+=bytes;
        if (gpu) fixture_graphics_release(gpu);
        assert(fixture_private_debt()==prior);
    }
    renew(5);
    printf("LOW variant=%s prior-reservation=%llu offers=%zu grants=0\n",
           BENCH_VARIANT,U(held),ARRAY_SIZE(observed));
}

static size_t train(unsigned i, int seed) {
    // Grow in one 1 GiB view. The first 448 MiB is followed by 256 fresh
    // 512 KiB commits. Vary budget after the first allocation to isolate
    // the effect of the seed and distinguish it from full-body coverage.
    settle((seed ? 695:300)*M);
    size_t placed=place(i,0,32*M);
    settle(300*M);
    commit_at(i,32*M,96*M);
    commit_at(i,128*M,128*M);
    commit_at(i,256*M,96*M);
    for (unsigned j=0; j<6; ++j) commit_at(i,(352+j*16)*M,16*M);
    for (unsigned j=0; j<256; ++j) commit_at(i,448*M+j*M/2,M/2);
    return placed;
}

static void healthy(unsigned i) {
    uint64_t prior=fixture_private_debt();
    const size_t at=576*M;
    for (unsigned k=0; k<ARRAY_SIZE(sizes); ++k) {
        size_t seed=train(i,1);
        assert(seed==(baseline ? 0:4*M));
        assert(fixture_private_debt()==prior+seed);
        settle(695*M);
        uint64_t token=fixture_graphics_acquire(GPU);
        assert(token);
        size_t anon=place(i,at,sizes[k]);
        uint64_t adjusted=0,floor=0;
        assert(madeira_private_commit_budget(&adjusted,&floor));
        assert(adjusted+GPU+anon==695*M && floor==FLOOR && fixture_future_debt()==DEBT);
        size_t next=place(i,832*M,32*M);
        assert(madeira_private_commit_budget(&adjusted,&floor));
        assert(adjusted+GPU+anon+next==695*M && fixture_future_debt()==DEBT);
        // No speculative prefix on >32 MiB in this already seeded lane.
        // One caller can use at most one full 32 MiB tranche.
        assert(anon==(!baseline && k==0 ? 32*M:0));
        assert(next==(!baseline && k!=0 ? 32*M:0));
        assert(*(unsigned char *)(reservation+at)==0xfa);
        assert(*(unsigned char *)(reservation+at+sizes[k]-1)==0x6b);
        printf("LATE variant=%s bytes=%zu seed=%zu anonymous=%zu external=%zu next32=%zu\n",
               BENCH_VARIANT,sizes[k],seed,anon,sizes[k]-anon,next);
        fixture_graphics_release(token);
        renew(i);
        assert(fixture_private_debt()==prior && fixture_future_debt()==DEBT);
    }
}

// The native mapper adapter refuses a 32 MiB replacement. Check rollback
// of all eight real receipt rows and successful admission on a later range. Exercise the retained
// anonymous decommit fallback separately from the sparse retirement path.
static void rollback_and_reuse(void) {
    const unsigned i=4;
    const size_t first=576*M, next=832*M, span=32*M;
    uint64_t before=fixture_private_debt();
    renew(1);
    renew(3);
    assert(fixture_private_debt()<before);
    settle(695*M);
    commit_at(1,96*M,96*M);
    before=fixture_private_debt();
    assert(!train(i,0));
    settle(695*M);
    uint64_t token=fixture_graphics_acquire(GPU);
    assert(token);
    uint64_t attempts=MD_CHURN_GET(private_attempts);
    uint64_t failures=MD_CHURN_GET(private_map_failures);
    native_refuse=1;
    assert(!place(i,first,span));
    native_refuse=0;
    assert(MD_CHURN_GET(private_attempts)==attempts+1);
    assert(MD_CHURN_GET(private_map_failures)==failures+1);
    assert(fixture_private_debt()==before && fixture_future_debt()==DEBT);
    assert(place(i,next,span)==span);
    uint64_t adjusted=0,floor=0;
    assert(madeira_private_commit_budget(&adjusted,&floor));
    assert(adjusted+GPU+span==695*M && fixture_future_debt()==DEBT);
    unsigned char *dead=(unsigned char *)(reservation+next);
    md_churn_zero_begin((uintptr_t)dead,span,view.ios_evidence_id);
    assert(ios_churn_decommit_zero(&view,dead,span)==dead);
    assert(fixture_future_debt()==DEBT+span);
    memset(guest+next/page_size,0,span/page_size);
    memset(dead,0xb5,span); // compatibility writes after decommit
    uint64_t old_maps=maps;
    uint64_t reuses=MD_CHURN_GET(reservation_reuses);
    commit_at(i,next,span);
    assert(maps==old_maps && MD_CHURN_GET(reservation_reuses)==reuses+1);
    assert(madeira_private_commit_budget(&adjusted,&floor));
    assert(fixture_private_debt()==before+span && fixture_future_debt()==DEBT);
    for (size_t p=0; p<span; ++p) assert(!dead[p]);
    assert(*(unsigned char *)(reservation+first)==0xfa);
    assert(*(unsigned char *)(reservation+first+span-1)==0x6b);
    fixture_graphics_release(token);
    renew(i);
    assert(fixture_private_debt()==before && fixture_future_debt()==DEBT);
    printf("REUSE variant=%s rollback=1 retired-peer=1 retained-zero-bytes=%zu\n",BENCH_VARIANT,span);
}

// No live large peers. Repeatedly retire and refill a 96 MiB file range in
// a single reservation lifetime before admitting an independent body.
static void turnover(void) {
    const unsigned i=4;
    const size_t at=32*M, bytes=96*M;
    renew(1);
    renew(2);
    renew(3);
    assert(!MD_CHURN_GET(reservation_held));
    assert(!train(i,0));
    unsigned char *dead=(unsigned char *)(reservation+at);
    for (unsigned cycle=0; cycle<5; ++cycle) {
        memset(guest+at/page_size,0,bytes/page_size);
        assert(anon_mmap_fixed(dead,bytes,PROT_READ|PROT_WRITE,0)==dead);
        md_churn_unmapped((uintptr_t)dead,bytes,++now);
        forget_extents((uintptr_t)dead,bytes);
        punch(fds[0],at,bytes);
        memset(file+at/page_size,0,bytes/page_size);
        assert(!place(i,at,bytes));
    }
    settle(695*M);
    assert(place(i,576*M,32*M)==32*M);
    settle(695*M);
    // Even if the first tranche is occupied, three independent active
    // reservations must still be able to establish their own priorities.
    for (unsigned peer=1; peer<=3; ++peer) {
        uint64_t held=MD_CHURN_GET(reservation_held);
        size_t seed=place(peer,96*M,96*M);
        // The older selector may still grant a small legacy slice.
        assert(MD_CHURN_GET(reservation_held)-held==(baseline ? 0:4*M));
        assert(seed==(baseline ? (peer==1 ? 32*M-legacy_bytes:0):4*M));
        for (unsigned j=0; j<16; ++j) commit_at(peer,192*M+j*M/2,M/2);
        size_t grant=place(peer,200*M,32*M);
        assert(grant==(peer==(baseline ? 1u:3u) ? 32*M:0));
    }
    if (!baseline) {
        // Independently refill the lane to the observed startup occupancy.
        // The candidate also refuses a body when the aggregate is too full.
        release_private(3,200*M,8*P);
        assert(MD_CHURN_GET(reservation_held)==79560704);
        settle(695*M);
        assert(!place(2,576*M,32*M));
        // Release the rest of that body. Only this new native retirement
        // makes another 32 MiB placement affordable. Preserve the neighbor.
        release_private(3,200*M+8*P,32*M-8*P);
        assert(place(2,832*M,32*M)==32*M);
        assert(*(unsigned char *)(reservation+576*M)==0xfa);
        printf("CAP variant=%s held=79560704 denied=1 retired=33554432 restored=33554432\n",
               BENCH_VARIANT);
    }
    settle(695*M);
    for (unsigned peer=1; peer<=3; ++peer) renew(peer);
    renew(i);
    assert(!MD_CHURN_GET(reservation_held));
    // Same application, new view. A stale turnover hint would permit
    // another full request here with only the new lifetime's initial run.
    assert(!train(i,0));
    settle(695*M);
    size_t grant=place(i,576*M,32*M);
    assert(grant==(baseline ? 32*M:4*M));
    settle(695*M);
    printf("TURNOVER variant=%s isolated=33554432 fresh-lifetime=%zu\n",BENCH_VARIANT,grant);
}

int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    baseline=!strcmp(BENCH_VARIANT,"installed");
    setup(0);
    fixture_set_available(2048*M);
    assert(!fixture_future_debt());
    md_churn_private_rearm_range((uintptr_t)legacy,DEBT,1000);
    assert(fixture_future_debt()==DEBT);
    graphics_limits();
    pressure_replay();
    startup();
    pressure_replay();
    healthy(4);
    rollback_and_reuse();
    turnover();
    for (unsigned i=0; i<6; ++i) {
        retire(i);
        assert(!close(contexts[i].fd) && !unlink(contexts[i].name));
    }
    assert(!munmap(legacy,32*M));
    md_churn_unmapped((uintptr_t)legacy,32*M,++now);
    assert(!MD_CHURN_GET(adaptive_held) && !MD_CHURN_GET(held));
    assert(!fixture_private_debt() && !fixture_future_debt() && !ios_swap_n);
    return 0;
}
