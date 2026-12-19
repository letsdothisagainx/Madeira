// Bounded Apple Silicon vnode pressure control. MD_BANK_FIXTURE uses extracted runtime producers.
// 12 logical streams x 1024 distinct 16 KiB test pages. Equal page counts
// at two spacings. No forced flushing during population or foreground phases.
#define _GNU_SOURCE 1
#define _DARWIN_C_SOURCE 1
#include <assert.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/vm_statistics.h>
#include <libproc.h>
#include <sys/sysctl.h>
#endif

enum { P=16384, M=1048576, N=12, COUNT=N*1024, HOT=32*M, BATCH=32 };
static unsigned char *blocks[N], *hot;
static int rep, files;
#ifndef MD_BANK_FIXTURE
static int fd[N];
#endif
static size_t span;
static unsigned long long ns(void) {
    struct timespec t;
    assert(!clock_gettime(CLOCK_MONOTONIC,&t));
    return (unsigned long long)t.tv_sec*1000000000+t.tv_nsec;
}
#ifdef MD_BANK_FIXTURE
// Adapters for application temp-file setup, live Wine private-view metadata,
// evidence hooks and churn notifications. The mapper, offset allocation,
// routing and page advice come from the tree selected by check-pager-banks.py.
#include <errno.h>
#include <string.h>
#define host_page_mask (P-1u)
#define ios_swap_now_ns ns
#define ios_swap_disk_used() 0ULL
#define ios_swap_free_add(...) abort()
#define ios_swap_churn_backed(...) ((void)0)
#define md_churn_replaced(...) ((void)0)
#define ios_runtime_begin(...) 0
#define ios_runtime_end(op,token) ((void)(token))
#define ios_evidence_begin(...) 0
#define ios_evidence_end(token,...) ((void)(token))
enum { SEC_FILE=1,SEC_IMAGE=2,SEC_RESERVE=4,VPROT_SYSTEM=8,VPROT_ARM64EC=16,
       VPROT_WRITEWATCH=32,VPROT_EXEC=64,VPROT_GUARD=128,VPROT_WRITECOPY=256,
       VPROT_PLACEHOLDER=512,VPROT_FREE_PLACEHOLDER=1024,VPROT_READ=2048,VPROT_WRITE=4096 };
static uint64_t ios_ev_extent_id,ios_ev_vm_generation;
static struct file_view {
    void *base;
    size_t size;
    unsigned protect;
    uint64_t ios_evidence_owner,ios_evidence_id;
} view;
static struct file_view *find_view(void *addr,size_t len) {
    return len<=view.size && (uintptr_t)addr-(uintptr_t)view.base<=view.size-len ? &view : NULL;
}
static int is_view_valloc(const struct file_view *v) { return v==&view; }
static int ios_cs2_current_private_owner(uint64_t owner) { return owner==1; }
#if !MD_BANK_CANDIDATE
extern int madeira_swap_open_bank(uint64_t bytes);
#endif
#include "banks.inc"

// Three retained private spans from the active interval. Exercise in
// address order, without claiming that every page was written on the phone.
static const struct {size_t at,bytes;} ranges[]={
    {160*M+4*P,1454*P},{185*M+16*P,432*P},{225*M+30*P,1954*P}
};
enum { VIEW_SIZE=1024*M, ACTIVE=60*M };
static unsigned char *arena,*active,*raw;
static size_t reserved;
static unsigned char *ordered(size_t i) {
    size_t offset=i*P;
    for(unsigned k=0;k<3;k++) {
        if(offset<ranges[k].bytes)return active+ranges[k].at+offset;
        offset-=ranges[k].bytes;
    }
    abort();
}
static void install(unsigned char *addr,size_t bytes) {
    size_t id=(addr-arena)/VIEW_SIZE;
    view=(struct file_view){arena+id*VIEW_SIZE,VIEW_SIZE,VPROT_READ|VPROT_WRITE,1,id+1};
    assert(find_view(addr,bytes));
    uint64_t start=ios_swap_bump;
    assert(ios_swap_map(addr,bytes,PROT_READ|PROT_WRITE)==IOS_SW_BACKED);
    struct ios_swap_extent *e=&ios_swap_ext[ios_swap_n-1];
    assert((void*)e->va==addr && e->len==bytes && ios_swap_bump==start+bytes);
#if MD_BANK_CANDIDATE
    off_t local=-1;
    assert(ios_swap_raw(e->off)==start && (e->off>>56)==1+(start>>28));
    assert(ios_swap_bank_location(e->off,bytes,&local)==ios_swap_bank_fds[start>>28]);
    assert((uint64_t)local==start%(256*M));
#else
    assert(e->off==start);
#endif
}
static void prepare(void) {
    ios_swap_wide=ios_swap_v2=1;
    ios_swap_logical=ios_swap_cap=UINT64_C(6)<<30;
    ios_swap_fd=madeira_swap_open_bank(ios_swap_cap);
#if MD_BANK_CANDIDATE
    ios_swap_banks_init();
    assert(ios_swap_bank_count==24);
    files=1+(int)(N*span/(256*M));
#else
    files=1;
#endif
    // 4 GiB virtual. Write one word per 16 KiB in 284 MiB of selected pages.
    reserved=(size_t)4*VIEW_SIZE+P;
    raw=mmap(NULL,reserved,PROT_NONE,MAP_PRIVATE|MAP_ANON,-1,0);
    assert(raw!=MAP_FAILED);
    arena=(void*)(((uintptr_t)raw+P-1)&~(uintptr_t)(P-1));
    active=arena+(size_t)3*VIEW_SIZE;
    const size_t chunk=span>128*M ? 128*M : span;
    for(unsigned i=0;i<N;i++) {
        blocks[i]=arena+i*span;
        for(size_t j=0;j<span;j+=chunk) install(blocks[i]+j,chunk);
    }
    hot=active;
    install(hot,HOT);
    for(unsigned k=0;k<3;k++)install(active+ranges[k].at,ranges[k].bytes);
    assert(ios_swap_n==N*span/chunk+4 && ios_swap_bytes==N*span+HOT+ACTIVE);
    assert(ios_swap_random_success==N*span/chunk+1 && ios_swap_normal_success==3);
#if MD_BANK_CANDIDATE
    assert(ios_swap_bank_maps==ios_swap_n && ios_swap_bank_bytes==ios_swap_bytes);
#endif
    printf("ROUTE rep=%d files=%d spanMB=%zu mapped=%u logical=%llu normal=%llu random=%llu\n",
        rep,files,span/M,ios_swap_n,ios_swap_bytes,(unsigned long long)ios_swap_normal_success,
        (unsigned long long)ios_swap_random_success);
}
static void finish(void) {
    for(unsigned i=0;i<ACTIVE/P;i++) {
        unsigned char *p=ordered(i);
        assert(atomic_load_explicit((_Atomic uint64_t*)p,memory_order_acquire)==((UINT64_C(2)<<32)|i));
        assert(p[P-1]==0);
    }
    for(unsigned i=0;i<ios_swap_n;i++) {
        const struct ios_swap_extent *e=&ios_swap_ext[i];
        int descriptor=ios_swap_fd;
        off_t local=(off_t)e->off;
#if MD_BANK_CANDIDATE
        descriptor=ios_swap_bank_location(e->off,e->len,&local);
#endif
        // Verify each logical extent reached its expected vnode.
        uint64_t value=0;
        assert(pread(descriptor,&value,sizeof(value),local)==sizeof(value));
        assert(value && !memcmp(&value,e->va,sizeof(value)));
    }
    assert(!munmap(raw,reserved));
#if MD_BANK_CANDIDATE
    for(unsigned i=0;i<24;i++)assert(!close(ios_swap_bank_fds[i]));
#endif
    assert(!close(ios_swap_fd));
}
#endif

struct stats {
    unsigned long long wall, user, kernel, faults, ins, writes, reads, phys, rss, ext;
};
static struct stats snapshot(void) {
    struct stats s={0};
    struct rusage r;
    assert(!getrusage(RUSAGE_SELF,&r));
    s.faults=r.ru_minflt+r.ru_majflt;
    s.ins=r.ru_majflt;
#ifdef __APPLE__
    thread_basic_info_data_t t;
    mach_msg_type_number_t n=THREAD_BASIC_INFO_COUNT;
    assert(thread_info(pthread_mach_thread_np(pthread_self()),THREAD_BASIC_INFO,(thread_info_t)&t,&n)==KERN_SUCCESS);
    s.user=(uint64_t)t.user_time.seconds*1000000+t.user_time.microseconds;
    s.kernel=(uint64_t)t.system_time.seconds*1000000+t.system_time.microseconds;
    struct rusage_info_v4 ri;
    assert(!proc_pid_rusage(getpid(),RUSAGE_INFO_V4,(rusage_info_t*)&ri));
    s.reads=ri.ri_diskio_bytesread;
    s.writes=ri.ri_diskio_byteswritten;
    task_vm_info_data_t info;
    n=TASK_VM_INFO_COUNT;
    assert(task_info(mach_task_self(),TASK_VM_INFO,(task_info_t)&info,&n)==KERN_SUCCESS);
    s.phys=info.phys_footprint;
    s.rss=info.resident_size;
    s.ext=info.external;
#ifdef MD_BANK_FIXTURE
    task_events_info_data_t events;
    n=TASK_EVENTS_INFO_COUNT;
    assert(task_info(mach_task_self(),TASK_EVENTS_INFO,(task_info_t)&events,&n)==KERN_SUCCESS);
    s.faults=events.faults;
    s.ins=events.pageins;
#endif
#else
    s.user=(uint64_t)r.ru_utime.tv_sec*1000000+r.ru_utime.tv_usec;
    s.kernel=(uint64_t)r.ru_stime.tv_sec*1000000+r.ru_stime.tv_usec;
    s.reads=r.ru_inblock*512;
    s.writes=r.ru_oublock*512;
#endif
    s.wall=ns();
    return s;
}
static int cmp(const void *a,const void *b) {
    uint64_t x=*(const uint64_t*)a,y=*(const uint64_t*)b;
    return (x>y)-(x<y);
}
static void emit(const char *phase,struct stats b,struct stats e,uint64_t *lat,size_t count) {
    qsort(lat,count,sizeof(*lat),cmp);
    printf("TRIAL rep=%d files=%d spanMB=%zu phase=%s batches=%zu elapsed-us=%llu kernel-us=%llu user-us=%llu p50-ns=%llu p95-ns=%llu max-ns=%llu faults=%llu pageins=%llu read-bytes=%llu write-bytes=%llu footprint=%llu resident=%llu external=%llu\n",
        rep,files,span/M,phase,count,(e.wall-b.wall)/1000,e.kernel-b.kernel,e.user-b.user,
        (unsigned long long)lat[count/2],(unsigned long long)lat[count*95/100],(unsigned long long)lat[count-1],
        e.faults-b.faults,e.ins-b.ins,e.reads-b.reads,e.writes-b.writes,e.phys,e.rss,e.ext);
}
static _Atomic uint64_t *at(size_t index) {
    size_t x=(index*4993u)%COUNT;  // permutation of all logical buckets
    return (void*)(blocks[x/1024]+(x%1024)*(span/1024));
}
static void dirty(void) {
#ifdef __APPLE__
    unsigned dirty=0,resident=0;
    for(size_t i=0;i<COUNT;i++) {
        integer_t status=0,refs=0;
        assert(mach_vm_page_query(mach_task_self(),(uintptr_t)at(i),&status,&refs)==KERN_SUCCESS);
        dirty+=!!(status & VM_PAGE_QUERY_PAGE_DIRTY);
        resident+=!!(status & VM_PAGE_QUERY_PAGE_PRESENT);
    }
    printf("PAGES rep=%d files=%d spanMB=%zu resident=%u dirty=%u\n",rep,files,span/M,resident,dirty);
#endif
}
static void write_run(const char *name,size_t start,size_t end,unsigned pass,int dense) {
    uint64_t lat[COUNT/BATCH];
    assert(end>start && end<=COUNT && !((end-start)%BATCH));
    size_t count=0;
    struct stats b=snapshot();
    for(size_t i=start;i<end;i+=BATCH) {
        uint64_t begin=ns();
        for(size_t j=i;j<i+BATCH;++j) {
            _Atomic uint64_t *p;
#ifdef MD_BANK_FIXTURE
            if(dense==2)p=(_Atomic uint64_t*)ordered(j);
            else
#endif
            p=dense ? (_Atomic uint64_t *)(hot+j*P) : at(j);
            atomic_store_explicit(p,((uint64_t)pass<<32)|j,memory_order_release);
        }
        lat[count++]=ns()-begin;
    }
    emit(name,b,snapshot(),lat,count);
}
static void trial(void) {
#ifdef MD_BANK_FIXTURE
    prepare();
#else
    for(int i=0;i<files;i++) {
        char path[1024];
        int len=snprintf(path,sizeof(path),"%s/madeira-swap-XXXXXX",getenv("TMPDIR")?getenv("TMPDIR"):"/tmp");
        assert(len>0 && (size_t)len<sizeof(path));
        fd[i]=mkstemp(path);
        assert(fd[i]>=0 && !unlink(path));
        assert(!ftruncate(fd[i],(off_t)(N/files*span+(i==0?HOT:0))));
    }
    for(int i=0;i<N;i++) {
        blocks[i]=mmap(NULL,span,PROT_READ|PROT_WRITE,MAP_SHARED,fd[i%files],(off_t)(i/files*span));
        assert(blocks[i]!=MAP_FAILED && !madvise(blocks[i],span,MADV_RANDOM));
    }
    hot=mmap(NULL,HOT,PROT_READ|PROT_WRITE,MAP_SHARED,fd[0],(off_t)(N/files*span));
    assert(hot!=MAP_FAILED && !madvise(hot,HOT,MADV_NORMAL));
#endif
    write_run("first",0,4096,1,0);
    write_run("middle",4096,8000,1,0);
    write_run("cross",8000,8512,1,0);
    write_run("late",8512,COUNT,1,0);
    write_run("dense",0,HOT/P,1,1);
    write_run("again",0,COUNT,2,0);
    write_run("repeat",0,COUNT,3,0);
    write_run("dense-repeat",0,HOT/P,2,1);
    dirty();
#ifdef MD_BANK_FIXTURE
    write_run("ordered",0,ACTIVE/P,1,2);
    write_run("ordered-repeat",0,ACTIVE/P,2,2);
#endif
    struct stats b=snapshot();
#ifdef MD_BANK_FIXTURE
    for(unsigned i=0;i<ios_swap_n;i++)assert(!msync(ios_swap_ext[i].va,ios_swap_ext[i].len,MS_SYNC));
#else
    for(unsigned i=0;i<N;i++)assert(!msync(blocks[i],span,MS_SYNC));
    assert(!msync(hot,HOT,MS_SYNC));
#endif
    struct stats e=snapshot();
    uint64_t latency=e.wall-b.wall;
    emit("explicit-sync",b,e,&latency,1);
    write_run("redirty",0,COUNT,4,0);
    write_run("dense-redirty",0,HOT/P,3,1);
    for(unsigned i=0;i<COUNT;i++) {
        assert(atomic_load_explicit(at(i),memory_order_acquire)==((UINT64_C(4)<<32)|i));
        assert(*((unsigned char*)at(i)+P-1)==0);
    }
    for(unsigned i=0;i<HOT/P;i++) {
        assert(atomic_load_explicit((_Atomic uint64_t*)(hot+i*P),memory_order_acquire)==((UINT64_C(3)<<32)|i));
        assert(hot[(i+1)*P-1]==0);
    }
#ifdef MD_BANK_FIXTURE
    finish();
#else
    for(int i=0;i<N;i++)assert(!munmap(blocks[i],span));
    assert(!munmap(hot,HOT));
    for(int i=0;i<files;i++)assert(!close(fd[i]));
#endif
}
#ifdef MD_BANK_FIXTURE
int main(int argc,char **argv) {
    assert(argc==3);
    rep=atoi(argv[1]);
    span=(size_t)atoi(argv[2])*M;
    assert(rep>=0 && (span==256*M || span==64*M));
#else
int main(void) {
#endif
    setvbuf(stdout,NULL,_IOLBF,0);
#ifdef __APPLE__
    assert(sysconf(_SC_PAGESIZE)==P);
    uint64_t mem=0;
    size_t len=sizeof(mem);
    assert(!sysctlbyname("hw.memsize",&mem,&len,NULL,0));
    printf("apple-physical=%llu\n",(unsigned long long)mem);
    len=sizeof(mem);
    if(!sysctlbyname("hw.memsize_usable",&mem,&len,NULL,0))printf("apple-usable=%llu\n",(unsigned long long)mem);
#endif
    for(int i=0;i<32;i++)(void)snapshot();
#ifdef MD_BANK_FIXTURE
    trial();
#else
    for(rep=0;rep<3;rep++)for(int variant=0;variant<2;variant++) {
        span=((rep+variant)%2?256u:64u)*M;
        for(int i=0;i<2;i++) {
            files=((rep+i)%2?N:1);
            trial();
        }
    }
#endif
    puts("PASS matching sparse and sequential stores, forced sync control and teardown");
}
