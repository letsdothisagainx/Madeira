// Bounded Apple Silicon vnode pressure control, not app traces or a production benchmark.
// 12 logical streams x 1024 distinct 16 KiB test pages. Only spacing changes
// between controls. No forced flushing during population or foreground phases.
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
static int fd[N], rep, files;
static size_t span;
static unsigned long long ns(void) {
    struct timespec t;
    assert(!clock_gettime(CLOCK_MONOTONIC,&t));
    return (unsigned long long)t.tv_sec*1000000000+t.tv_nsec;
}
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
            _Atomic uint64_t *p=dense ? (_Atomic uint64_t *)(hot+j*P) : at(j);
            atomic_store_explicit(p,((uint64_t)pass<<32)|j,memory_order_release);
        }
        lat[count++]=ns()-begin;
    }
    emit(name,b,snapshot(),lat,count);
}
static void trial(void) {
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
    write_run("first",0,4096,1,0);
    write_run("middle",4096,8000,1,0);
    write_run("cross",8000,8512,1,0);
    write_run("late",8512,COUNT,1,0);
    write_run("dense",0,HOT/P,1,1);
    write_run("again",0,COUNT,2,0);
    write_run("repeat",0,COUNT,3,0);
    write_run("dense-repeat",0,HOT/P,2,1);
    dirty();
    struct stats b=snapshot();
    for(unsigned i=0;i<N;i++)assert(!msync(blocks[i],span,MS_SYNC));
    assert(!msync(hot,HOT,MS_SYNC));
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
    for(int i=0;i<N;i++)assert(!munmap(blocks[i],span));
    assert(!munmap(hot,HOT));
    for(int i=0;i<files;i++)assert(!close(fd[i]));
}
int main(void) {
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
    for(rep=0;rep<3;rep++)for(int variant=0;variant<2;variant++) {
        span=((rep+variant)%2?256u:64u)*M;
        for(int i=0;i<2;i++) {
            files=((rep+i)%2?N:1);
            trial();
        }
    }
    puts("PASS matching sparse and sequential stores, forced sync control and teardown");
}
