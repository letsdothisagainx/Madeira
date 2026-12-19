#!/usr/bin/env python3
"""Exercise Madeira's real swap core on owned sparse files and 16 KiB ranges.

Wine's view and owner queries use the coverage fixture. The decommit fixture
adapts hole punching on Linux and can block or fail one native operation.
The opener uses a test pathname and modeled iOS file protection class.
The production allocator, route, mapping, splitting, copy-back, deferred
worker, punch and free-list code must agree on every offset.
"""
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

from private_receipt_link import optional_private_link

HERE = Path(__file__).resolve().parent
decommit = runpy.run_path(str(HERE / 'check-swap-decommit-remap.py'))
coverage = decommit['namespace']
helpers = decommit['HARNESS']
helpers = (helpers[:helpers.index('static void setup(')] +
           helpers[helpers.index('static int run_decommit('):helpers.index('static void check_live_layout(')])

FIXTURE = r'''
#include <sys/stat.h>
static void check_file(int fd)
{
    struct stat st;
    assert(!fstat(fd,&st) && st.st_size==(384LL<<20) && !st.st_nlink);
    assert(fcntl(fd,F_GETFD)==FD_CLOEXEC);
}
#define M (UINT64_C(1)<<20)
#define WIDTH (256*M)
#define TAG(i) ((uint64_t)(i)<<56)
#define START (WIDTH-4*P)
#define RW (PROT_READ|PROT_WRITE)
static struct file_view owner_view;
static void start(void)
{
    char path[]="master-XXXXXX";
    int fd=mkstemp(path);
    assert(fd>=0 && !close(fd));
    setenv("MADEIRA_SWAP_FILE",path,1);
    setenv("MADEIRA_SWAP_MB","6144",1);
    setenv("MADEIRA_SWAP_COVERAGE","wide",1);
    setenv("MADEIRA_SWAP_MIN_KB","64",1);
    ios_swap_init();
    assert(ios_swap_fd>=0 && ios_swap_wide && !ios_swap_broad);
    assert(!unlink(path));
    region_bytes=(size_t)1<<30;
    void *p=mmap(NULL,region_bytes+P,RW,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(p!=MAP_FAILED);
    uintptr_t base=((uintptr_t)p+P-1)&~(uintptr_t)(P-1);
    size_t lead=base-(uintptr_t)p;
    if(lead)assert(!munmap(p,lead));
    if(P>lead)assert(!munmap((void*)(base+region_bytes),P-lead));
    region=(char*)base;
    /* Darwin ASan can place this owned mapping on either fixed JIT address
     * of check-swap-coverage's synthetic address space. Model those exclusions
     * relative to the fixture instead, away from the tested private interior. */
    ios_jit_pool_size_global=32*M;
    ios_jit_rx_base_global=region+896*M;
    ios_jit_rw_base_global=region+928*M;
    ios_fex_arena_base_unix=base+960*M;
    ios_fex_arena_end_unix=base+region_bytes;
    assert(!ios_swap_is_fexjit(base,128*M));
    assert(ios_swap_is_fexjit(base+896*M,P) && ios_swap_is_fexjit(base+928*M,P));
    assert(ios_swap_is_fexjit(base+960*M,P));
    coverage_cs2=1;
    owner_view=(struct file_view){region,region_bytes,3,coverage_owner,42,0,NULL,NULL};
    coverage_view=&owner_view;
}

static void file_value(int fd,off_t off,unsigned char value)
{
    unsigned char buf[P];
    assert(pread(fd,buf,P,off)==P && all_value(buf,P,value));
}

static void routes(void)
{
    off_t local=-1;
    assert(ios_swap_bank_count==24);
    for(unsigned at=896;at<=960;at+=32)
        assert(ios_swap_why(region+at*M,8*P,3,&owner_view)==IOS_SW_FEXJIT);
    for(unsigned i=0;i<24;i++){
        uint64_t raw=i*WIDTH, ref=ios_swap_route(region,8*P,raw);
        assert(ref==TAG(i+1)+raw && ios_swap_raw(ref)==raw);
        int fd=ios_swap_bank_location(ref,8*P,&local);
        assert(fd==ios_swap_bank_fds[i] && local==0 && fd>=0 && fd!=ios_swap_fd);
        check_file(fd);
        for(unsigned j=0;j<i;++j)assert(fd!=ios_swap_bank_fds[j]);
        assert(ios_swap_bank_location(ref+WIDTH-P,P,&local)==fd && local==WIDTH-P);
    }
    assert(ios_swap_bank_location(TAG(25),P,&local)<0);
    assert(ios_swap_bank_location(TAG(2)+WIDTH-P,P,&local)<0);
    assert(ios_swap_bank_location(TAG(1)+384*M-P,2*P,&local)<0);
    assert(ios_swap_bank_location(UINT64_MAX,P,&local)<0);
    /* A bad tag must never be interpreted as a request to use the master. */
    memset(region,0x41,P);
    assert(ios_ev_swap_map(region,P,RW,TAG(25))==MAP_FAILED);
    assert(ios_swap_punch_timed(TAG(25),P,"invalid",0)!=0 && !punch_calls);
    assert(all_value(region,P,0x41));
    assert(ios_swap_bank_location(TAG(1)+WIDTH+P,P,&local)==ios_swap_bank_fds[0] && local==WIDTH+P);
    assert(ios_swap_bank_location(WIDTH+P,P,&local)==ios_swap_fd && local==WIDTH+P);
    assert(ios_swap_route(region,128*M,START)==TAG(1)+START);
    assert(ios_swap_route(region,256*M,START)==START);
    unsigned exclusions[]={SEC_IMAGE,SEC_FILE,SEC_RESERVE,VPROT_SYSTEM,VPROT_EXEC,
                           VPROT_GUARD,VPROT_ARM64EC,VPROT_WRITEWATCH,VPROT_WRITECOPY,
                           VPROT_PLACEHOLDER,VPROT_FREE_PLACEHOLDER};
    for(unsigned i=0;i<ARRAY_SIZE(exclusions);i++) {
        owner_view.protect=3|exclusions[i];
        assert(ios_swap_route(region,8*P,START)==START);
    }
    owner_view.protect=3;
    assert(ios_swap_route(region+region_bytes-P,8*P,START)==START);
    ++coverage_owner;
    assert(ios_swap_route(region,8*P,START)==START);
    --coverage_owner;
    coverage_cs2=0;
    assert(ios_swap_route(region,8*P,START)==START);
    coverage_cs2=1;
    ios_swap_broad=1;
    assert(ios_swap_route(region,8*P,START)==START);
    ios_swap_broad=0;
    /* A non-private image still addresses the original vnode. */
    owner_view.protect=SEC_IMAGE;
    uint64_t img=ios_swap_image_take(8*P);
    assert(img==0);
    memset(region,0x81,8*P);
    assert(pwrite(ios_swap_fd,region,8*P,img)==8*P);
    assert(ios_swap_image_map(region,8*P,img) && ios_swap_ext[0].img && offset_at(region)==img);
    assert(all_value(region,8*P,0x81));
    file_value(ios_swap_fd,0,0x81);
    file_value(ios_swap_bank_fds[0],0,0);
}

static void commits(void)
{
    /* The same local offset on every vnode. Sparse logical padding between
     * ordinary 512 KiB guest commits is taken by the real offset allocator. */
    const size_t bytes=32*P;
    for(unsigned i=0;i<24;i++) {
        char *addr=region+i*bytes;
        assert(!ios_commit_existing_view(&owner_view,addr,bytes,PAGE_READWRITE));
        assert(offset_at(addr)==TAG(i+1)+i*WIDTH && zeroes(addr,bytes));
        memset(addr,i+1,P);
        assert(ios_swap_take(WIDTH-bytes)==i*WIDTH+bytes);
    }
    assert(ios_swap_take(P)==UINT64_MAX && ios_swap_bytes==24*bytes);
    for(unsigned i=0;i<24;i++) {
        char *addr=region+i*bytes;
        assert(!ios_commit_existing_view(&owner_view,addr,bytes,PAGE_READWRITE));
        assert(ios_swap_n==24 && all_value(addr,P,i+1));
        assert(!msync(addr,P,MS_SYNC));
        file_value(ios_swap_bank_fds[i],0,i+1);
        file_value(ios_swap_fd,i*WIDTH,0);
    }
}

static void pair(void)
{
    /* Logical allocation 1 straddles a bank boundary. Its tail must keep
     * using bank 1, including after a split. Allocation 2 uses bank 2. */
    assert(!ios_swap_take(START));
    memset(region,0x72,8*P);
    fixed_fail=1;
    assert(ios_swap_map(region,8*P,RW)==IOS_SW_MAPFAIL && fixed_fail==0);
    assert(!ios_swap_n && !ios_swap_bytes && !ios_swap_nfree && ios_swap_bump==START);
    assert(all_value(region,8*P,0x72));
    for(unsigned i=0;i<2;++i) {
        char *addr=region+i*8*P;
        ios_swap_reserve(addr,8*P,3,&owner_view);
        assert(ios_swap_n==i+1 && ios_swap_ext[i].resv);
        assert(offset_at(addr)==TAG(i+1)+START+i*8*P);
        assert(!mprotect(addr,8*P,RW) && zeroes(addr,8*P));
        memset(addr,i?0x73:0x36,8*P);
        assert(!msync(addr,8*P,MS_SYNC));
    }
    assert(ios_swap_bytes==16*P && ios_swap_bump==START+16*P);
    file_value(ios_swap_bank_fds[0],WIDTH+3*P,0x36);
    file_value(ios_swap_bank_fds[1],4*P,0x73);
    file_value(ios_swap_fd,WIDTH+3*P,0);
}

static void copyback(void)
{
    /* No worker. A copied interior beyond the boundary is retired
     * against the old fd. Raw offset reuse now selects a different fd. */
    ios_swap_release_range(region+4*P+4096,2*P-4096,1);
    assert(ios_swap_n==3 && ios_swap_bytes==14*P);
    assert(offset_at(region+4*P)==UINT64_MAX && offset_at(region+6*P)==TAG(1)+WIDTH+2*P);
    assert(ios_swap_nfree==1 && ios_swap_free[0].off==WIDTH && ios_swap_free[0].len==2*P);
    assert(all_value(region,8*P,0x36));
    file_value(ios_swap_bank_fds[0],WIDTH,0);
    file_value(ios_swap_bank_fds[0],WIDTH+2*P,0x36);
    assert(ios_swap_map(region+20*P,2*P,RW)==IOS_SW_BACKED);
    assert(offset_at(region+20*P)==TAG(2)+WIDTH && zeroes(region+20*P,2*P));
    memset(region+20*P,0x29,P);
    assert(!msync(region+20*P,P,MS_SYNC));
    file_value(ios_swap_bank_fds[1],0,0x29);
    assert(all_value(region,8*P,0x36) && all_value(region+8*P,8*P,0x73));
    assert(anon_mmap_fixed(region,22*P,RW,0)==region);
    ios_swap_release_range(region,22*P,0);
    assert(!ios_swap_n && !ios_swap_bytes && !ios_swap_nfree && ios_swap_bump==START);
}

static void replacement(int fail)
{
    punch_block=1;
    punch_fail=fail;
    assert(run_decommit(region+2*P,8*P));
    assert(!pthread_mutex_lock(&injection_lock));
    while(!punch_entered)assert(!pthread_cond_wait(&injection_cond,&injection_lock));
    assert(!pthread_mutex_trylock(&virtual_mutex));
    assert(ios_swap_decommit_remaps==1 && ios_swap_bytes==16*P && !ios_swap_nfree);
    assert(offset_at(region+2*P)==TAG(2)+START+16*P && zeroes(region+2*P,8*P));
    assert(all_value(region,2*P,0x36) && all_value(region+10*P,6*P,0x73));
    file_value(ios_swap_bank_fds[0],WIDTH+3*P,0x36);
    file_value(ios_swap_bank_fds[1],4*P,0x73);
    memset(region+2*P,0x52,8*P);
    assert(!pthread_mutex_unlock(&virtual_mutex));
    punch_release=1;
    assert(!pthread_cond_broadcast(&injection_cond));
    assert(!pthread_mutex_unlock(&injection_lock));
    wait_done(2);
    assert(!bad && ios_swap_punch_leaks==(unsigned)fail);
    /* Old pieces must merge as raw offsets on success. The first punch
     * fails in the quarantine case, so only the second is reusable. */
    assert(ios_swap_nfree==1 && ios_swap_free[0].off==START+(fail?8:2)*P &&
           ios_swap_free[0].len==(fail?2:8)*P);
    assert(free_overlaps(START+2*P,6*P)==!fail);
    file_value(ios_swap_bank_fds[0],WIDTH+3*P,fail?0x36:0);
    file_value(ios_swap_bank_fds[1],4*P,0);
    assert(all_value(region+2*P,8*P,0x52));
    assert(all_value(region,2*P,0x36) && all_value(region+10*P,6*P,0x73));
    size_t n=(fail?2:8)*P;
    assert(ios_swap_map(region+20*P,n,RW)==IOS_SW_BACKED && zeroes(region+20*P,n));
    assert(offset_at(region+20*P)==(fail?TAG(2)+START+8*P:TAG(1)+START+2*P));
}

static void rollback(void)
{
    /* An unsuccessful remap cannot publish its new offset or retire
     * the old one. Exercise failure and success of the in-place path. */
    fixed_fail=punch_fail=1;
    assert(!run_decommit(region+2*P,8*P) && !fixed_fail && !punch_fail);
    assert(all_value(region,8*P,0x36) && all_value(region+8*P,8*P,0x73));
    assert(ios_swap_bump==START+16*P && !ios_swap_nfree && ios_swap_n==2);
    fixed_fail=1;
    assert(run_decommit(region+2*P,8*P) && !fixed_fail);
    assert(!ios_swap_decommit_remaps && !ios_swap_nfree && ios_swap_bump==START+16*P);
    assert(zeroes(region+2*P,8*P));
    assert(all_value(region,2*P,0x36) && all_value(region+10*P,6*P,0x73));
    file_value(ios_swap_bank_fds[0],WIDTH+3*P,0);
    file_value(ios_swap_bank_fds[1],4*P,0);
}

int main(int argc,char **argv)
{
    assert(argc==2);
    const char *test=argv[1];
    setenv("MADEIRA_SWAP_PUNCH_DEFER",!strcmp(test,"copyback")?"0":"1",1);
    int partial=!strcmp(test,"partial");
    if(partial)setenv("TEST_MADEIRA_PARTIAL","1",1);
    else unsetenv("TEST_MADEIRA_PARTIAL");
    start();
    if(partial || !strcmp(test,"unavailable")){
#ifndef WITHOUT_OPENER
        extern void check_partial_rollback(void);
        assert(partial);
        check_partial_rollback();
#endif
        assert(!ios_swap_bank_count);
        assert(ios_swap_map(region,8*P,RW)==IOS_SW_BACKED && offset_at(region)==0);
        memset(region,0xb1,P);
        assert(!msync(region,P,MS_SYNC));
        file_value(ios_swap_fd,0,0xb1);
    }
    else if(!strcmp(test,"routes")) routes();
    else if(!strcmp(test,"commits"))commits();
    else {
        pair();
        if(!strcmp(test,"copyback"))copyback();
        else if(!strcmp(test,"rollback"))rollback();
        else replacement(!strcmp(test,"quarantine"));
    }
    assert(!munmap(region,region_bytes));
    for(unsigned i=0;i<ios_swap_bank_count;++i)assert(!close(ios_swap_bank_fds[i]));
    assert(!close(ios_swap_fd));
    printf("PASS owned swap banks %s\n",test);
    return 0;
}
'''

# Inject the platform-specific protection class queries, retaining real
# FD_CLOEXEC, mkstemp, ftruncate, unlink, close and all error handling.
PROVIDER = r'''
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifndef F_SETPROTECTIONCLASS
#define F_SETPROTECTIONCLASS 10001
#endif
#ifndef F_GETPROTECTIONCLASS
#define F_GETPROTECTIONCLASS 10002
#endif
static char madeira_swap_bank_template[PATH_MAX]="bank-XXXXXX";
static int madeira_swap_bank_protection=4;
static int opened[24],count;
static int bank_fcntl(int fd,int cmd,int value,...) {
    if(cmd==F_SETPROTECTIONCLASS) {
        assert(value==madeira_swap_bank_protection && count<24);
        opened[count++]=fd;
        return 0;
    }
    if(cmd==F_GETPROTECTIONCLASS) {
        if(count==4 && getenv("TEST_MADEIRA_PARTIAL"))return 1;
        return madeira_swap_bank_protection;
    }
    assert(cmd==F_SETFD);
    return fcntl(fd,cmd,value);
}
void check_partial_rollback(void) {
    assert(count==4);
    for(int i=0;i<count;i++)assert(fcntl(opened[i],F_GETFD)==-1 && errno==EBADF);
}
#define fcntl(...) bank_fcntl(__VA_ARGS__,0)
'''


def main():
    bridge = (HERE.parents[1] / 'app/Madeira/WineProcessBridge.m').read_text()
    start = bridge.index('int madeira_swap_open_bank(uint64_t bytes)\n{')
    factory = bridge[start:bridge.index('\n}', start)+2]
    cc = os.environ.get('CC', 'cc')
    with tempfile.TemporaryDirectory(prefix='madeira-swap-banks-') as directory:
        work = Path(directory)
        source, binary, opener = work / 'banks.c', work / 'test', work / 'open.c'
        opener.write_text(PROVIDER + factory + '\n')
        source.write_text(coverage['prelude'] + decommit['INJECT'] + coverage['core'] + helpers + FIXTURE)
        flags = ['-std=gnu11', '-O1', '-g', '-pthread', '-Wno-unused-function', '-Wno-unused-variable']
        if os.environ.get('MADEIRA_REMAP_SANITIZERS') == '1':
            flags += ['-fsanitize=address,undefined', '-fno-omit-frame-pointer']
        budget = coverage['write_budget_provider'](work)
        for provider, cases in [
                (['-DWITHOUT_OPENER'], ('unavailable',)),
                ([str(opener)], ('partial', 'routes', 'commits', 'copyback', 'replacement', 'quarantine', 'rollback'))]:
            subprocess.run([cc, *flags, str(source), *provider, str(budget), *optional_private_link(),
                            '-o', str(binary)], check=True, timeout=90)
            for case in cases:
                subprocess.run([str(binary), case], cwd=work, check=True, timeout=20)
                assert not any(work.glob('bank-*')), 'bank file was left linked'


if __name__ == '__main__':
    main()
