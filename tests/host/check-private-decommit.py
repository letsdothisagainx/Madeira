#!/usr/bin/env python3
"""Owned sparse-file reproduction of the private decommit -> growth admission path.

The actual Wine swap/commit/decommit bodies and native ledger run together.
Only Wine metadata, the thread identity, timer/census callbacks and available
memory are adapted. The graphics request sees modeled headroom. Real native
paging here exercises correctness, not a performance or phone savings claim.
"""
import os
from pathlib import Path
import subprocess
import tempfile

from private_debt_abi import write_debt_abi
from private_receipt_link import optional_swap_link

root = Path(__file__).resolve().parents[2]
extract = root / 'tests/host/check-swap-coverage.py'
ns = {'__file__': str(extract)}
exec(compile(extract.read_text().split("\nharness = r'''", 1)[0], str(extract), 'exec'), ns)
vm = ns['virt']
helpers = vm.split('/* private decommit begin */', 1)[1].split('/* private decommit end */', 1)[0]
decommit = ns['production_function']('static NTSTATUS decommit_pages_evidence_impl(')
prelude = ns['prelude'].replace('void *ios_fex_owner,*ios_cef_owner;',
                                'void *ios_fex_owner,*ios_cef_owner; uint64_t ios_private_lease,ios_private_generation;')
prelude += r'''
#include <sys/time.h>
#include <stdatomic.h>
#define VPROT_PRIVATE_ZERO 0x80
#define STATUS_NO_MEMORY (-2)
#define STATUS_ACCESS_DENIED (-3)
#define STATUS_INVALID_PARAMETER (-4)
#define STATUS_CONFLICTING_ADDRESSES (-5)
#define page_mask (page_size-1)
#define ROUND_SIZE(addr,size,mask) (((uintptr_t)(size)+((uintptr_t)(addr)&(mask))+(mask))&~(uintptr_t)(mask))
#define ROUND_ADDR(addr,mask) ((char *)((uintptr_t)(addr)&~(uintptr_t)(mask)))
struct ios_dc_census { unsigned long long dirty,swapped,mincore_res,resident,span,footprint; };
static void ios_dc_census_take(void *b,size_t n,struct ios_dc_census *c){ memset(c,0,sizeof(*c)); }
static int ios_is_arena_addr(void *b){ return 0; }
uintptr_t ios_jit_anon_alias_lookup(uintptr_t b){ return 0; }
static int ios_pool_live_overlap(uintptr_t b,size_t n,size_t *off,void **owner){ return 0; }
static unsigned char fixture_host_prot(const void *p){
    uintptr_t b=(uintptr_t)p&~host_page_mask;
    unsigned char v=0;
    for(size_t i=0;i<host_page_size;i+=page_size)
        v|=get_page_vprot((const void *)(b+i));
    return v;
}
#define get_host_page_vprot fixture_host_prot
static int ios_swap_overlaps(const void *,size_t);
static long ios_first_nonzero(const void *b,size_t n){
    assert(!ios_swap_overlaps(b,n));
    for(size_t i=0;i<n;i++) if(((unsigned char*)b)[i]) return (long)i;
    return -1;
}
static void set_page_vprot_bits(void *b,size_t n,unsigned set,unsigned clear){
    size_t start=((uintptr_t)b-(uintptr_t)coverage_view->base)/page_size;
    for(size_t i=0;i<n/page_size;i++)
        coverage_guest[start+i]=(coverage_guest[start+i]&~clear)|set;
}
static void kernel_writewatch_register_range(struct file_view *v,void *b,size_t n){}
static unsigned long long ios_swap_footprint_mb(void){ return 0; }
static unsigned long long ios_swap_disk_used(void){ return 0; }
static void ios_swap_cfg(int *mode,int *min_mb){ *mode=1; *min_mb=0; }
uint64_t native_available=UINT64_C(768)<<20,native_floor=UINT64_C(192)<<20,query_calls;
int budget_valid=1;
uintptr_t fixture_owner(void){ return coverage_owner; }
uint64_t fixture_lease(void){ return coverage_lease; }
extern int madeira_private_commit_budget(uint64_t *,uint64_t *);
extern void fixture_set_available(uint64_t);
extern uint64_t fixture_graphics_acquire(uint64_t);
extern void fixture_graphics_release(uint64_t);
'''
code = (prelude + ns['core'] + helpers +
        ns['production_function']('static size_t ios_decommit_zero_committed(') + decommit +
        (root / 'tests/host/fixtures/private-decommit.c').read_text())
with tempfile.TemporaryDirectory(prefix='madeira-decommit-') as tmp:
    work = Path(tmp)
    write_debt_abi(work, root)
    src = work / 'vm.c'
    src.write_text(code)
    common = ['-O1', '-g', '-pthread', '-Wall', '-Werror', '-Wno-unused-function',
              '-Wno-unused-variable', '-fsanitize=address,undefined',
              '-fno-omit-frame-pointer', '-fno-sanitize-recover=all']
    cxx = os.getenv('CXX', 'c++')
    # Only the provider uses the mock Mach headers. CPU operations use real
    # anonymous mappings, sparse file offsets, MAP_SHARED and native punches.
    subprocess.run([os.getenv('CC', 'cc'), '-std=gnu11', *common, '-c', str(src),
                    '-o', str(work/'vm.o')], check=True)
    subprocess.run([cxx, '-std=c++17', *common, '-I', str(work), '-I', str(root/'build/dxmt-ios'),
                    '-c', str(root/'tests/host/fixtures/private-budget-provider.cpp'),
                    '-o', str(work/'provider.o')], check=True)
    subprocess.run([cxx, *common, *optional_swap_link(), str(work/'vm.o'), str(work/'provider.o'),
                    '-o', str(work/'test')], check=True)
    subprocess.run([str(work/'test')], check=True, timeout=60, cwd=work,
                   env=dict(os.environ, MADEIRA_SWAP_PUNCH_DEFER='1', MADEIRA_SWAP_FILE=''))
