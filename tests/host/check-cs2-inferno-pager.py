#!/usr/bin/env python3
"""Paired low-headroom file-fallback trials against installed d84e9a7c.

Use the late-reservation harness for the production commit path, native credit
protocol, MAP_SHARED mapping, advice, pressure and system counters. Identity,
Wine metadata, file-offset allocation, and OS budget inputs are adapters.
Real, bounded dirty turnover complements the modeled headroom. No attempt to
exhaust the runner. Process I/O includes the worker and cannot be assigned to
the measured store thread, a vnode or physical storage.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import statistics
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
INSTALLED = 'd84e9a7cd7f4faf8bfeb0ff570d7f42adafc1d0a'
M = 1 << 20
SIZES = (M // 2, 26 * M + M // 2, 32 * M, 64 * M, 96 * M, 128 * M)
LATE = runpy.run_path(str(ROOT / 'tests/host/check-cs2-late-reservation.py'))

# Observe the real syscall without overriding either producer's decision.
OBSERVER = r'''
static _Thread_local unsigned hint_count;
static _Thread_local uintptr_t hint_address;
static _Thread_local size_t hint_size;
static _Thread_local int hint_kind;
static int observed_madvise(void *p, size_t n, int advice) {
    int rc=madvise(p,n,advice);
    assert(!rc);
    ++hint_count; hint_address=(uintptr_t)p; hint_size=n; hint_kind=advice;
    return rc;
}
#define madvise observed_madvise
'''


def prepare(code):
    marker = 'static void ios_swap_private_pager_advice(void*,size_t);'
    assert code.count(marker) == 1
    code = code.replace(marker, OBSERVER + marker)
    # Only adapt the fixture's worker. Four 4 MiB slots stay RANDOM in both
    # variants. Their offsets (0..16 MiB) and addresses (512..528 MiB) are
    # disjoint from the foreground (256..384 and 576..960 MiB). Punch the same
    # fd we map, including in the second-vnode control.
    start, end = code.index('static void map_at('), code.index('extern uint64_t fixture_private_debt(')
    worker = code[start:end]
    assert worker.count('768*M+') == 3
    worker = worker.replace('768*M+', '0*M+').replace('32*M', '4*M')
    worker = worker.replace('fds[mode==1?1:0]', 'fds[worker_fd]')
    assert worker.count('else{ios_swap_fd=fds[0];') == 1
    worker = worker.replace('else{ios_swap_fd=fds[0];', 'else{ios_swap_fd=fds[worker_fd];')
    worker = worker.replace('map_at(b,4*M,1);', '''map_at(b,4*M,1);
 assert(hint_count==cycle+1 && hint_kind==MADV_RANDOM && hint_size==4*M);''')
    return code[:start] + 'static unsigned worker_fd;\n' + worker + code[end:]


WORKLOAD = r'''
    (void)scenario;
}

enum { SEQUENTIAL, SCATTERED, MIXED, REPEAT, REDIRTY, SPARSE };
static const char *stages[] = {"sequential","scattered","mixed","repeat-dirty","redirty-after-sync","sparse"};
static uint64_t tag(unsigned stage, size_t i) {
    return ((uint64_t)(stage+1)<<48) | i;
}

// Snapshot before verification and outside timed intervals. Only attribute
// page counts when the kernel returns exactly this mapping. These counts are
// instantaneous, not a measure of cumulative bytes cleaned by the pager.
static void region(unsigned stage, size_t at, size_t bytes, const char *when) {
#ifdef __APPLE__
    mach_vm_address_t address=reservation+at;
    mach_vm_size_t length=0;
    natural_t depth=0;
    vm_region_submap_info_data_64_t info={0};
    mach_msg_type_number_t count=VM_REGION_SUBMAP_INFO_COUNT_64;
    kern_return_t status=mach_vm_region_recurse(mach_task_self(),&address,&length,
        &depth,(vm_region_recurse_info_t)&info,&count);
    int exact=status==KERN_SUCCESS && !info.is_submap && address==reservation+at && length==bytes;
    printf("REGION stage=%s when=%s exact=%d external=%u resident=%u dirty=%u\n",
           stages[stage],when,exact,exact?(unsigned)info.external_pager:0u,
           exact?(unsigned)info.pages_resident:0u,exact?(unsigned)info.pages_dirtied:0u);
#else
    (void)stage; (void)at; (void)bytes; (void)when;
#endif
}

// Identical, aligned release stores. Sequential and scattered initialize
// every word, the latter with a permutation (65537 coprime to all sizes).
// Mixed writes full 16 KiB pages in permuted page order. Re-dirty the
// same hot lines of that body without changing the other live words.
static void stores(unsigned stage, size_t at, size_t bytes) {
    _Atomic uint64_t *dst=(_Atomic uint64_t *)(reservation+at);
    const size_t words=bytes/8, pages=bytes/P;
    // A separate sparse control touches an eighth of the pages on a fresh
    // mapping. Repeated trials cycle through all live pages eight times.
    const size_t visits=stage<REPEAT?pages:(stage==SPARSE?pages/8:pages*8);
    unsigned chunks=visits<256?(unsigned)visits:256;
    uint64_t lat[256]={0}, logical=stage<REPEAT?bytes:visits*(stage==SPARSE?8:64);
    size_t off=0;
    region(stage,at,bytes,"before");
    pthread_t worker;
    workload=stage;
    uint64_t initial=atomic_load(&pressure_cycles);
    uint64_t warm=atomic_load(&pressure_bytes);
    atomic_store(&go,0); atomic_store(&stop,0); atomic_store(&fixture_pressure_start,0);
    assert(!pthread_create(&worker,NULL,pressure,NULL));
    atomic_store(&go,1);
    while(atomic_load(&pressure_cycles)==initial || atomic_load(&pressure_bytes)==warm) sched_yield();
    struct counters before=counters();
    atomic_store(&fixture_pressure_start,1);
    for(unsigned k=0; k<chunks; ++k) {
        size_t lo=k*visits/chunks, hi=(k+1)*visits/chunks;
        uint64_t begin=ns();
        if(stage<=SCATTERED) {
            size_t stride=stage==SCATTERED?65537%words:1;
            for(size_t w=lo*(P/8);w<hi*(P/8);++w) {
                atomic_store_explicit(dst+off,tag(stage,off),memory_order_release);
                off+=stride;
                if(off>=words)off-=words;
            }
        } else {
            for(size_t p=lo;p<hi;++p) {
                size_t start=((p*257)%pages)*(P/8);
                size_t width=stage==MIXED?P/8:(stage==SPARSE?1:8);
                size_t pass=p/pages;
                for(size_t w=start;w<start+width;++w)
                    atomic_store_explicit(dst+w,tag(stage,w)+pass,memory_order_release);
            }
        }
        lat[k]=ns()-begin;
    }
    struct counters after=counters();
    assert(!pthread_join(worker,NULL));
    struct counters drained=counters();
    region(stage,at,bytes,"after");
    assert(atomic_load(&pressure_cycles)-initial==8);
    result(stages[stage],bytes,before,after,lat,chunks,logical);
    // Complete-worker totals are inclusive, never added to foreground totals.
    workload=stage+100;
    uint64_t total=drained.wall-before.wall;
    result("with-worker-drain",bytes,before,drained,&total,1,logical);
}

// Verification stays outside all measured intervals. Scan the two
// independent bodies again after neighboring dirty and writeback work.
static void verify(unsigned stage,size_t at,size_t bytes) {
    _Atomic uint64_t *dst=(_Atomic uint64_t *)(reservation+at);
    if(stage==SPARSE) {
        // Check both written and untouched pages, including trailing words.
        size_t pages=bytes/P;
        for(size_t i=0;i<pages;++i) {
            size_t start=((i*257)%pages)*(P/8);
            for(size_t w=start;w<start+P/8;++w) {
                uint64_t expected=(i<pages/8 && w==start)?tag(stage,start):0;
                assert(atomic_load_explicit(dst+w,memory_order_relaxed)==expected);
            }
        }
        return;
    }
    for(size_t w=0;w<bytes/8;++w) {
        uint64_t expected=stage<REPEAT?tag(stage,w):
            (w%(P/8)<8?tag(stage,w)+7:tag(MIXED,w));
        assert(atomic_load_explicit(dst+w,memory_order_relaxed)==expected);
    }
}

int main(int argc,char **argv) {
    assert(argc==4);
    size_t bytes=strtoull(argv[1],NULL,10);
    assert(bytes>=M/2 && bytes<=128*M && !(bytes%P));
    worker_fd=(unsigned)atoi(argv[2]); assert(worker_fd<=1);
    uint64_t raw=strtoull(argv[3],NULL,10);
    setup(0);
    select_view(0);
    fds[1]=contexts[1].fd;
    fixture_set_available(raw);
    uint64_t gpu=fixture_graphics_acquire(16*M), debt=fixture_private_debt();
    uint64_t adjusted=0,floor=0;
    assert(gpu && madeira_private_commit_budget(&adjusted,&floor));
    assert(floor==192*M && adjusted+16*M==raw && adjusted<2*floor);
    const size_t offsets[]={[SEQUENTIAL]=576*M,[SCATTERED]=704*M,[MIXED]=832*M,[SPARSE]=256*M};
    for(unsigned i=0;i<32;++i)(void)counters();
    for(unsigned stage=0;stage<=SPARSE;++stage) {
        if(!offsets[stage]) continue;
        size_t at=offsets[stage];
        uint64_t count=maps, prior=mapped_bytes;
        hint_count=0;
        commit_at(0,at,bytes);
        assert(fixture_private_debt()==debt && !fixture_future_debt());
        assert(maps==count+1 && mapped_bytes==prior+bytes);
        assert(hint_count==1 && hint_address==reservation+at && hint_size==bytes);
        assert(hint_kind==MADV_RANDOM || hint_kind==MADV_NORMAL);
        for(size_t p=at;p<at+bytes;p+=page_size)
            assert(file[p/page_size] && (guest[p/page_size]&VPROT_COMMITTED));
        printf("FILE advice=%s bytes=%zu available=%llu adjusted=%llu\n",
            hint_kind==MADV_RANDOM?"RANDOM":"NORMAL",bytes,
            (unsigned long long)raw,(unsigned long long)adjusted);
        stores(stage,at,bytes);
    }
    size_t at=offsets[MIXED];
    verify(MIXED,at,bytes);
    stores(REPEAT,at,bytes);
    verify(REPEAT,at,bytes);
    if(bytes==32*M) {
        // One bounded laboratory writeback, after joining the worker. No
        // forced sync in the production path or in the natural trials.
        struct counters before=counters();
        assert(!msync((void*)(reservation+at),bytes,MS_SYNC));
        atomic_fetch_add(&flushes,1);
        struct counters after=counters();
        workload=5;
        uint64_t elapsed=after.wall-before.wall;
        result("sync-control",bytes,before,after,&elapsed,1,0);
        stores(REDIRTY,at,bytes);
        verify(REDIRTY,at,bytes);
    }
    verify(SEQUENTIAL,offsets[SEQUENTIAL],bytes);
    verify(SCATTERED,offsets[SCATTERED],bytes);
    verify(SPARSE,offsets[SPARSE],bytes);
    fixture_graphics_release(gpu);
    for(unsigned i=0;i<6;++i) {
        retire(i);
        assert(!close(contexts[i].fd) && !unlink(contexts[i].name));
    }
    assert(!munmap(legacy,32*M));
    md_churn_unmapped((uintptr_t)legacy,32*M,++now);
    assert(!MD_CHURN_GET(adaptive_held) && !MD_CHURN_GET(held) && !fixture_private_debt() && !ios_swap_n);
    return 0;
}
'''


def trial(binary, variant, iteration, size, isolated, output):
    # Min, median and max of the 87 retained availability samples, bytes.
    raw = (238831824, 289900320, 318818152)[iteration]
    result = subprocess.run([binary, str(size), str(int(isolated)), str(raw)], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180,
                            env=dict(os.environ, TMPDIR=str(binary.parent)))
    worker = 'isolated' if isolated else 'same'
    if output:
        (output / f'{variant}-{iteration}-{size}-{worker}.log').write_text(result.stdout)
    if result.returncode:
        print(result.stdout, flush=True)
        result.check_returncode()
    rows, hints = [], []
    for line in result.stdout.splitlines():
        if not line.startswith(('PAGER ', 'FILE ')):
            continue
        fields = dict(field.split('=', 1) for field in line.split()[1:])
        row = {k: int(v) if v.isdigit() else v for k, v in fields.items()}
        assert row['bytes'] == size
        if line.startswith('FILE '):
            hints.append(row['advice'])
        else:
            assert row['mode'] == variant
            rows.append(row)
    expected = 'NORMAL' if variant == 'candidate' and 8*M <= size <= 32*M else 'RANDOM'
    assert hints == [expected]*4, hints
    assert len(rows) == (13 if size == 32*M else 10)
    assert all(r['pressure-dirty-bytes'] == 28*M and r['punches'] == 8
               for r in rows if r['stage'] == 'with-worker-drain')
    print(variant, iteration, size, worker, expected, 'verified', flush=True)
    return dict(variant=variant, iteration=iteration, bytes=size, advice=expected,
                available=raw, worker=worker, rows=rows)


def summarize(trials):
    groups = {}
    for trial_data in trials:
        for row in trial_data['rows']:
            if row['stage'] == 'with-worker-drain':
                continue
            key = (trial_data['variant'], trial_data['worker'], row['bytes'], row['stage'])
            groups.setdefault(key, []).append(row)
    keys = ('elapsed-ns', 'main-kernel-us', 'main-user-us', 'p95-ns', 'max-ns', 'process-faults',
            'process-pageins', 'process-write-bytes', 'process-read-bytes', 'resident', 'footprint')
    summary = []
    for (variant, worker, size, stage), rows in sorted(groups.items()):
        values = {key: [row[key] for row in rows] for key in keys}
        summary.append(dict(variant=variant, worker=worker, bytes=size, stage=stage,
                            median={k: statistics.median(v) for k, v in values.items()},
                            worst={k: max(v) for k, v in values.items()}))
    return summary


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--require-darwin', action='store_true')
    parser.add_argument('--sanitizers', action='store_true')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--repeats', type=int, choices=(1, 2, 3), default=1)
    args = parser.parse_args()
    if args.require_darwin and (sys.platform != 'darwin' or os.uname().machine != 'arm64'):
        parser.error('real arm64 Darwin required')
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
    data = dict(platform=sys.platform, arch=os.uname().machine, installed=INSTALLED,
                candidate=LATE['git']('rev-parse', 'HEAD').decode().strip(), trials=[], inputs={})
    with tempfile.TemporaryDirectory(prefix='madeira-inferno-') as tmp:
        directory = Path(tmp)
        LATE['installed_tree'].__globals__['INSTALLED'] = INSTALLED
        LATE['installed_tree'](directory / 'source')
        LATE['program'].__globals__['WORKLOAD'] = WORKLOAD
        binaries = {}
        for variant, tree in [('installed', directory / 'source'), ('candidate', ROOT)]:
            work = directory / variant
            work.mkdir()
            binaries[variant] = LATE['program'](tree, work, variant, args.sanitizers, prepare=prepare)
            data['inputs'][variant] = {
                path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                for path in [work / 'late.c', tree / 'build/ntdll-unix/virtual_ios.c',
                             tree / 'build/ntdll-unix/cs2_churn_backing.h', tree / 'build/dxmt-ios/private_commit_native.h']
            }
        for iteration in range(args.repeats):
            for i, size in enumerate((*SIZES, 32*M)):
                for variant in (reversed(binaries) if (i + iteration) % 2 else binaries):
                    data['trials'].append(trial(binaries[variant], variant, iteration, size, i == len(SIZES), args.output))
    data['summary'] = summarize(data['trials'])
    if args.output:
        (args.output / 'measurements.json').write_text(json.dumps(data, indent=2) + '\n')
    print('PASS paired fresh file fallback, release stores, dirty turnover, writeback and isolated-vnode controls')


if __name__ == '__main__':
    main()
