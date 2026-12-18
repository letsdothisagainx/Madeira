#!/usr/bin/env python3
"""Matched live owned mappings through the installed and current producers.

The existing receipt fixture supplies commit, native receipt, materialization
and mmap paths. Task budget, identity, ledger, file-offset assignment and Wine
metadata are adapters. Measurement and pressure threads use real OS calls.
Process counters include the worker. Six rounded offsets are fixture inputs,
not evidence of individual faults.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
INSTALLED = 'd6fc9d961d1793d64c925fd86a23bda5e8df7a33'


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT)


def installed_tree(dest):
    # Use the frozen adapters and producer. The older fixture's own FROZEN
    # switch deliberately selects a different release, so never set it here.
    assert git('rev-parse', INSTALLED + ':dxmt') == git('rev-parse', 'HEAD:dxmt')
    dest.mkdir()
    archive = git('archive', INSTALLED, 'build/ntdll-unix', 'build/dxmt-ios',
                  'tests/host', 'tests/fixtures')
    subprocess.run(['tar', '-xf', '-', '-C', dest], input=archive, check=True)
    (dest / 'dxmt').symlink_to(ROOT / 'dxmt', target_is_directory=True)


def program(tree, work, label, sanitize, prepare=None):
    # Reuse existing extraction and mock ABI setup, without running the old
    # medium-heap benchmark or changing any installed producer.
    fixture = tree / 'tests/host/check-cs2-private-receipts.py'
    prelude, build = fixture.read_text().split("with tempfile.TemporaryDirectory(prefix='madeira-private-receipts-') as tmp:\n")
    setup = 'if True:\n' + build.split(' for variant in a.variants.split(')[0]
    scope = {'__file__': str(fixture), 'tmp': str(work)}
    argv, sys.argv = sys.argv, [str(fixture)]
    try:
        exec(compile(prelude + setup, str(fixture), 'exec'), scope)
    finally:
        sys.argv = argv
    marker = 'contexts[i].fd=backing(contexts[i].name);remake(i,(size_t)1<<30);}'
    code = scope['code'][:scope['code'].index(marker)+len(marker)]
    # The original pressure worker used the 256-384 MiB file-offset range.
    # The staircase exercises those precise offsets. Keep it completely
    # disjoint by moving only the worker's map and both matched hole punches.
    assert code.count('256*M+') == 3
    code = code.replace('256*M+', '768*M+')
    code = code.replace('static void setup(void)', 'static void setup(unsigned scenario)')
    code = code.replace('#define BENCH_VARIANT "candidate"', f'#define BENCH_VARIANT "{label}"')
    # Keep process IO/faults distinct from main-thread CPU on Linux too.
    code = code.replace(' c.user=(uint64_t)r.ru_utime', '''
 struct rusage main_usage; assert(!getrusage(RUSAGE_THREAD, &main_usage));
 c.user=(uint64_t)main_usage.ru_utime''').replace('r.ru_utime.tv_usec', 'main_usage.ru_utime.tv_usec').replace('r.ru_stime.', 'main_usage.ru_stime.')
    code = code.replace(' thread_basic_info_data_t t;', '''
 task_events_info_data_t events; mach_msg_type_number_t ec=TASK_EVENTS_INFO_COUNT;
 assert(task_info(mach_task_self(), TASK_EVENTS_INFO, (task_info_t)&events, &ec)==KERN_SUCCESS);
 c.faults=events.faults; c.pageins=events.pageins;
 thread_basic_info_data_t t;''')
    if prepare:
        code = prepare(code)
    src = work / 'late.c'
    src.write_text(code.replace('host_page_size', 'fixture_host_page_size') + WORKLOAD)
    cc, cxx = os.getenv('CC', 'cc'), os.getenv('CXX', 'c++')
    flags = ['-O2', '-g', '-pthread', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function',
             '-Wno-unused-variable', '-Wno-misleading-indentation']
    if sanitize:
        flags.extend(['-fsanitize=address,undefined', '-fno-omit-frame-pointer', '-fno-sanitize-recover=all'])
    # Mock task headers are only visible in the modeled native-budget TU.
    subprocess.run([cc, '-std=c11', *flags, '-I', tree / 'build/ntdll-unix', '-c', src,
                    '-o', work / 'late.o'], check=True)
    subprocess.run([cxx, '-std=c++17', *flags, '-I', work, '-I', tree / 'build/dxmt-ios',
                    '-c', tree / 'tests/host/fixtures/private-budget-provider.cpp',
                    '-o', work / 'budget.o'], check=True)
    binary = work / 'late'
    subprocess.run([cxx, *flags, work / 'late.o', work / 'budget.o', '-o', binary], check=True)
    return binary


WORKLOAD = r'''
    // Retain 32 distinct whole-view lifetimes in the ordinary lane.
    select_view(0);
    for (unsigned i=0; i<32; ++i) {
        void *p = (void *)(reservation + i*4*M);
        struct file_view alloc = {p,4*M,3,0,owner,++now,NULL,NULL};
        fixture_lookup=&alloc;
        ios_swap_commit(p,4*M,3|VPROT_COMMITTED,&alloc,IOS_SWAP_FRESH_VIEW);
        fixture_lookup=NULL;
    }
    assert(MD_CHURN_GET(ordinary_held)>0 && MD_CHURN_GET(ordinary_held)<=128*M);
    // Competing large commits remain live in three sibling reservations.
    for (unsigned i=1; i<4; ++i) commit_at(i,96*M,96*M);
    for (unsigned i=1; i<4; ++i) commit_at(i,192*M,64*M);
    if (scenario==1) {
        commit_at(4,96*M,96*M); commit_at(4,192*M,64*M);
    } else {
        for (unsigned i=0; i<15; ++i) {
            commit_at(4,i*32*M,32*M);
            if (scenario==3 && i<8) {
                commit_at(4,(672+i*4)*M,M/2);
                commit_at(4,(674+i*4)*M,M/2);
            }
        }
    }
    if (scenario<2) {
        for (unsigned i=0; i<16; ++i) commit_at(4,(672+i*2)*M,M/2);
    }
    assert(MD_CHURN_GET(reservation_held)<=128*M);
    assert(MD_CHURN_GET(adaptive_held)<=256*M);
    assert(MD_CHURN_GET(held)<=32*M);
}

#define U(x) ((unsigned long long)(x))
#define SPAN (32*M)
#define WORDS (SPAN / sizeof(uint64_t))
#define LATE (480*M)
static const unsigned hundredths[] = {48466,48001,49086,49091,49837,50804};
static size_t sampled(unsigned index) {
    return (((size_t)hundredths[index] * M / 100) - LATE) / sizeof(uint64_t);
}

static size_t coverage(size_t at) {
    size_t total = 0;
    for (size_t p=at; p<at+SPAN; p+=P) {
        for (size_t j=0; j<P; j+=page_size) {
            assert(guest[(p+j)/page_size]&VPROT_COMMITTED);
            assert(file[(p+j)/page_size]==file[p/page_size]);
        }
        if (!file[p/page_size]) total+=P;
    }
    return total;
}

// Equal logical work. A permutation over a power of two covers every word
// once even in the scattered case. Verify all bytes OUTSIDE the timer.
static void write_trial(unsigned id,const char *stage,size_t at,int scatter) {
    _Atomic uint64_t *dst = (_Atomic uint64_t *)(reservation+at);
    const uint64_t tag = (uint64_t)id<<40;
    const size_t stride = scatter ? 65537u : 1u;
    const unsigned chunks = 256;
    uint64_t lat[256]={0};
    pthread_t worker;
    workload=id;
    uint64_t cycles=atomic_load(&pressure_cycles);
    atomic_store(&go,0); atomic_store(&stop,0); atomic_store(&fixture_pressure_start,0);
    assert(!pthread_create(&worker,NULL,pressure,NULL));
    atomic_store(&go,1);
    while (atomic_load(&pressure_cycles)==cycles) sched_yield();
    struct counters before=counters();
    atomic_store(&fixture_pressure_start,1);
    for (unsigned i=0; i<chunks; ++i) {
        uint64_t start=ns();
        for (size_t w=i*(WORDS/chunks); w<(i+1)*(WORDS/chunks); ++w) {
            size_t off=(w*stride)&(WORDS-1);
            atomic_store_explicit(&dst[off],tag | off,memory_order_release);
        }
        lat[i]=ns()-start;
    }
    struct counters after=counters();
    assert(!pthread_join(worker,NULL));
    struct counters joined=counters();
    assert(atomic_load(&pressure_cycles)-cycles==8);
    result(stage,SPAN,before,after,lat,chunks,SPAN);
    // Include the full worker workload separately. Do not attribute process
    // counters to this thread or a particular file.
    uint64_t total=joined.wall-before.wall;
    workload=id+1000;
    result("including-worker-drain",SPAN,before,joined,&total,1,SPAN);
    for (size_t w=0; w<WORDS; ++w)
        assert(atomic_load_explicit(&dst[w],memory_order_relaxed)==(tag|w));
}

// Populate the SAME ordinary startup allocations and an identical store in
// every 16 KiB page of the growing view in both variants. Other reservation
// payloads stay cold. Keep logical stores separate from worker page turnover.
static void early(unsigned scenario) {
    uintptr_t growing=contexts[4].base;
    uintptr_t startup=contexts[0].base;
    uint64_t lat[608]={0};
    size_t start=scenario==1 ? 96 : 0, stop=scenario==1 ? 256 : 480;
    unsigned count=0;
    workload=6;
    struct counters b=counters();
    for (unsigned pass=0; pass<2; ++pass) {
        uintptr_t addr=pass?growing:startup;
        for (size_t i=pass?start:0; i<(pass?stop:128); ++i) {
            uint64_t begin=ns();
            for (size_t p=i*M; p<(i+1)*M; p+=P)
                atomic_store_explicit((_Atomic uint64_t *)(addr+p),p+1,memory_order_release);
            lat[count++]=ns()-begin;
        }
    }
    struct counters e=counters();
    result("early-populate",count*M,b,e,lat,count,count*(M/P)*8);
    for (size_t p=start*M; p<stop*M; p+=P) assert(*(uint64_t *)(growing+p)==p+1);
}

static void late(void) {
    fixture_set_available(695*M);
    uint64_t gpu=fixture_graphics_acquire(16*M); assert(gpu);
    uint64_t held=MD_CHURN_GET(reservation_held), start_maps=maps, start_bytes=mapped_bytes;
    select_view(4);
    workload=1;
    struct counters before=counters();
    uint64_t start=ns();
    commit_at(4,LATE,SPAN);
    uint64_t elapsed=ns()-start;
    struct counters after=counters();
    result("fresh-commit-and-materialize",SPAN,before,after,&elapsed,1,0);
    size_t anon=coverage(LATE);
    assert(anon==MD_CHURN_GET(reservation_held)-held);
    assert(anon+mapped_bytes-start_bytes==SPAN);
    uint64_t adjusted=0,floor=0;
    assert(madeira_private_commit_budget(&adjusted,&floor));
    assert(floor==192*M && adjusted>=2*floor && adjusted+16*M+anon==695*M);
    assert(!fixture_future_debt());
    unsigned hits=0;
    for (unsigned i=0; i<ARRAY_SIZE(hundredths); ++i)
        hits+=!file[(LATE+sampled(i)*8)/page_size];
    printf("PLACEMENT variant=%s ordinary=%llu prior-reservation=%llu new-anonymous=%zu "
           "external=%llu file-maps=%llu sampled=%u adaptive-total=%llu modeled-graphics-adjusted=%llu\n",
           BENCH_VARIANT,U(MD_CHURN_GET(ordinary_held)),U(held),anon,U(mapped_bytes-start_bytes),
           U(maps-start_maps),hits,U(MD_CHURN_GET(adaptive_held)),U(adjusted));
    assert(MD_CHURN_GET(reservation_held)<=128*M && MD_CHURN_GET(adaptive_held)<=256*M);
    // First writes to the six observed positions precede any whole-body pass.
    _Atomic uint64_t *dst=(_Atomic uint64_t *)(reservation+LATE);
    uint64_t lat[6];
    workload=2; before=counters();
    for (unsigned i=0; i<ARRAY_SIZE(hundredths); ++i) {
        uint64_t begin=ns();
        atomic_store_explicit(&dst[sampled(i)],i+1,memory_order_release);
        lat[i]=ns()-begin;
    }
    after=counters(); result("sampled-first-touch",SPAN,before,after,lat,6,48);
    for (unsigned i=0; i<6; ++i) assert(atomic_load(&dst[sampled(i)])==i+1);
    write_trial(3,"late-sequential",LATE,0);
    write_trial(4,"late-resident-scattered",LATE,1);
    workload=5; before=counters();
    start=ns(); population(); elapsed=ns()-start; after=counters();
    result("all-receipts-touched",fixture_private_debt(),before,after,&elapsed,1,fixture_private_debt()/P);
    fixture_graphics_release(gpu);
}

static void controls(unsigned reverse) {
    // A low modeled budget forces external backing. Compare advice on fresh
    // disjoint regions of the same owned file. Reverse order between trials.
    // The pressure worker's advice stays production-default.
    fixture_set_available(300*M);
    for (unsigned i=0; i<4; ++i) {
        unsigned op=reverse ? 3-i : i;
        size_t at=i*SPAN;
        uint64_t old=mapped_bytes;
        commit_at(5,at,SPAN);
        assert(coverage(at)==0 && mapped_bytes==old+SPAN);
        int advice = (op&1) ? MADV_NORMAL : MADV_RANDOM;
        assert(!madvise((void *)(reservation+at),SPAN,advice));
        static const char *names[]={"random-sequential","normal-sequential","random-scattered","normal-scattered"};
        write_trial(10+op,names[op],at,op>=2);
    }
}

static void rollback_and_generation(void) {
    // A different growing view gets a normal anonymous-map refusal from the
    // existing native range adapter. That attempt must retire every pending
    // row, use file backing and leave the next fresh request admissible.
    fixture_set_available(695*M);
    for (unsigned i=0; i<16; ++i) commit_at(1,(672+i*2)*M,M/2);
    uint64_t initial=fixture_private_debt(), failed=MD_CHURN_GET(private_map_failures);
    uint64_t attempts=MD_CHURN_GET(private_attempts);
    uint64_t gpu=fixture_graphics_acquire(16*M); assert(gpu);
    native_refuse=1;
    commit_at(1,384*M,SPAN);
    native_refuse=0;
    assert(!coverage(384*M) && fixture_private_debt()==initial);
    assert(!fixture_future_debt());
    uint64_t attempts_delta=MD_CHURN_GET(private_attempts)-attempts;
    assert(MD_CHURN_GET(private_map_failures)-failed==attempts_delta);
    unsigned char *body=(unsigned char *)(reservation+384*M);
    for (size_t i=0;i<SPAN;i++) assert(!body[i]);
    memset(body,0x4f,P);
    commit_at(1,416*M,SPAN);
    for (size_t i=0;i<P;i++) assert(body[i]==0x4f);
    assert(coverage(416*M)==(attempts_delta ? SPAN : 0));
    assert(fixture_private_debt()==initial+coverage(416*M));
#ifdef MD_CHURN_GROWING_LIMIT
    assert(attempts_delta==1);
    // Generation collision on the same base and owner, followed by a new
    // lease. Only inert hint metadata is queried. No live mapping is replaced.
    uint64_t gen=view.ios_evidence_id;
    assert(md_churn_growth_hint(owner,lease,gen,reservation,view.size,SPAN));
    assert(!md_churn_growth_hint(owner,lease,gen+64,reservation,view.size,SPAN));
    for (unsigned i=0;i<16;i++) md_churn_growth_hint(owner,lease,gen+64,reservation,view.size,M/2);
    assert(md_churn_growth_hint(owner,lease,gen+64,reservation,view.size,SPAN));
    assert(!md_churn_growth_hint(owner,lease+1,gen+64,reservation,view.size,SPAN));
#endif
    fixture_graphics_release(gpu);
    printf("ROLLBACK attempts=%llu failed=%llu next-anonymous=%zu\n",
           U(attempts_delta),U(MD_CHURN_GET(private_map_failures)-failed),coverage(416*M));
}

static void mixed_and_retire(void) {
    // Confirm a live slice survives a larger commit at higher headroom.
    const size_t at=160*M, len=M/4;
    commit_at(5,at+16*M,len);
    unsigned char *body=(unsigned char *)(reservation+at);
    assert(file[(at+16*M)/page_size]);
    memset(body+16*M,0x8a,len);
    fixture_set_available(695*M);
    commit_at(5,at,SPAN);
    for (size_t i=0;i<SPAN;i++) assert(body[i]==((i>=16*M && i<16*M+len)?0x8a:0));
    uint64_t count=maps, receipts=fixture_private_debt();
    commit_at(5,at,SPAN);
    assert(maps==count && fixture_private_debt()==receipts);
    for (unsigned i=0; i<6; ++i) {
        retire(i);
        assert(!close(contexts[i].fd) && !unlink(contexts[i].name));
    }
    assert(!munmap(legacy,32*M));
    md_churn_unmapped((uintptr_t)legacy,32*M,++now);
    assert(!MD_CHURN_GET(adaptive_held) && !MD_CHURN_GET(held) && !fixture_private_debt());
    assert(!ios_swap_n && !ios_swap_random_failures);
}

int main(int argc,char **argv) {
    assert(argc==3);
    setvbuf(stdout,NULL,_IONBF,0);
    for (unsigned i=0; i<32; ++i) (void)counters();
    unsigned scenario=(unsigned)atoi(argv[2]);
    workload=7;
    struct counters b=counters();
    uint64_t begin=ns();
    setup(scenario);
    uint64_t elapsed=ns()-begin;
    struct counters e=counters();
    result("startup-crest",fixture_private_debt(),b,e,&elapsed,1,0);
    early(scenario);
    late();
    if (scenario==0) controls((unsigned)atoi(argv[1]));
    else fixture_set_available(300*M);
    if (scenario==0) { rollback_and_generation(); fixture_set_available(300*M); }
    mixed_and_retire();
    puts("PASS production caller, graphics reservations, controlled advice, dirty turnover, mixed preservation and native retirement");
    return 0;
}
'''


def trial(binary, iteration, variant, output, scenario):
    proc = subprocess.run([binary, str(iteration % 2), str(scenario)], text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=180, env=dict(os.environ, TMPDIR=str(binary.parent)))
    print(proc.stdout, end='', flush=True)
    if output:
        (output / f'{variant}-{iteration}-{scenario}.log').write_text(proc.stdout)
    proc.check_returncode()
    rows = []
    for line in proc.stdout.splitlines():
        if not line.startswith(('PLACEMENT ', 'PAGER ')):
            continue
        fields = dict(field.split('=', 1) for field in line.split()[1:])
        row = {k: int(v) if v.isdigit() else v for k, v in fields.items()}
        if line.startswith('PLACEMENT '):
            placement = row
        else:
            rows.append(row)
    assert len(rows) == (17 if scenario == 0 else 9) and placement['variant'] == variant
    assert all(row['mode'] == variant for row in rows)
    return dict(variant=variant, iteration=iteration, placement=placement, rows=rows)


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
    data = dict(platform=sys.platform, installed=INSTALLED, candidate=git('rev-parse', 'HEAD').decode().strip(),
                trials=[], inputs={})
    with tempfile.TemporaryDirectory(prefix='madeira-late-') as tmp:
        directory = Path(tmp)
        installed_tree(directory / 'source')
        binaries = {}
        for variant, tree in [('installed', directory / 'source'), ('candidate', ROOT)]:
            work = directory / variant
            work.mkdir()
            binaries[variant] = program(tree, work, variant, args.sanitizers)
            data['inputs'][variant] = {
                path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                for path in [work / 'late.c', tree / 'build/ntdll-unix/virtual_ios.c',
                             tree / 'build/ntdll-unix/cs2_churn_backing.h', tree / 'build/dxmt-ios/private_commit_native.h']
            }
        for iteration in range(args.repeats):
            pair = {}
            for variant in (reversed(binaries) if iteration % 2 else binaries):
                test = trial(binaries[variant], iteration, variant, args.output, 0)
                test['wide'] = trial(binaries[variant], iteration, variant, args.output, 1)
                test['cold'] = trial(binaries[variant], iteration, variant, args.output, 2)
                test['early_mixed'] = trial(binaries[variant], iteration, variant, args.output, 3)
                if variant == 'installed':
                    assert test['placement']['ordinary'] == 128 << 20
                    assert all(case['placement']['sampled'] == 0 for case in
                               (test, test['wide'], test['cold'], test['early_mixed']))
                else:
                    for case in (test, test['wide']):
                        assert case['placement']['new-anonymous'] == 32 << 20
                        assert case['placement']['file-maps'] == 0
                        assert case['placement']['sampled'] == 6
                    assert test['cold']['placement']['new-anonymous'] == 0
                    # Early interleaving may place another body before the
                    # sampled range. Preserve this adverse control in results.
                    assert test['early_mixed']['placement']['prior-reservation'] >= test['placement']['prior-reservation']
                data['trials'].append(test)
                pair[variant] = test['placement']
            assert pair['installed']['new-anonymous'] == 0
            assert pair['candidate']['sampled'] > pair['installed']['sampled']
            assert pair['candidate']['external'] < pair['installed']['external']
    if args.output:
        (args.output / 'measurements.json').write_text(json.dumps(data, indent=2) + '\n')


if __name__ == '__main__':
    main()
