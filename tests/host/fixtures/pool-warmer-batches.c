#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

enum { PAGE = 16384, N = 2048, TOTAL = PAGE * N, TRIALS = 5 };
static char *a, *b;
static size_t jit_pool_offset, ios_jit_tail_reserved;
static int ios_pool_code_guards, slow;
static pthread_mutex_t ios_pool_lock = PTHREAD_MUTEX_INITIALIZER, vm = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t ios_guard_publication_lock = PTHREAD_MUTEX_INITIALIZER;
static atomic_int first_read, attempted;
static unsigned reads, held, worst, locks, after_first_unlock, seen[2][N];
static pthread_mutex_t *active;
static unsigned pool_reads;
static double wait_ms;
#define IOS_POOL_IN_HOLE(o) ((o) >= 87 * PAGE && (o) < 90 * PAGE)

static double now(void)
{
    struct timespec t;
    assert(!clock_gettime(CLOCK_MONOTONIC, &t));
    return t.tv_sec * 1000. + t.tv_nsec / 1e6;
}

/* Use the real MEM_RELEASE nested lock path. No live alias belongs to
 * the released address. The unrelated alias must remain intact. */
static struct { uintptr_t user_va, user_va_end; } ios_jit_anon_aliases[] = {{ 1, 2 }};
static int ios_jit_anon_alias_count = 1, ios_jit_anon_alias_live = 1;
static void ios_mono_alias_retire(uintptr_t p) { (void)p; abort(); }
/* RETIRE */

static void *release(void *unused)
{
    (void)unused;
    while (!atomic_load(&first_read)) sched_yield();
    assert(!pthread_mutex_lock(&vm));
    double start = now();
    atomic_store(&attempted, 1);
    ios_jit_anon_alias_retire_range(a, PAGE);
    wait_ms = now() - start;
    assert(!pthread_mutex_unlock(&vm));
    return NULL;
}

/* Instrument only the warmer, never its competitor. No yield or sleep
 * between successive batches. The stall injection is inside the read path. */
static void enter(pthread_mutex_t *m)
{
    assert(!held && (m == &ios_pool_lock || m == &ios_guard_publication_lock));
    active = m;
    assert(!pthread_mutex_lock(m));
    locks++;
    held = 1;
}

static void leave(pthread_mutex_t *m)
{
    assert(held && m == active);
    if (active == &ios_pool_lock) pool_reads += held - 1;
    active = NULL;
    if (held - 1 > worst) worst = held - 1;
    if (!after_first_unlock) after_first_unlock = reads;
    held = 0;
    assert(!pthread_mutex_unlock(m));
}

static int guarded(unsigned alias, unsigned page)
{
    return page == (alias ? 90 : 123) || page == N - 2;
}

static int ios_jit_code_guard_contains(uintptr_t ptr, size_t len)
{
    unsigned alias = ptr - (uintptr_t)b < TOTAL;
    size_t off = ptr - (uintptr_t)(alias ? b : a);
    assert(len == 1 && off < TOTAL && !(off % PAGE) && !IOS_POOL_IN_HOLE(off));
    assert(!!held == !!ios_pool_code_guards);
    if (guarded(alias, off / PAGE)) return 1;
    assert(!seen[alias][off / PAGE]++);
    if (held) held++;
    if (slow && !reads) {
        atomic_store(&first_read, 1);
        while (!atomic_load(&attempted)) sched_yield();
    }
    if (slow && reads % 32 == 0) {
        struct timespec penalty = {0, 200000};
        nanosleep(&penalty, NULL);
    }
    reads++;
    return 0;
}

#define pthread_mutex_lock enter
#define pthread_mutex_unlock leave
/* WARM */
static size_t baseline(volatile const char *rw, volatile const char *rx, size_t total)
{
    /* OLD */
    (void)sink;
    return touched;
}
static size_t candidate(volatile const char *rw, volatile const char *rx, size_t total)
{
    /* NEW */
    (void)sink;
    (void)sizeof(o);
    return touched;
}
#undef pthread_mutex_lock
#undef pthread_mutex_unlock

static double trial(int updated, int both)
{
    pthread_t thread;
    atomic_store(&first_read, 0);
    atomic_store(&attempted, 0);
    pool_reads = reads = held = worst = locks = after_first_unlock = 0;
    if (slow) assert(!pthread_create(&thread, NULL, release, NULL));
    size_t n = (updated ? candidate : baseline)(a, both ? b : NULL, TOTAL);
    if (slow) assert(!pthread_join(thread, NULL));
    assert(n == reads && !held && ios_jit_anon_aliases[0].user_va == 1);
    assert(ios_pool_code_guards ? locks > 0 : locks == 0);
    assert(pool_reads == (updated || !ios_pool_code_guards ? 0 : n));
    if (updated) assert(worst <= 64 && after_first_unlock <= 64);
    else if (ios_pool_code_guards) assert(worst == n && after_first_unlock == n);
    for (unsigned alias = 0; alias < 2; alias++) {
        for (unsigned i = 0; i < N; i++) {
            size_t o = PAGE * i;
            int expected = (both || !alias) && !IOS_POOL_IN_HOLE(o) && !guarded(alias, i) &&
                (o < jit_pool_offset || o + ios_jit_tail_reserved >= TOTAL);
            assert(seen[alias][i] == (unsigned)expected);
            seen[alias][i] = 0;
        }
    }
    return wait_ms;
}

static int compare(const void *left, const void *right)
{
    double x = *(const double *)left, y = *(const double *)right;
    return (x > y) - (x < y);
}

int main(void)
{
    FILE *back = tmpfile();
    assert(back && !ftruncate(fileno(back), TOTAL));
    a = mmap(NULL, TOTAL, PROT_READ | PROT_WRITE, MAP_SHARED, fileno(back), 0);
    b = mmap(NULL, TOTAL, PROT_READ, MAP_SHARED, fileno(back), 0);
    assert(a != MAP_FAILED && b != MAP_FAILED && a != b);
    for (unsigned i = 0; i < N; i++) {
        a[i * PAGE] = (char)(i + 17);
        assert(a[i * PAGE] == b[i * PAGE]);
        for (unsigned k = 0; k < 2; k++)
            if (IOS_POOL_IN_HOLE(i * PAGE) || guarded(k, i))
                assert(!mprotect((k ? b : a) + i * PAGE, PAGE, PROT_NONE));
    }
    for (int guard = 0; guard <= 1; guard++) {
        ios_pool_code_guards = guard;
        for (int both = 0; both <= 1; both++) {
            for (int updated = 0; updated <= 1; updated++) {
                jit_pool_offset = ios_jit_tail_reserved = 0;
                trial(updated, both);
                jit_pool_offset = TOTAL + PAGE;
                trial(updated, both);
                jit_pool_offset = 1407 * PAGE + 1;
                ios_jit_tail_reserved = 609 * PAGE;
                trial(updated, both);
            }
        }
    }
    slow = 1;
    double waits[2][TRIALS];
    unsigned maxima[2];
    for (int t = 0; t < TRIALS; t++) {
        for (int j = 0; j < 2; j++) {
            int updated = (j + t) % 2;
            waits[updated][t] = trial(updated, 1);
            maxima[updated] = worst;
        }
    }
    assert(maxima[0] == reads && maxima[1] == 64);
    for (unsigned i = 0; i < 2; i++) {
        qsort(waits[i], TRIALS, sizeof(double), compare);
        printf("warmer %s modeled-cost trials=%u reads=%u max-reads-per-hold=%u reads-under-pool-lock=%u vm-held-ms median=%.3f worst=%.3f\n",
               i ? "candidate" : "2534512b", TRIALS, reads, maxima[i], i ? 0 : reads, waits[i][TRIALS/2], waits[i][TRIALS-1]);
    }
    assert(!munmap(a, TOTAL) && !munmap(b, TOTAL));
    fclose(back);
    puts("PASS unchanged residency coverage, live aliases, holes, single and dual views, bounded VM dependency");
}
