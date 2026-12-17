// The uploader and VM selector are tested separately. Here the production
// receipt controller sees successful native replacements of owned anonymous
// pages. Snapshot inputs are not measurements of these fixture mappings.
#include <cstdio>
#include <sys/mman.h>
#include <unistd.h>
#include "private-budget-provider.cpp"

static constexpr uint64_t MiB = 1ull << 20, floorBytes = 192 * MiB;
static constexpr uint64_t page = MD_PRIVATE_COMMIT_PAGE;
extern "C" {
uint64_t native_available = 1024 * MiB, native_floor = floorBytes, query_calls;
int budget_valid = 1;
uintptr_t fixture_owner() { return 0x10000; }
uint64_t fixture_lease() { return 21; }
}

// Run 012A6E3F, current resource-failures lane, texture rows only. The three
// U values are nearby census samples, NOT per-request attribution.
struct Request {
    unsigned id;
    uint64_t charge, available, scenarioDebt;
};
static constexpr uint64_t initial = 43991040;
static constexpr Request trace[] = {
    {25552, 16842752, 253806704, initial},
    {25802, 1463632, 235276376, 34062336},
    {25803,    1152, 235276376, 34062336},
    {25804, 1463632, 235276376, 34062336},
    {25805,  152912, 235276376, 34062336},
    {25806,  152912, 235276376, 34062336},
    {25807,  152912, 235276376, 34062336},
    {25808,  152912, 235276376, 34062336},
    {25809,  152912, 235276376, 34062336},
    {25810,  152912, 235276376, 34062336},
    {25811,  152912, 235276376, 34062336},
    {25812,  152912, 235276376, 34062336},
    {25813,  152912, 235276376, 34062336},
    {25814,  152912, 235276376, 34062336},
    {25815,  152912, 235276376, 34062336},
    {25816,  152912, 235276376, 34062336},
    {25817,  415056, 235276376, 34062336},
    {25818,  152912, 235276376, 34062336},
    {25819,  152912, 235276376, 34062336},
    {25820,  415056, 235276376, 34062336},
    {25914,    2048, 228018264, 33079296},
    {25916,    2048, 227690584, 33079296},
    {25919,    2048, 227674200, 33079296},
};
static_assert(sizeof(trace)/sizeof(Request) == 23);

static uint64_t detail(const madeira_ctl_args &a, unsigned index) {
    uint64_t value;
    memcpy(&value, a.name + 8 * index, sizeof(value));
    return value;
}

static void replay(bool sustained, unsigned retiredMiB, unsigned expected) {
    const uint64_t retire = retiredMiB * MiB;
    auto *allocation = static_cast<unsigned char *>(mmap(nullptr, initial + page,
        PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0));
    assert(allocation != MAP_FAILED);
    uintptr_t base = (uintptr_t(allocation) + page - 1) & ~(page - 1);
    auto *body = reinterpret_cast<unsigned char *>(base);
    FILE *sparse = tmpfile();
    assert(sparse && !ftruncate(fileno(sparse), initial));
    fixture_set_available(1024 * MiB);
    md_private_commit_range rows[MD_PRIVATE_COMMIT_BATCH];
    unsigned count = 0;
    for (uint64_t offset = 0; offset < initial; offset += MD_PRIVATE_COMMIT_MAX) {
        const uint64_t bytes = initial - offset;
        assert(count < MD_PRIVATE_COMMIT_BATCH);
        rows[count++] = {fixture_owner(), base + offset, fixture_lease(), 7,
                         bytes < MD_PRIVATE_COMMIT_MAX ? bytes : MD_PRIVATE_COMMIT_MAX, 0};
    }
    assert(madeira_private_commit_acquire(rows, count, 0));
    madeira_private_commit_finish(rows, count, 1);
    for (unsigned i = 0; i < count; ++i) {
        const auto &r = rows[i];
        for (uintptr_t p = r.base; p < r.base + r.bytes; p += page)
            *reinterpret_cast<volatile unsigned char *>(p) = 0;
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        madeira_private_commit_materialized(r.token, r.owner, r.lease, r.generation, r.base, r.bytes);
    }
    uint64_t amount, floor;
    assert(madeira_private_commit_budget(&amount, &floor) && floor == floorBytes);
    assert(!fixture_future_debt() && fixture_private_debt() == initial);
    memset(body, 0xa5, initial);
    for (unsigned i = 0; i < count; ++i) {
        const auto &r = rows[i];
        madeira_private_commit_rearm(r.token, r.owner, r.lease, r.generation, r.base, r.bytes);
    }
    // An anonymous zero replacement is still owed in full. A real sparse
    // replacement retires only the removed pages (including partial rows).
    assert(mmap(body, initial, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED,
                -1, 0) == body);
    assert(fixture_future_debt() == initial);
    if (retire) {
        assert(retire <= initial);
        assert(mmap(body, retire, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED,
                    fileno(sparse), 0) == body);
        madeira_private_commit_native_removed(base, retire);
        madeira_private_commit_native_removed(base, retire);
        assert(!body[0] && !body[retire - 1]);
        body[retire - 1] = 0x5a;
    }
    assert(fixture_future_debt() == initial - retire);

    uint64_t previous = initial, charged = 0;
    unsigned admitted = 0;
    for (const auto &q : trace) {
        // Independent tail retirement models the observed falling U, while
        // the sustained control retains this debt for the entire trace.
        const uint64_t next = sustained ? initial : q.scenarioDebt;
        assert(next >= retire && next <= previous);
        if (next < previous) {
            assert(!munmap(body + next, previous - next));
            madeira_private_commit_native_removed(base + next, previous - next);
            previous = next;
        }
        const uint64_t debt = next - retire;
        assert(fixture_private_debt() == debt && fixture_future_debt() == debt);
        // Model previously admitted resources STILL resident by reducing H
        // by their sum exactly once. No outstanding GPU receipt at entry.
        assert(q.available > charged && !md_resource_growth_held);
        fixture_set_available(q.available - charged);
        madeira_ctl_args a = {41, 0, q.charge, 0, {0}};
        md_resource_growth_acquire(&a);
        assert(a.len == q.available - charged && !detail(a, 1) && detail(a, 2) == floorBytes);
        assert(q.available >= floorBytes + q.charge); // Individually fits raw H.
        if (a.ptr) {
            assert(a.ret == 2 && !detail(a, 3) && md_resource_growth_held == q.charge);
            assert(a.len >= floorBytes + debt + q.charge);
            charged += q.charge;
            ++admitted;
            fixture_graphics_release(a.ptr);
        } else {
            assert(a.ret == 3 && detail(a, 3) == 5);
            assert(a.len >= floorBytes + q.charge && a.len < floorBytes + debt + q.charge);
        }
    }
    assert(admitted == expected && !md_resource_growth_held);
    if (admitted == 23) assert(charged == 22748192);
    // Both debt and credit must survive their own lifetime. At exact fit,
    // a single extra byte is denied until the competing creator releases.
    const uint64_t remaining = previous - retire;
    assert(remaining && fixture_future_debt() == remaining);
    fixture_set_available(floorBytes + remaining + 2048);
    madeira_ctl_args beyond = {41, 0, 2049, 0, {0}};
    md_resource_growth_acquire(&beyond);
    assert(!beyond.ptr && beyond.ret == 3 && detail(beyond, 3) == 5);
    auto exact = fixture_graphics_acquire(2048);
    assert(exact && md_resource_growth_held == 2048);
    madeira_ctl_args busy = {41, 0, 1, 0, {0}};
    md_resource_growth_acquire(&busy);
    assert(!busy.ptr && busy.ret == 3 && detail(busy, 3) == 2 && detail(busy, 1) == 2048);
    fixture_graphics_release(exact);
    assert(!md_resource_growth_held);
    fixture_set_available(floorBytes + 2047);
    madeira_ctl_args raw = {41, 0, 2048, 0, {0}};
    md_resource_growth_acquire(&raw);
    assert(!raw.ptr && raw.ret == 3 && detail(raw, 3) == 1);

    if (retire) assert(body[retire - 1] == 0x5a);
    assert(!munmap(allocation, size_t(body - allocation) + previous));
    const size_t tail = page - size_t(body - allocation);
    assert(!munmap(body + initial, tail));
    madeira_private_commit_native_removed(base, previous);
    assert(!fixture_private_debt() && !fixture_future_debt() && !fclose(sparse));
    printf("PASS %s U, eligible=%u MiB, admitted=%u/23, cumulative=%llu B, final request=%u\n",
           sustained ? "sustained" : "stepped", retiredMiB, admitted,
           (unsigned long long)charged, trace[22].id);
}

int main() {
    replay(false, 0, 0);
    replay(false, 24, 20);
    replay(false, 29, 23);
    replay(true, 29, 7);
    replay(true, 38, 20);
    replay(true, 39, 23);
}
