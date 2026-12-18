// Dec 17 Dust II, d6fc9d96. All 98 unique refusals in graphics-export-tail,
// in request order. Numeric budget inputs only, with no identifiers or payloads.
// Production native receipt and growth controllers use modeled task readings.
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include "private-budget-provider.cpp"

static constexpr uint64_t MiB = 1ull << 20, floorBytes = 192 * MiB;
extern "C" {
uint64_t native_available = 1024 * MiB, native_floor = floorBytes, query_calls;
int budget_valid = 1;
uintptr_t fixture_owner() { return 0x10000; }
uint64_t fixture_lease() { return 1; }
}

struct Request {
    uint64_t available, footprint, floor, debt, destination, temporary;
    unsigned reason;
};
static constexpr Request trace[] = {
    {206899576, 6235551368, 201326592, 5046272, 2097152,   65536, 5},
    {181619064, 6260831880, 201326592, 5046272,   16384,   16384, 1},
    {182208888, 6260242056, 201326592, 5046272,    4096,    4096, 1},
    {204310904, 6238140040, 201326592, 5046272,  699048,   65536, 5},
    {204310904, 6238140040, 201326592, 5046272,  699048,   65536, 5},
    {204310904, 6238140040, 201326592, 5046272,   87376,   65536, 5},
    {204310904, 6238140040, 201326592, 5046272,  174760,   65536, 5},
    {175573368, 6266877576, 201326592, 5046272,   73728,       0, 1},
    {175573368, 6266877576, 201326592, 5046272,   49152,       0, 1},
    {189679992, 6252770952, 201326592, 5046272,  699048,   65536, 1},
    {189024632, 6253426312, 201326592, 5046272,  699048,   65536, 1},
    {189024632, 6253426312, 201326592, 5046272,  262144,   65536, 1},
    {194726264, 6247724680, 201326592, 5046272, 1398096,   65536, 1},
    {194726264, 6247724680, 201326592, 5046272,  699048,   65536, 1},
    {144099680, 6298351264, 201326592, 5046272,    4096,    4096, 1},
    {144738656, 6297712288, 201326592, 5046272, 1152000,       0, 1},
    {191547744, 6250903200, 201326592, 5046272, 1398096,   65536, 1},
    {191547744, 6250903200, 201326592, 5046272, 8388608,   65536, 1},
    {191547744, 6250903200, 201326592, 5046272,  524288,   65536, 1},
    {191547744, 6250903200, 201326592, 5046272, 1048576,   65536, 1},
    {191547744, 6250903200, 201326592, 5046272, 1398096,   65536, 1},
    {163481952, 6278968992, 201326592, 5046272,    1200,    1200, 1},
    {163989856, 6278461088, 201326592, 5046272,    1200,    1200, 1},
    {147999072, 6294451872, 201326592, 5046272, 1398096,   65536, 1},
    {147999072, 6294451872, 201326592, 5046272,  699048,   65536, 1},
    {147999072, 6294451872, 201326592, 5046272,   11236,   11236, 1},
    {147999072, 6294451872, 201326592, 5046272, 1048576,   65536, 1},
    {148015456, 6294435488, 201326592, 5046272, 1398096,   65536, 1},
    {148015456, 6294435488, 201326592, 5046272, 1398096,   65536, 1},
    {154929504, 6287521440, 201326592, 5046272,   16384,   16384, 1},
    {193448288, 6249002656, 201326592, 5046272, 1398096,   65536, 1},
    {193956192, 6248494752, 201326592, 5046272, 1398096,   65536, 1},
    {136677728, 6305773216, 201326592, 5046272,    1440,    1440, 1},
    {130959712, 6311491232, 201326592, 5046272,    4880,    4880, 1},
    {136743264, 6305707680, 201326592, 5046272,    4096,    4096, 1},
    {136481120, 6305969824, 201326592, 5046272, 1398096,   65536, 1},
    {136415584, 6306035360, 201326592, 5046272, 1398096, 1400576, 1},
    {136366432, 6306084512, 201326592, 5046272,  699048,  701440, 1},
    {129911136, 6312539808, 201326592, 5046272,  699048,   65536, 1},
    {133925216, 6308525728, 201326592, 5046272, 1398096,   65536, 1},
    {134285664, 6308165280, 201326592, 5046272, 1398096,   65536, 1},
    {134285664, 6308165280, 201326592, 5046272,  699048,   65536, 1},
    {134269280, 6308181664, 201326592, 5046272, 1398096,   65536, 1},
    {134269280, 6308181664, 201326592, 5046272,  699048,   65536, 1},
    {134269280, 6308181664, 201326592, 5046272,  699048,   65536, 1},
    {134269280, 6308181664, 201326592, 5046272,   87376,   65536, 1},
    {151161184, 6291289760, 201326592, 5046272,   87376,   65536, 1},
    {151144800, 6291306144, 201326592, 5046272, 1398096,   65536, 1},
    {151144800, 6291306144, 201326592, 5046272, 1398096,   65536, 1},
    {151128416, 6291322528, 201326592, 5046272, 1398096,   65536, 1},
    {159533408, 6282917536, 201326592, 5046272, 1398096,   65536, 1},
    {159402336, 6283048608, 201326592, 5046272,  699048,   65536, 1},
    {159402336, 6283048608, 201326592, 5046272,   87376,   65536, 1},
    {159402336, 6283048608, 201326592, 5046272,   87376,   65536, 1},
    {196856160, 6245594784, 201326592, 5046272, 1398096,   65536, 1},
    {196856160, 6245594784, 201326592, 5046272, 1398096,   65536, 1},
    {206047584, 6236403360, 201326592, 5046272,  524288,   65536, 5},
    {205031776, 6237419168, 201326592, 5046272,    3600,   65536, 5},
    {204163424, 6238287520, 201326592, 5046272,    4560,    4560, 5},
    {206162272, 6236288672, 201326592, 5046272,  349520,   65536, 5},
    {206162272, 6236288672, 201326592, 5046272,   87376,   65536, 5},
    {206113120, 6236337824, 201326592, 5046272,  349520,   65536, 5},
    {206113120, 6236337824, 201326592, 5046272,   87376,   65536, 5},
    {206113120, 6236337824, 201326592, 5046272,   87376,   65536, 5},
    {206096736, 6236354208, 201326592, 5046272,  699048,   65536, 5},
    {206080352, 6236370592, 201326592, 5046272,    1840,    1840, 5},
    {207063392, 6235387552, 201326592, 4587520, 1398096,   65536, 5},
    {206719328, 6235731616, 201326592, 4587520, 1398096,   65536, 5},
    {206686560, 6235764384, 201326592, 4587520, 1398096,   65536, 5},
    {206686560, 6235764384, 201326592, 4587520, 1398096,   65536, 5},
    {206588256, 6235862688, 201326592, 4587520, 1398096,   65536, 5},
    {204212576, 6238238368, 201326592, 4587520, 1398096,   65536, 5},
    {205261152, 6237206176, 201327104, 4587520,  699048,   65536, 5},
    {204622176, 6237828768, 201326592, 4587520, 1398096,   65536, 5},
    {204605792, 6237845152, 201326592, 4587520,  699048,   65536, 5},
    {204605792, 6237845152, 201326592, 4587520, 1398096,   65536, 5},
    {204605792, 6237861536, 201327104, 4587520, 1398096,   65536, 5},
    {204605792, 6237845152, 201326592, 4587520, 1398096,   65536, 5},
    {204589408, 6237861536, 201326592, 4587520, 1398096,   65536, 5},
    {201656552, 6240794392, 201326592, 4390912,   16384,   16384, 5},
    {201656552, 6240794392, 201326592, 4390912,    1080,    1080, 5},
    {201099496, 6241351448, 201326592, 4390912,   16384,   16384, 1},
    {201099496, 6241351448, 201326592, 4390912,    4096,    4096, 1},
    {201263336, 6241187608, 201326592, 4390912,    4096,    4096, 1},
    {201263336, 6241187608, 201326592, 4390912,    1200,    1200, 1},
    {136055040, 6306395904, 201326592, 4390912, 1398096,   65536, 1},
    {135842048, 6306608896, 201326592, 4390912, 1398096,   65536, 1},
    {136235264, 6306215680, 201326592, 4390912,  699048,   65536, 1},
    {136169728, 6306281216, 201326592, 4390912,  699048,   65536, 1},
    {205310184, 6237140760, 201326592, 4390912,   16384,   16384, 5},
    {202787048, 6239663896, 201326592, 4390912,   98304,       0, 5},
    {202770664, 6239680280, 201326592, 4390912,    4096,    4096, 5},
    {165513448, 6276855576, 201324032, 4390912, 1398096,   65536, 1},
    {160057576, 6282393368, 201326592, 4390912,     400,     400, 1},
    {160057576, 6282393368, 201326592, 4390912, 1398096,   65536, 1},
    {160106728, 6282344216, 201326592, 4390912,    3760,    3760, 1},
    {160106728, 6282327832, 201326080, 4390912,  699048,   65536, 1},
    {160106728, 6282344216, 201326592, 4390912,    3360,    3360, 1},
};
static_assert(sizeof(trace) / sizeof(Request) == 98);

// The trace's prospective private balance decreases in three steps. Create
// real native commitments once per replay, then retire only the difference.
// These represent unmaterialized pages, never credited as available memory.
static constexpr uint64_t initial = trace[0].debt;
alignas(MD_PRIVATE_COMMIT_PAGE) static unsigned char body[initial];
static const uintptr_t base = reinterpret_cast<uintptr_t>(body);

static void reserveDebt() {
    static_assert(initial > MD_PRIVATE_COMMIT_MAX && initial <= 2 * MD_PRIVATE_COMMIT_MAX);
    md_private_commit_range rows[] = {
        {fixture_owner(), base, fixture_lease(), 1, MD_PRIVATE_COMMIT_MAX, 0},
        {fixture_owner(), base + MD_PRIVATE_COMMIT_MAX, fixture_lease(), 1,
         initial - MD_PRIVATE_COMMIT_MAX, 0},
    };
    fixture_set_available(1024 * MiB);
    assert(madeira_private_commit_acquire(rows, 2, 0));
    madeira_private_commit_finish(rows, 2, 1);
    assert(fixture_future_debt() == initial && fixture_private_debt() == initial);
}

enum class Keep { None, Destination, Entire };
struct Result {
    unsigned admitted = 0, rawDenied = 0, debtDenied = 0;
};

static Result replay(int64_t delta, Keep keep, bool debt = true, bool temporary = true) {
    Result result;
    if (debt) reserveDebt();
    uint64_t previous = debt ? initial : 0, retained = 0;
    for (const auto &q : trace) {
        const uint64_t owed = debt ? q.debt : 0;
        assert(owed <= previous);
        if (owed < previous) {
            madeira_private_commit_native_removed(base + owed, previous - owed);
            previous = owed;
        }
        assert(fixture_future_debt() == owed && fixture_private_debt() == owed);
        // Reduce headroom once for successful earlier requests assumed to
        // remain resident. Never carry rejected work as extra actual usage.
        const int64_t available = int64_t(q.available) + delta - int64_t(retained);
        const uint64_t raw = available > 0 ? uint64_t(available) : 0;
        const uint64_t charge = q.destination + (temporary ? q.temporary : 0);
        fixture_task_limit = q.footprint + q.available;
        fixture_set_available(raw);
        assert(!md_resource_growth_held);
        madeira_ctl_args a = {41, 0, charge, 0, {0}};
        md_resource_growth_acquire(&a);
        uint64_t detail[4];
        memcpy(detail, a.name, sizeof(detail));
        assert(a.len == raw && !detail[1] && detail[2] == q.floor);
        if (debt && temporary && delta == 0) assert(detail[3] == q.reason);
        if (a.ptr) {
            assert((a.ret == 1 || a.ret == 2) && !detail[3]);
            assert(raw >= q.floor + owed + charge && md_resource_growth_held == charge);
            ++result.admitted;
            if (keep == Keep::Destination) retained += q.destination;
            if (keep == Keep::Entire) retained += charge;
            fixture_graphics_release(a.ptr);
        } else {
            assert(a.ret == 3 && raw < q.floor + owed + charge);
            if (raw < q.floor + charge) {
                assert(detail[3] == 1);
                ++result.rawDenied;
            } else {
                assert(detail[3] == 5);
                ++result.debtDenied;
            }
        }
        assert(!md_resource_growth_held);
    }
    if (previous) madeira_private_commit_native_removed(base, previous);
    assert(!fixture_future_debt() && !fixture_private_debt());
    return result;
}

int main(int argc, char **argv) {
    const auto recorded = replay(0, Keep::None);
    assert(!recorded.admitted && recorded.rawDenied == 65 && recorded.debtDenied == 33);
    const auto noDebt = replay(0, Keep::None, false);
    assert(noDebt.admitted == 33 && noDebt.rawDenied == 65);
    assert(!replay(0, Keep::None, true, false).admitted);
    puts("PASS 98 recorded denials (65 raw, 33 debt), 33 grants without debt, 0 grants without staging growth");

    // Independent arithmetic bound for granting EVERY request. Check exact
    // fit and one byte below with the production controller for each model.
    uint64_t destinations = 0, charges = 0, worst = 0, withDest = 0, withAll = 0;
    for (const auto &q : trace) {
        const uint64_t cost = q.destination + q.temporary;
        assert(q.floor + cost + q.debt > q.available);
        const auto lack = q.floor + cost + q.debt - q.available;
        worst = std::max(worst, lack);
        withDest = std::max(withDest, lack + destinations);
        withAll = std::max(withAll, lack + charges);
        destinations += q.destination;
        charges += cost;
    }
    assert(destinations == 77104004 && charges == 83870656);
    assert(worst == 77226312 && withDest == 143095772 && withAll == 149572280);
    const struct { Keep keep; uint64_t minimum; const char *name; } models[] = {
        {Keep::None, worst, "independent"},
        {Keep::Destination, withDest, "retaining destinations"},
        {Keep::Entire, withAll, "retaining all growth"},
    };
    for (const auto &model : models) {
        assert(replay(model.minimum, model.keep).admitted == 98);
        assert(replay(model.minimum - 1, model.keep).admitted < 98);
        printf("PASS %s, additional bytes for 98/98 = %llu\n",
               model.name, (unsigned long long)model.minimum);
        if (argc == 2) {
            const auto delta = std::strtoll(argv[1], nullptr, 10);
            const auto r = replay(delta, model.keep);
            printf("Sensitivity only, %s, delta=%lld bytes, admitted=%u/98, raw denied=%u, debt denied=%u\n",
                   model.name, delta, r.admitted, r.rawDenied, r.debtDenied);
        }
    }
}
