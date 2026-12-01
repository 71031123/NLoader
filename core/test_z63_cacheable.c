#include "nlr/z63_cacheable.h"

#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned cases, assertions;

#define CHECK(expression) do { assertions++; if (!(expression)) {     fprintf(stderr, "FAIL line %d: %s (case %u)\n", __LINE__,             #expression, cases); exit(1); } } while (0)

struct fixture {
    struct nlr_z63_ctx ctx[2];
    uint64_t l1[2], l2[2], root_pa[2], point_pa[2];
    uint64_t root_slot, child_slot, second_child_slot;
    uintptr_t va;
    unsigned captures, reads, translates, ends, events, fail_at, no_write_at;
    int failure, trusted, active;
    char trace[64];
};

static int event(struct fixture *fixture, char name)
{
    CHECK(fixture->events + 1u < sizeof(fixture->trace));
    fixture->trace[fixture->events++] = name;
    fixture->trace[fixture->events] = 0;
    return fixture->events == fixture->fail_at;
}

static int begin(void *opaque, uintptr_t va)
{
    struct fixture *fixture = opaque;
    CHECK(!fixture->active);
    CHECK(va == fixture->va);
    if (event(fixture, 'B'))
        return fixture->failure;
    fixture->active = 1;
    return 1;
}

static int end(void *opaque)
{
    struct fixture *fixture = opaque;
    CHECK(fixture->active);
    fixture->active = 0;
    fixture->ends++;
    return event(fixture, 'E') ? fixture->failure : 1;
}

static int capture(void *opaque, struct nlr_z63_ctx *out)
{
    struct fixture *fixture = opaque;
    unsigned index = fixture->captures++;
    CHECK(fixture->active);
    CHECK(index < 2u);
    if (event(fixture, 'C'))
        return fixture->failure;
    if (!fixture->trusted)
        return 0;
    if (fixture->events != fixture->no_write_at)
        *out = fixture->ctx[index];
    return 1;
}

static int read_u64(void *opaque, uint64_t address, uint64_t *out)
{
    struct fixture *fixture = opaque;
    unsigned index = fixture->reads++;
    CHECK(fixture->active);
    CHECK(index < 4u);
    uint64_t child = index >= 2u && fixture->second_child_slot ?
        fixture->second_child_slot : fixture->child_slot;
    CHECK(address == (index % 2u ? child : fixture->root_slot));
    if (event(fixture, index % 2u ? 'D' : 'L'))
        return fixture->failure;
    if (fixture->events != fixture->no_write_at)
        *out = index % 2u ? fixture->l2[index / 2u] : fixture->l1[index / 2u];
    return 1;
}

static int32_t translate(void *opaque, uintptr_t address, uint64_t *out)
{
    struct fixture *fixture = opaque;
    unsigned index = fixture->translates++;
    CHECK(fixture->active);
    CHECK(index < 4u);
    CHECK(fixture->reads == (index / 2u + 1u) * 2u);
    CHECK(address == (index % 2u ? fixture->va : fixture->ctx[index / 2u].root));
    if (event(fixture, index % 2u ? 'P' : 'R'))
        return fixture->failure;
    if (fixture->events != fixture->no_write_at)
        *out = index % 2u ? fixture->point_pa[index / 2u] : fixture->root_pa[index / 2u];
    return 0;
}

static struct fixture baseline(void)
{
    struct fixture fixture = {0};
    fixture.ctx[0] = (struct nlr_z63_ctx){
        .el = 4, .mpidr = 0, .tcr = 25, .ttbr = 0x200000,
        .mair = UINT64_C(0x00000044ffbb0400), .sctlr = 0x1005,
        .ctr = 0x40004, .root = 0x10000000, .pool = 0x11000000,
        .physical = 0x400000, .count = 192, .cache_smp = 0,
        .manager_smp = 0, .iline = 64, .dline = 64, .threshold = 0x88000
    };
    fixture.ctx[1] = fixture.ctx[0];
    fixture.va = 0x20000000;
    fixture.root_slot = 0x10000000;
    fixture.child_slot = 0x11000800;
    fixture.l1[0] = fixture.l1[1] = 0x400003;
    fixture.l2[0] = fixture.l2[1] = UINT64_C(0x006000008000074d);
    fixture.root_pa[0] = fixture.root_pa[1] = 0x200000;
    fixture.point_pa[0] = fixture.point_pa[1] = 0x80000000;
    fixture.failure = -1;
    fixture.trusted = 1;
    return fixture;
}

static struct nlr_z63_cacheable_ops operations(struct fixture *fixture)
{
    struct nlr_z63_cacheable_ops ops = {
        fixture, begin, end, capture, read_u64, translate
    };
    return ops;
}

static void run_case(struct fixture *fixture, uint32_t expected,
                     const char *trace)
{
    struct nlr_z63_cacheable_ops ops = operations(fixture);
    cases++;
    CHECK(nlr_z63_cacheable_check(&ops, fixture->va) == expected);
    CHECK(!fixture->active);
    CHECK(fixture->ends == (fixture->events && fixture->fail_at != 1u ? 1u : 0u));
    if (trace)
        CHECK(strcmp(fixture->trace, trace) == 0);
}

static void positive_and_attributes(void)
{
    const unsigned offsets[] = {0u, 1u, 0xfffffu, 0x1fffffu};
    const uint64_t leaves[] = {UINT64_C(0x006000008000074d),
                                UINT64_C(0x800007cd)};
    for (unsigned mode = 0; mode < 2u; mode++) {
        for (unsigned index = 0; index < 4u; index++) {
            struct fixture fixture = baseline();
            fixture.va += offsets[index];
            fixture.l2[0] = fixture.l2[1] = leaves[mode];
            fixture.point_pa[0] += offsets[index];
            fixture.point_pa[1] += offsets[index];
            run_case(&fixture, 1, "BCLDRPCLDRPE");
        }
        for (unsigned attr_index = 0; attr_index < 8u; attr_index++) {
            for (unsigned attr = 0; attr < 256u; attr++) {
                struct fixture fixture = baseline();
                unsigned shift = 8u * attr_index;
                fixture.ctx[0].mair &= ~(UINT64_C(255) << shift);
                fixture.ctx[0].mair |= (uint64_t)attr << shift;
                fixture.ctx[1] = fixture.ctx[0];
                fixture.l2[0] = fixture.l2[1] =
                    (leaves[mode] & ~UINT64_C(28)) | ((uint64_t)attr_index << 2);
                run_case(&fixture, attr_index == 3u && attr == 255u, NULL);
            }
        }
    }
    for (unsigned attr = 0; attr < 256u; attr++) {
        struct fixture fixture = baseline();
        fixture.ctx[0].mair = (UINT64_C(255) << 24) | ((uint64_t)attr << 48);
        fixture.ctx[1] = fixture.ctx[0];
        run_case(&fixture, 1, "BCLDRPCLDRPE");
    }
}

static void descriptors_and_permissions(void)
{
    const uint64_t bad_l1[] = {0, 1, 2, 0x400002, 0x400001,
        UINT64_C(0x1000400003), UINT64_C(1) << 59, UINT64_MAX,
        0x3ff003, 0x4c0003};
    for (unsigned index = 0; index < sizeof(bad_l1) / sizeof(bad_l1[0]); index++) {
        struct fixture fixture = baseline();
        fixture.l1[0] = bad_l1[index];
        run_case(&fixture, 0, "BCLE");
        CHECK(fixture.reads == 1u && fixture.translates == 0u);
    }
    const uint64_t bad_bits[] = {UINT64_C(1) << 5, UINT64_C(1) << 12,
        UINT64_C(1) << 20, UINT64_C(1) << 36, UINT64_C(1) << 47,
        UINT64_C(1) << 51, UINT64_C(1) << 52, UINT64_C(1) << 59};
    for (unsigned index = 0; index < sizeof(bad_bits) / sizeof(bad_bits[0]); index++) {
        struct fixture fixture = baseline();
        fixture.l2[0] |= bad_bits[index];
        run_case(&fixture, 0, "BCLDE");
        CHECK(fixture.translates == 0u);
    }
    for (unsigned type = 0; type < 4u; type++) {
        if (type == 1u) continue;
        struct fixture fixture = baseline();
        fixture.l2[0] = (fixture.l2[0] & ~UINT64_C(3)) | type;
        run_case(&fixture, 0, "BCLDE");
    }
    for (unsigned ap = 0; ap < 4u; ap++) {
        for (unsigned xn = 0; xn < 4u; xn++) {
            struct fixture fixture = baseline();
            fixture.l2[0] &= ~((UINT64_C(3) << 53) | UINT64_C(192));
            fixture.l2[0] |= ((uint64_t)xn << 53) | ((uint64_t)ap << 6);
            fixture.l2[1] = fixture.l2[0];
            run_case(&fixture, (ap == 1u && xn == 3u) || (ap == 3u && xn == 0u), NULL);
        }
    }
    for (unsigned share = 0; share < 3u; share++) {
        struct fixture fixture = baseline();
        fixture.l2[0] = (fixture.l2[0] & ~UINT64_C(768)) | ((uint64_t)share << 8);
        run_case(&fixture, 0, "BCLDE");
    }
    struct fixture fixture = baseline();
    fixture.l2[0] &= ~UINT64_C(1024);
    run_case(&fixture, 0, "BCLDE");
}

static void context_and_bounds(void)
{
    const unsigned offsets64[] = {
        offsetof(struct nlr_z63_ctx, el), offsetof(struct nlr_z63_ctx, mpidr),
        offsetof(struct nlr_z63_ctx, tcr), offsetof(struct nlr_z63_ctx, ttbr),
        offsetof(struct nlr_z63_ctx, mair), offsetof(struct nlr_z63_ctx, sctlr),
        offsetof(struct nlr_z63_ctx, ctr), offsetof(struct nlr_z63_ctx, root),
        offsetof(struct nlr_z63_ctx, pool), offsetof(struct nlr_z63_ctx, physical)
    };
    for (unsigned index = 0; index < sizeof(offsets64) / sizeof(offsets64[0]); index++) {
        struct fixture fixture = baseline();
        uint64_t changed;
        memcpy(&changed, (const unsigned char *)&fixture.ctx[0] + offsets64[index], sizeof(changed));
        changed ^= UINT64_C(1);
        memcpy((unsigned char *)&fixture.ctx[1] + offsets64[index], &changed, sizeof(changed));
        run_case(&fixture, 0, "BCLDRPCE");
    }
    const unsigned offsets32[] = {
        offsetof(struct nlr_z63_ctx, count), offsetof(struct nlr_z63_ctx, cache_smp),
        offsetof(struct nlr_z63_ctx, manager_smp), offsetof(struct nlr_z63_ctx, iline),
        offsetof(struct nlr_z63_ctx, dline), offsetof(struct nlr_z63_ctx, threshold)
    };
    for (unsigned index = 0; index < sizeof(offsets32) / sizeof(offsets32[0]); index++) {
        struct fixture fixture = baseline();
        uint32_t changed;
        memcpy(&changed, (const unsigned char *)&fixture.ctx[0] + offsets32[index], sizeof(changed));
        changed ^= 1u;
        memcpy((unsigned char *)&fixture.ctx[1] + offsets32[index], &changed, sizeof(changed));
        run_case(&fixture, 0, "BCLDRPCE");
    }
    const struct { unsigned offset; uint64_t value; } bad[] = {
        {offsetof(struct nlr_z63_ctx, el), 0},
        {offsetof(struct nlr_z63_ctx, el), 8},
        {offsetof(struct nlr_z63_ctx, mpidr), 1},
        {offsetof(struct nlr_z63_ctx, ttbr), UINT64_C(1) << 48},
        {offsetof(struct nlr_z63_ctx, root), 0},
        {offsetof(struct nlr_z63_ctx, root), UINT64_C(1) << 39},
        {offsetof(struct nlr_z63_ctx, pool), (UINT64_C(1) << 39) - 4096u},
        {offsetof(struct nlr_z63_ctx, pool), UINT64_MAX},
        {offsetof(struct nlr_z63_ctx, physical), (UINT64_C(1) << 36) - 4096u},
        {offsetof(struct nlr_z63_ctx, physical), UINT64_MAX},
        {offsetof(struct nlr_z63_ctx, sctlr), 0},
        {offsetof(struct nlr_z63_ctx, ctr), 0}
    };
    for (unsigned index = 0; index < sizeof(bad) / sizeof(bad[0]); index++) {
        struct fixture fixture = baseline();
        memcpy((unsigned char *)&fixture.ctx[0] + bad[index].offset, &bad[index].value, sizeof(uint64_t));
        run_case(&fixture, 0, "BCE");
        CHECK(fixture.reads == 0u && fixture.translates == 0u);
    }
    const uint64_t tcr_bits[] = {UINT64_C(1) << 7, UINT64_C(1) << 14,
        UINT64_C(1) << 22, UINT64_C(1) << 39, UINT64_C(1) << 40, UINT64_C(1) << 41};
    for (unsigned index = 0; index < sizeof(tcr_bits) / sizeof(tcr_bits[0]); index++) {
        struct fixture fixture = baseline();
        fixture.ctx[0].tcr |= tcr_bits[index];
        run_case(&fixture, 0, "BCE");
    }
    const uint32_t counts[] = {0, 191, 193, UINT32_MAX};
    for (unsigned index = 0; index < 4u; index++) {
        struct fixture fixture = baseline();
        fixture.ctx[0].count = counts[index];
        run_case(&fixture, 0, "BCE");
    }
    struct fixture fixture = baseline();
    fixture.trusted = 0;
    run_case(&fixture, 0, "BCE");
    CHECK(fixture.reads == 0u);
    fixture = baseline();
    fixture.va = UINT64_C(1) << 39;
    run_case(&fixture, 0, "");
    CHECK(fixture.events == 0u);
}

static void translation_and_changes(void)
{
    struct fixture changed_table = baseline();
    changed_table.l1[1] = 0x401003;
    changed_table.second_child_slot = 0x11001800;
    run_case(&changed_table, 0, "BCLDRPCLDRPE");
    for (unsigned step = 0; step < 2u; step++) {
        struct fixture fixture = baseline();
        fixture.root_pa[step]++;
        run_case(&fixture, 0, step ? "BCLDRPCLDRE" : "BCLDRE");
        fixture = baseline();
        fixture.point_pa[step]++;
        run_case(&fixture, 0, step ? "BCLDRPCLDRPE" : "BCLDRPE");
        fixture = baseline();
        fixture.l1[step] = 0x401003;
        fixture.child_slot = 0x11001800;
        fixture.l1[1u - step] = fixture.l1[step];
        fixture.l2[1] ^= UINT64_C(1) << 11;
        run_case(&fixture, 0, "BCLDRPCLDRPE");
    }
    struct fixture fixture = baseline();
    fixture.ctx[0].ttbr += 4096u;
    fixture.ctx[1] = fixture.ctx[0];
    run_case(&fixture, 0, "BCLDRE");
    fixture = baseline();
    fixture.l1[1] = 0;
    run_case(&fixture, 0, "BCLDRPCLE");
    fixture = baseline();
    fixture.l2[1] ^= UINT64_C(1) << 11;
    run_case(&fixture, 0, "BCLDRPCLDRPE");
}

static void failure_order(void)
{
    const int failures[] = {0, -1, -17, -26};
    for (unsigned status = 0; status < sizeof(failures) / sizeof(failures[0]); status++) {
        for (unsigned step = 1; step <= 12u; step++) {
            struct fixture fixture = baseline();
            fixture.fail_at = step;
            fixture.failure = failures[status];
            run_case(&fixture, 0, NULL);
            CHECK(fixture.events <= step + (step != 1u && step != 12u));
        }
    }
    const unsigned translations[] = {5u, 6u, 10u, 11u};
    for (unsigned index = 0; index < 4u; index++) {
        struct fixture fixture = baseline();
        fixture.fail_at = translations[index];
        fixture.failure = 1;
        run_case(&fixture, 0, NULL);
    }
    for (unsigned step = 2; step < 12u; step++) {
        struct fixture fixture = baseline();
        fixture.no_write_at = step;
        run_case(&fixture, 0, NULL);
    }
    struct fixture fixture = baseline();
    struct nlr_z63_cacheable_ops ops = operations(&fixture);
    CHECK(nlr_z63_cacheable_check(NULL, fixture.va) == 0u);
    ops.capture = NULL;
    CHECK(nlr_z63_cacheable_check(&ops, fixture.va) == 0u);
    CHECK(fixture.events == 0u);
}

int main(void)
{
    positive_and_attributes();
    descriptors_and_permissions();
    context_and_bounds();
    translation_and_changes();
    failure_order();
    printf("z63 cacheable tests passed: cases=%u assertions=%u (synthetic only)\n", cases, assertions);
    return 0;
}
