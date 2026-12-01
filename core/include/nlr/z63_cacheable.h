#ifndef NLR_Z63_CACHEABLE_H
#define NLR_Z63_CACHEABLE_H

#include <stdint.h>
#include <stddef.h>

struct nlr_z63_ctx {
    uint64_t el, mpidr, tcr, ttbr, mair, sctlr, ctr;
    uint64_t root, pool, physical;
    uint32_t count, cache_smp, manager_smp, iline, dline, threshold;
};

struct nlr_z63_cacheable_ops {
    void *opaque;
    int (*window_begin)(void *, uintptr_t);
    int (*window_end)(void *);
    int (*capture)(void *, struct nlr_z63_ctx *);
    int (*read_u64)(void *, uint64_t, uint64_t *);
    int32_t (*translate)(void *, uintptr_t, uint64_t *);
};

struct nlr_z63_obs {
    uint64_t l1_slot, l2_slot, l1, l2, root_pa, point_pa;
};

static inline int nlr_z63_ctx_ok(const struct nlr_z63_ctx *ctx)
{
    const uint64_t va_limit = UINT64_C(1) << 39;
    const uint64_t pa_limit = UINT64_C(1) << 36;
    const uint64_t forbidden = (UINT64_C(1) << 7) |
        (UINT64_C(1) << 22) | (UINT64_C(1) << 39) |
        (UINT64_C(1) << 40) | (UINT64_C(1) << 41);
    uint64_t pool_bytes = (uint64_t)ctx->count * 4096u;
    uint32_t iline = 4u << (ctx->ctr & 15u);
    uint32_t dline = 4u << ((ctx->ctr >> 16) & 15u);
    return ctx->el == 4 && !(ctx->mpidr & UINT64_C(0xff00ffffff)) &&
        (ctx->tcr & 63u) == 25u && !((ctx->tcr >> 14) & 3u) &&
        !(ctx->tcr & forbidden) && !(ctx->ttbr >> 48) &&
        (ctx->sctlr & 0x1005u) == 0x1005u &&
        ((ctx->mair >> 24) & 255u) == 255u &&
        !ctx->cache_smp && !ctx->manager_smp && dline == 64u &&
        iline <= 4096u && ctx->iline == iline && ctx->dline == dline &&
        ctx->threshold && ctx->count == 192u && ctx->root && ctx->pool &&
        !((ctx->root | ctx->pool | ctx->physical) & 4095u) &&
        ctx->root < va_limit && 4096u <= va_limit - ctx->root &&
        ctx->pool < va_limit && pool_bytes <= va_limit - ctx->pool &&
        ctx->physical < pa_limit && pool_bytes <= pa_limit - ctx->physical;
}

static inline int nlr_z63_leaf_ok(const struct nlr_z63_ctx *ctx,
                                 uint64_t descriptor)
{
    const uint64_t xn_mask = UINT64_C(3) << 53;
    const uint64_t supported = UINT64_C(0x0000000fffe00000) |
        UINT64_C(0xfdf) | xn_mask;
    unsigned attr_index = (unsigned)((descriptor >> 2) & 7u);
    unsigned attr = (unsigned)((ctx->mair >> (8u * attr_index)) & 255u);
    unsigned ap = (unsigned)((descriptor >> 6) & 3u);
    uint64_t xn = descriptor & xn_mask;
    return !(descriptor & ~supported) && (descriptor & 3u) == 1u &&
        attr_index == 3u && attr == 255u &&
        ((descriptor >> 8) & 3u) == 3u && (descriptor & 0x400u) &&
        ((ap == 1u && xn == xn_mask) || (ap == 3u && !xn));
}

static inline int nlr_z63_observe(const struct nlr_z63_cacheable_ops *ops,
                                 const struct nlr_z63_ctx *ctx,
                                 uintptr_t address, struct nlr_z63_obs *out)
{
    const uint64_t va = (uint64_t)address;
    const uint64_t pa_limit = UINT64_C(1) << 36;
    const uint64_t page_mask = UINT64_C(0x0000000ffffff000);
    const uint64_t block_mask = UINT64_C(0x0000000fffe00000);
    uint64_t pool_bytes, child_pa, offset, table, expected;
    if (va >= (UINT64_C(1) << 39))
        return 0;
    out->l1_slot = ctx->root + ((va >> 30) & 511u) * 8u;
    out->l1 = UINT64_MAX;
    if (ops->read_u64(ops->opaque, out->l1_slot, &out->l1) <= 0 ||
        (out->l1 & 3u) != 3u || (out->l1 & ~(page_mask | UINT64_C(3))))
        return 0;
    child_pa = out->l1 & page_mask;
    pool_bytes = (uint64_t)ctx->count * 4096u;
    if (child_pa < ctx->physical)
        return 0;
    offset = child_pa - ctx->physical;
    if (offset >= pool_bytes || 4096u > pool_bytes - offset)
        return 0;
    table = ctx->pool + offset;
    out->l2_slot = table + ((va >> 21) & 511u) * 8u;
    out->l2 = UINT64_MAX;
    if (ops->read_u64(ops->opaque, out->l2_slot, &out->l2) <= 0 ||
        !nlr_z63_leaf_ok(ctx, out->l2))
        return 0;
    expected = (out->l2 & block_mask) | (va & UINT64_C(0x1fffff));
    out->root_pa = UINT64_MAX;
    if (ops->translate(ops->opaque, (uintptr_t)ctx->root, &out->root_pa) != 0 ||
        out->root_pa >= pa_limit || (out->root_pa & 4095u) ||
        out->root_pa != (ctx->ttbr & UINT64_C(0x0000fffffffff000)))
        return 0;
    out->point_pa = UINT64_MAX;
    return ops->translate(ops->opaque, address, &out->point_pa) == 0 &&
        out->point_pa == expected;
}

static inline int nlr_z63_same_ctx(const struct nlr_z63_ctx *first,
                                  const struct nlr_z63_ctx *second)
{
    return first->el == second->el && first->mpidr == second->mpidr &&
        first->tcr == second->tcr && first->ttbr == second->ttbr &&
        first->mair == second->mair && first->sctlr == second->sctlr &&
        first->ctr == second->ctr && first->root == second->root &&
        first->pool == second->pool && first->physical == second->physical &&
        first->count == second->count && first->cache_smp == second->cache_smp &&
        first->manager_smp == second->manager_smp &&
        first->iline == second->iline && first->dline == second->dline &&
        first->threshold == second->threshold;
}

static inline int nlr_z63_same_obs(const struct nlr_z63_obs *first,
                                  const struct nlr_z63_obs *second)
{
    return first->l1_slot == second->l1_slot &&
        first->l2_slot == second->l2_slot && first->l1 == second->l1 &&
        first->l2 == second->l2 && first->root_pa == second->root_pa &&
        first->point_pa == second->point_pa;
}

static inline uint32_t nlr_z63_cacheable_check(
    const struct nlr_z63_cacheable_ops *ops, uintptr_t address)
{
    struct nlr_z63_ctx first = {0}, second = {0};
    struct nlr_z63_obs before = {0}, after = {0};
    int accepted, released;
    if (!ops || !ops->window_begin || !ops->window_end || !ops->capture ||
        !ops->read_u64 || !ops->translate ||
        (uint64_t)address >= (UINT64_C(1) << 39))
        return 0;
    if (ops->window_begin(ops->opaque, address) <= 0)
        return 0;
    accepted = ops->capture(ops->opaque, &first) > 0 && nlr_z63_ctx_ok(&first) &&
        nlr_z63_observe(ops, &first, address, &before) &&
        ops->capture(ops->opaque, &second) > 0 && nlr_z63_ctx_ok(&second) &&
        nlr_z63_same_ctx(&first, &second) &&
        nlr_z63_observe(ops, &second, address, &after) &&
        nlr_z63_same_obs(&before, &after);
    released = ops->window_end(ops->opaque);
    return accepted && released > 0 ? 1u : 0u;
}

#endif
