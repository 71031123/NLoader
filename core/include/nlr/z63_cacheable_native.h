#include "nlr/z63_cacheable.h"

struct nlr_exec_z63_window {
    uint64_t daif, par;
    int active, captured;
    struct nlr_z63_ctx bounds;
};

#if defined(__aarch64__)
static int nlr_exec_z63_readable(uint64_t address, uint64_t bytes, uint64_t *physical)
{
    if (!bytes || address >= (UINT64_C(1) << 39) ||
        bytes > (UINT64_C(1) << 39) - address)
        return 0;
    uint64_t start = address & ~UINT64_C(4095);
    uint64_t last = (address + bytes - 1u) & ~UINT64_C(4095);
    for (uint64_t page = start;; page += 4096u) {
        uint64_t par;
        __asm__ volatile("at s1e1r, %0\n\tisb\n\tmrs %1, par_el1"
                         : "+r"(page), "=r"(par) : : "memory");
        if ((par & 1u) || (par >> 56) != 255u)
            return 0;
        if (page == start && physical)
            *physical = (par & UINT64_C(0x0000000ffffff000)) | (address & 4095u);
        if (page == last)
            return 1;
    }
}

static int nlr_exec_z63_begin(void *opaque, uintptr_t address)
{
    struct nlr_exec_z63_window *window = opaque;
    uint64_t el, mpidr;
    (void)address;
    __asm__ volatile("mrs %0, CurrentEL" : "=r"(el));
    if (el != 4u)
        return 0;
    __asm__ volatile("mrs %0, mpidr_el1" : "=r"(mpidr));
    if (mpidr & UINT64_C(0xff00ffffff))
        return 0;
    __asm__ volatile("mrs %0, daif\n\tmsr daifset, #15\n\tisb\n\tmrs %1, par_el1"
                     : "=r"(window->daif), "=r"(window->par) : : "memory");
    window->active = 1;
    return 1;
}

static int nlr_exec_z63_end(void *opaque)
{
    struct nlr_exec_z63_window *window = opaque;
    if (!window->active)
        return 0;
    __asm__ volatile("dsb sy\n\tmsr par_el1, %0\n\tmsr daif, %1\n\tisb"
                     : : "r"(window->par), "r"(window->daif) : "memory");
    window->active = 0;
    return 1;
}

static int nlr_exec_z63_capture(void *opaque, struct nlr_z63_ctx *ctx)
{
    struct nlr_exec_z63_window *window = opaque;
    if (!window->active ||
        !nlr_exec_z63_readable(NLR_EXEC_MANAGER, 0x40u, 0) ||
        !nlr_exec_z63_readable(NLR_EXEC_CACHE_MANAGER, 0x40u, 0))
        return 0;
    __asm__ volatile("mrs %0, CurrentEL" : "=r"(ctx->el));
    __asm__ volatile("mrs %0, mpidr_el1" : "=r"(ctx->mpidr));
    __asm__ volatile("mrs %0, tcr_el1" : "=r"(ctx->tcr));
    __asm__ volatile("mrs %0, ttbr0_el1" : "=r"(ctx->ttbr));
    __asm__ volatile("mrs %0, mair_el1" : "=r"(ctx->mair));
    __asm__ volatile("mrs %0, sctlr_el1" : "=r"(ctx->sctlr));
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctx->ctr));
    const volatile uint8_t *manager = (void *)NLR_EXEC_MANAGER;
    const volatile uint8_t *cache = (void *)NLR_EXEC_CACHE_MANAGER;
    ctx->root = *(const volatile uint64_t *)(manager + 0);
    ctx->pool = *(const volatile uint64_t *)(manager + 8);
    ctx->count = *(const volatile uint32_t *)(manager + 0x10);
    ctx->physical = *(const volatile uint64_t *)(manager + 0x30);
    ctx->manager_smp = manager[0x38];
    ctx->cache_smp = cache[0];
    ctx->threshold = *(const volatile uint32_t *)(cache + 0x28);
    ctx->iline = *(const volatile uint32_t *)(cache + 0x38);
    ctx->dline = *(const volatile uint32_t *)(cache + 0x3c);
    if (!nlr_z63_ctx_ok(ctx))
        return 0;
    uint64_t physical;
    if (!nlr_exec_z63_readable(ctx->root, 4096u, &physical) ||
        physical != (ctx->ttbr & UINT64_C(0x0000fffffffff000)))
        return 0;
    for (uint32_t index = 0; index < ctx->count; ++index) {
        uint64_t offset = (uint64_t)index * 4096u;
        if (!nlr_exec_z63_readable(ctx->pool + offset, 4096u, &physical) ||
            physical != ctx->physical + offset)
            return 0;
    }
    if (!window->captured) {
        window->bounds.root = ctx->root;
        window->bounds.pool = ctx->pool;
        window->bounds.count = ctx->count;
        window->captured = 1;
    }
    return 1;
}

static int nlr_exec_z63_read(void *opaque, uint64_t address, uint64_t *value)
{
    struct nlr_exec_z63_window *window = opaque;
    const struct nlr_z63_ctx *ctx = &window->bounds;
    uint64_t pool_bytes = (uint64_t)ctx->count * 4096u;
    int root = address >= ctx->root && address - ctx->root <= 4096u - 8u;
    int pool = address >= ctx->pool && address - ctx->pool <= pool_bytes - 8u;
    if (!window->active || !window->captured || (address & 7u) ||
        !(root || pool) || !nlr_exec_z63_readable(address, 8u, 0))
        return 0;
    *value = *(const volatile uint64_t *)(uintptr_t)address;
    return 1;
}

static int32_t nlr_exec_z63_translate(void *opaque, uintptr_t address, uint64_t *physical)
{
    struct nlr_exec_z63_window *window = opaque;
    if (!window->active || !window->captured)
        return -1;
    int32_t (*translate)(const volatile void *, uintptr_t, uint64_t *) =
        (void *)NLR_EXEC_TRANSLATE;
    return translate((void *)NLR_EXEC_MANAGER, address, physical);
}
#endif

static uint32_t nlr_exec_z63_cacheable(void *address)
{
#if defined(__aarch64__)
    struct nlr_exec_z63_window window = {0};
    const struct nlr_z63_cacheable_ops ops = {
        .opaque = &window,
        .window_begin = nlr_exec_z63_begin,
        .window_end = nlr_exec_z63_end,
        .capture = nlr_exec_z63_capture,
        .read_u64 = nlr_exec_z63_read,
        .translate = nlr_exec_z63_translate,
    };
    return nlr_z63_cacheable_check(&ops, (uintptr_t)address);
#else
    (void)address;
    return 0;
#endif
}

#define NLR_EXEC_CACHEABLE nlr_exec_z63_cacheable
