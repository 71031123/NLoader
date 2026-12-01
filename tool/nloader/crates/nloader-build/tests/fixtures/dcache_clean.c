#include <assert.h>
#include <stdint.h>

#define NLR_OK 0
#define NLR_NOT_READY -5
#define NLR_EXEC_REGION_BYTES 0x200000u
#define NLR_EXEC_FLAGS_W 0x0cu
static _Alignas(0x200000) uint8_t image[NLR_EXEC_REGION_BYTES];
static uint32_t calls, predicate_calls, denied, audit_calls;
static int audit_result;

static int32_t nlr_exec_audit(void *page, uint32_t bytes, uint32_t flags)
{
    audit_calls++;
    assert(flags == NLR_EXEC_FLAGS_W);
    return page != image || bytes != sizeof image ? NLR_NOT_READY : audit_result;
}

static uint32_t predicate(void *page)
{
    uintptr_t address = (uintptr_t)page;
    assert(address >= (uintptr_t)image && address < (uintptr_t)image + sizeof image);
    predicate_calls++;
    return predicate_calls != denied;
}

static void clean(void *page, uint32_t bytes)
{
    assert(page == image + calls * 0x80000u);
    assert(bytes == 0x80000u);
    assert(predicate_calls == 2u * (calls + 1u));
    calls++;
}

#define NLR_EXEC_CACHEABLE ((uintptr_t)predicate)
#define NLR_EXEC_CLEAN ((uintptr_t)clean)

/* ADAPTER_UNDER_TEST */

static void reset(void)
{
    calls = predicate_calls = audit_calls = denied = 0;
    audit_result = 0;
}

int main(void)
{
    reset();
    assert(nlr_exec_clean(image, sizeof image) == NLR_OK);
    assert(calls == 4u && predicate_calls == 8u && audit_calls == 1u);
    for (uint32_t failure = 1; failure <= 8u; failure++) {
        reset();
        denied = failure;
        assert(nlr_exec_clean(image, sizeof image) == NLR_NOT_READY);
        assert(calls == (failure - 1u) / 2u && predicate_calls == failure);
    }
    reset();
    audit_result = NLR_NOT_READY;
    assert(nlr_exec_clean(image, sizeof image) == NLR_NOT_READY);
    assert(!calls && !predicate_calls);
    const uint32_t invalid[] = {0, 1, 0x1fffff, 0x200001, UINT32_MAX};
    for (unsigned index = 0; index < sizeof invalid / sizeof invalid[0]; index++) {
        reset();
        assert(nlr_exec_clean(image, invalid[index]) == NLR_NOT_READY);
        assert(!calls && !predicate_calls);
    }
    reset();
    assert(nlr_exec_clean(image + 1, sizeof image) == NLR_NOT_READY);
    assert(!calls && !predicate_calls);
    return 0;
}
