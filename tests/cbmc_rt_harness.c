#include "pgs_rt.h"
#include <assert.h>
#include <stdint.h>

void cbmc_check_rt(void) {
    uintptr_t addr;
    size_t count;
    size_t elem_size;
    size_t align;
    int allow_null;
    size_t byte_len = 0;

    __CPROVER_assume(elem_size <= 64);

    pgs_status_t st = pgs_validate_range_math(
        addr, count, elem_size, align, allow_null, &byte_len);

    if (st == PGS_OK) {
        assert(elem_size > 0);
        assert(align > 0 && (align & (align - 1)) == 0);
        assert((__uint128_t)count * (__uint128_t)elem_size == (__uint128_t)byte_len);
        if (byte_len > 0) {
            assert(addr != 0);
            assert((addr & (align - 1)) == 0);
            assert(addr + byte_len >= addr);
        } else {
            assert(allow_null || addr != 0);
        }
    }

    uintptr_t a1, a2;
    size_t c1, sz1, c2, sz2;
    __CPROVER_assume(sz1 <= 64 && sz2 <= 64);
    pgs_status_t ds = pgs_validate_disjoint_math(a1, c1, sz1, a2, c2, sz2);
    if (ds == PGS_OK) {
        assert(sz1 > 0 && sz2 > 0);
        if (c1 > 0 && c2 > 0) {
            __uint128_t l1 = (__uint128_t)c1 * (__uint128_t)sz1;
            __uint128_t l2 = (__uint128_t)c2 * (__uint128_t)sz2;
            assert(l1 <= SIZE_MAX && l2 <= SIZE_MAX);
            assert(a1 + (size_t)l1 >= a1 && a2 + (size_t)l2 >= a2);
            assert(a1 + (size_t)l1 <= a2 || a2 + (size_t)l2 <= a1);
        }
    }
}
