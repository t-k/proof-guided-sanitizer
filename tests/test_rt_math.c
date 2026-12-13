#include "pgs_rt.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

int main(void) {
    size_t blen = 999;

    /* Invalid metadata */
    assert(pgs_validate_range_math(0x1000, 4, 0, 4, 1, &blen) == PGS_ERR_INVALID_META);
    assert(pgs_validate_range_math(0x1000, 4, 4, 0, 1, &blen) == PGS_ERR_INVALID_META);
    assert(pgs_validate_range_math(0x1000, 4, 4, 3, 1, &blen) == PGS_ERR_INVALID_META);
    assert(pgs_validate_range_math(0x1000, 4, 4, 4, 1, NULL) == PGS_ERR_INVALID_META);

    /* Size multiplication overflow */
    assert(pgs_validate_range_math(0x1000, SIZE_MAX / 2 + 1, 2, 2, 1, &blen) == PGS_ERR_SIZE_OVERFLOW);
    assert(pgs_validate_range_math(0x1000, SIZE_MAX, 4, 4, 1, &blen) == PGS_ERR_SIZE_OVERFLOW);

    /* Empty length */
    blen = 123;
    assert(pgs_validate_range_math(0, 0, 4, 4, 1, &blen) == PGS_OK);
    assert(blen == 0);
    assert(pgs_validate_range_math(0, 0, 4, 4, 0, &blen) == PGS_ERR_NULL_POINTER);
    assert(pgs_validate_range_math(0x1000, 0, 4, 4, 0, &blen) == PGS_OK);
    assert(blen == 0);

    /* Non-empty null */
    assert(pgs_validate_range_math(0, 1, 4, 4, 1, &blen) == PGS_ERR_NULL_POINTER);

    /* Alignment */
    assert(pgs_validate_range_math(0x1001, 4, 4, 4, 1, &blen) == PGS_ERR_MISALIGNED);
    assert(pgs_validate_range_math(0x1002, 4, 4, 4, 1, &blen) == PGS_ERR_MISALIGNED);
    assert(pgs_validate_range_math(0x1001, 4, 1, 1, 1, &blen) == PGS_OK);
    assert(blen == 4);

    /* Address wraparound */
    assert(pgs_validate_range_math(UINTPTR_MAX - 15, 4, 4, 1, 1, &blen) == PGS_ERR_ADDR_WRAPAROUND);
    assert(pgs_validate_range_math(UINTPTR_MAX - 16, 4, 4, 1, 1, &blen) == PGS_OK);
    assert(blen == 16);

    /* Normal valid */
    assert(pgs_validate_range_math(0x2000, 16, 4, 4, 0, &blen) == PGS_OK);
    assert(blen == 64);

    /* Disjoint math: invalid metadata */
    assert(pgs_validate_disjoint_math(0x1000, 4, 0, 0x2000, 4, 4) == PGS_ERR_INVALID_META);
    assert(pgs_validate_disjoint_math(0x1000, 4, 4, 0x2000, 4, 0) == PGS_ERR_INVALID_META);

    /* Disjoint math: size overflow */
    assert(pgs_validate_disjoint_math(0x1000, SIZE_MAX, 4, 0x2000, 4, 4) == PGS_ERR_SIZE_OVERFLOW);
    assert(pgs_validate_disjoint_math(0x1000, 4, 4, 0x2000, SIZE_MAX, 4) == PGS_ERR_SIZE_OVERFLOW);

    /* Disjoint math: empty (including empty slice whose pointer sits inside the other range) */
    assert(pgs_validate_disjoint_math(0x1000, 0, 4, 0x1000, 4, 4) == PGS_OK);
    assert(pgs_validate_disjoint_math(0x1000, 4, 4, 0x1000, 0, 4) == PGS_OK);
    assert(pgs_validate_disjoint_math(0x1004, 0, 4, 0x1000, 4, 4) == PGS_OK);
    assert(pgs_validate_disjoint_math(0x1000, 4, 4, 0x1004, 0, 4) == PGS_OK);

    /* Disjoint math: address wraparound */
    assert(pgs_validate_disjoint_math(UINTPTR_MAX - 3, 4, 4, 0x2000, 4, 4) == PGS_ERR_ADDR_WRAPAROUND);
    assert(pgs_validate_disjoint_math(0x1000, 4, 4, UINTPTR_MAX - 3, 4, 4) == PGS_ERR_ADDR_WRAPAROUND);

    /* Disjoint math: exact touching boundaries (disjoint!) */
    assert(pgs_validate_disjoint_math(0x1000, 4, 4, 0x1010, 4, 4) == PGS_OK);
    assert(pgs_validate_disjoint_math(0x1010, 4, 4, 0x1000, 4, 4) == PGS_OK);

    /* Disjoint math: 1-byte overlap from either side & identical */
    assert(pgs_validate_disjoint_math(0x1000, 4, 4, 0x100F, 4, 4) == PGS_ERR_OVERLAP);
    assert(pgs_validate_disjoint_math(0x100F, 4, 4, 0x1000, 4, 4) == PGS_ERR_OVERLAP);
    assert(pgs_validate_disjoint_math(0x1000, 4, 4, 0x1000, 4, 4) == PGS_ERR_OVERLAP);
    assert(pgs_validate_disjoint_math(0x1004, 1, 4, 0x1000, 4, 4) == PGS_ERR_OVERLAP);

    printf("test_rt_math: ALL PASSED\n");
    return 0;
}
