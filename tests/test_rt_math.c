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
    assert(pgs_validate_range_math(0, 0, 4, 4, -1, &blen) == PGS_ERR_INVALID_META);
    assert(pgs_validate_range_math(0, 0, 4, 4, 3, &blen) == PGS_ERR_INVALID_META);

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
    assert(pgs_validate_range_math(0, 1, 4, 4, PGS_NULL_WHEN_EMPTY, &blen) == PGS_ERR_NULL_POINTER);
    assert(pgs_validate_range_math(0, 1, 4, 4, PGS_NULL_FORBIDDEN, &blen) == PGS_ERR_NULL_POINTER);

    /* _nullable (PGS_NULL_ALWAYS): NULL is allowed even when count > 0, sets blen = 0 */
    blen = 777;
    assert(pgs_validate_range_math(0, 1, 4, 4, PGS_NULL_ALWAYS, &blen) == PGS_OK);
    assert(blen == 0);
    blen = 777;
    assert(pgs_validate_range_math(0, 16, 4, 4, PGS_NULL_ALWAYS, &blen) == PGS_OK);
    assert(blen == 0);
    /* PGS_NULL_ALWAYS still checks metadata and mul overflow even for NULL */
    assert(pgs_validate_range_math(0, SIZE_MAX, 4, 4, PGS_NULL_ALWAYS, &blen) == PGS_ERR_SIZE_OVERFLOW);
    /* PGS_NULL_ALWAYS with non-NULL still validates alignment and wraparound */
    assert(pgs_validate_range_math(0x1001, 1, 4, 4, PGS_NULL_ALWAYS, &blen) == PGS_ERR_MISALIGNED);
    assert(pgs_validate_range_math(UINTPTR_MAX - 3, 4, 4, 1, PGS_NULL_ALWAYS, &blen) == PGS_ERR_ADDR_WRAPAROUND);
    assert(pgs_validate_range_math(0x2000, 1, 4, 4, PGS_NULL_ALWAYS, &blen) == PGS_OK);
    assert(blen == 4);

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

    /* Fused 2-region + disjoint validator */
    size_t l1 = 999, l2 = 999;
    int fail_reg = 99;

    /* Invalid output pointers */
    assert(pgs_validate_2regions_disjoint_math(0x1000, 4, 4, 4, 1, 0x2000, 4, 4, 4, 1, NULL, &l2, &fail_reg) == PGS_ERR_INVALID_META);
    assert(fail_reg == 0);
    fail_reg = 99;
    assert(pgs_validate_2regions_disjoint_math(0x1000, 4, 4, 4, 1, 0x2000, 4, 4, 4, 1, &l1, NULL, &fail_reg) == PGS_ERR_INVALID_META);
    assert(fail_reg == 0);
    assert(pgs_validate_2regions_disjoint_math(0x1000, 4, 4, 4, 1, 0x2000, 4, 4, 4, 1, NULL, NULL, NULL) == PGS_ERR_INVALID_META);

    /* Region 1 failure */
    fail_reg = 0;
    assert(pgs_validate_2regions_disjoint_math(0x1001, 4, 4, 4, 1, 0x2000, 4, 4, 4, 1, &l1, &l2, &fail_reg) == PGS_ERR_MISALIGNED);
    assert(fail_reg == 1);
    assert(pgs_validate_2regions_disjoint_math(0, 4, 4, 4, 1, 0x2000, 4, 4, 4, 1, &l1, &l2, NULL) == PGS_ERR_NULL_POINTER);

    /* Region 2 failure */
    fail_reg = 0;
    assert(pgs_validate_2regions_disjoint_math(0x1000, 4, 4, 4, 1, 0x2002, 4, 4, 4, 1, &l1, &l2, &fail_reg) == PGS_ERR_MISALIGNED);
    assert(fail_reg == 2);
    assert(pgs_validate_2regions_disjoint_math(0x1000, 4, 4, 4, 1, 0, 4, 4, 4, 1, &l1, &l2, NULL) == PGS_ERR_NULL_POINTER);

    /* Overlap failure (both directions + identical) */
    fail_reg = 0;
    assert(pgs_validate_2regions_disjoint_math(0x1000, 4, 4, 4, 1, 0x100C, 4, 4, 4, 1, &l1, &l2, &fail_reg) == PGS_ERR_OVERLAP);
    assert(fail_reg == 3);
    fail_reg = 0;
    assert(pgs_validate_2regions_disjoint_math(0x100C, 4, 4, 4, 1, 0x1000, 4, 4, 4, 1, &l1, &l2, &fail_reg) == PGS_ERR_OVERLAP);
    assert(fail_reg == 3);
    assert(pgs_validate_2regions_disjoint_math(0x1000, 4, 4, 4, 1, 0x1000, 4, 4, 4, 1, &l1, &l2, NULL) == PGS_ERR_OVERLAP);

    /* Exact touching boundaries (both orders) -> disjoint OK */
    fail_reg = 99;
    l1 = 0; l2 = 0;
    assert(pgs_validate_2regions_disjoint_math(0x1000, 4, 4, 4, 1, 0x1010, 4, 4, 4, 1, &l1, &l2, &fail_reg) == PGS_OK);
    assert(l1 == 16 && l2 == 16 && fail_reg == 0);
    fail_reg = 99;
    assert(pgs_validate_2regions_disjoint_math(0x1010, 4, 4, 4, 1, 0x1000, 4, 4, 4, 1, &l1, &l2, &fail_reg) == PGS_OK);
    assert(l1 == 16 && l2 == 16 && fail_reg == 0);
    assert(pgs_validate_2regions_disjoint_math(0x1000, 4, 4, 4, 1, 0x1010, 4, 4, 4, 1, &l1, &l2, NULL) == PGS_OK);

    /* Empty or _nullable (PGS_NULL_ALWAYS) skips overlap (including when empty ptr lies inside other range) */
    fail_reg = 99;
    assert(pgs_validate_2regions_disjoint_math(0x1004, 0, 4, 4, 1, 0x1000, 4, 4, 4, 1, &l1, &l2, &fail_reg) == PGS_OK);
    assert(l1 == 0 && l2 == 16 && fail_reg == 0);
    assert(pgs_validate_2regions_disjoint_math(0x1000, 4, 4, 4, 1, 0x1004, 0, 4, 4, 1, &l1, &l2, &fail_reg) == PGS_OK);
    assert(l1 == 16 && l2 == 0 && fail_reg == 0);
    assert(pgs_validate_2regions_disjoint_math(0, 4, 4, 4, PGS_NULL_ALWAYS, 0x1000, 4, 4, 4, 0, &l1, &l2, &fail_reg) == PGS_OK);
    assert(l1 == 0 && l2 == 16 && fail_reg == 0);
    assert(pgs_validate_2regions_disjoint_math(0x1000, 4, 4, 4, 0, 0, 4, 4, 4, PGS_NULL_ALWAYS, &l1, &l2, &fail_reg) == PGS_OK);
    assert(l1 == 16 && l2 == 0 && fail_reg == 0);

    /* 1-byte region overlap (kills len1 > 1 / len2 > 1 mutants) */
    fail_reg = 0;
    assert(pgs_validate_2regions_disjoint_math(0x1000, 1, 1, 1, 0, 0x1000, 4, 1, 1, 0, &l1, &l2, &fail_reg) == PGS_ERR_OVERLAP);
    assert(fail_reg == 3);
    fail_reg = 0;
    assert(pgs_validate_2regions_disjoint_math(0x1000, 4, 1, 1, 0, 0x1000, 1, 1, 1, 0, &l1, &l2, &fail_reg) == PGS_ERR_OVERLAP);
    assert(fail_reg == 3);

    printf("test_rt_math: ALL PASSED\n");
    return 0;
}
