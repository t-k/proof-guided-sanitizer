#include "pgs_rt.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/*
 * targeted-fuzzing / libFuzzer harness for runtime/pgs_rt.c boundary arithmetic.
 * Calls the production fused validator `pgs_validate_2regions_disjoint_math`
 * directly and cross-checks it against `pgs_validate_range_math` + `pgs_validate_disjoint_math`.
 */
static size_t fuzz_decode_align(uint8_t sel) {
    uint8_t kind = sel & 3u;
    if (kind == 0u) {
        return 0u; /* invalid: zero */
    }
    if (kind == 1u) {
        return 3u; /* invalid: non-power-of-2 */
    }
    return (size_t)1u << ((sel >> 2) & 63u);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64) {
        return 0;
    }

    uintptr_t a1 = 0, a2 = 0;
    size_t c1 = 0, sz1 = 0;
    size_t c2 = 0, sz2 = 0;
    memcpy(&a1, data + 0, sizeof(a1));
    memcpy(&c1, data + 8, sizeof(c1));
    memcpy(&sz1, data + 16, sizeof(sz1));
    memcpy(&a2, data + 32, sizeof(a2));
    memcpy(&c2, data + 40, sizeof(c2));
    memcpy(&sz2, data + 48, sizeof(sz2));

    int allow_null1 = (data[24] & 0x80) != 0;
    int allow_null2 = (data[56] & 0x80) != 0;
    size_t al1 = fuzz_decode_align(data[26]);
    size_t al2 = fuzz_decode_align(data[58]);

    /* Keep sz non-zero and realistic most of the time, while still exercising 0/large. */
    if ((data[25] & 1) == 0) {
        sz1 = (sz1 & 63) + 1;
    }
    if ((data[57] & 1) == 0) {
        sz2 = (sz2 & 63) + 1;
    }

    size_t len1 = 0, len2 = 0;
    pgs_status_t st1 = pgs_validate_range_math(a1, c1, sz1, al1, allow_null1, &len1);
    pgs_status_t st2 = pgs_validate_range_math(a2, c2, sz2, al2, allow_null2, &len2);
    pgs_status_t st_disj = pgs_validate_disjoint_math(a1, c1, sz1, a2, c2, sz2);

    size_t flen1 = 0, flen2 = 0;
    int failed_region = 0;
    pgs_status_t fused = pgs_validate_2regions_disjoint_math(
        a1, c1, sz1, al1, allow_null1,
        a2, c2, sz2, al2, allow_null2,
        &flen1, &flen2, &failed_region);

    pgs_status_t sep = (st1 != PGS_OK) ? st1 : ((st2 != PGS_OK) ? st2 : st_disj);
    int expected_failed_region = (st1 != PGS_OK) ? 1 : ((st2 != PGS_OK) ? 2 : ((st_disj != PGS_OK) ? 3 : 0));
    if (fused != sep || failed_region != expected_failed_region) {
        __builtin_trap();
    }
    if (fused == PGS_OK && (flen1 != len1 || flen2 != len2)) {
        __builtin_trap();
    }

    /* Postcondition invariants on valid ranges */
    if (st1 == PGS_OK && len1 > 0) {
        if (a1 == 0 || (a1 & (al1 - 1)) != 0 || a1 + len1 < a1) {
            __builtin_trap();
        }
    }
    if (st1 == PGS_OK && st2 == PGS_OK && st_disj == PGS_OK && len1 > 0 && len2 > 0) {
        if (!(a1 + len1 <= a2 || a2 + len2 <= a1)) {
            __builtin_trap();
        }
    }
    return 0;
}
