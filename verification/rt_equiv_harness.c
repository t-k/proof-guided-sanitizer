#define PGS_NO_ASAN_LINK 1
#include "pgs_rt.c"

/*
 * PulseEquiv equivalence harness for runtime/pgs_rt.c:
 * Proves that the production fused validator `pgs_validate_2regions_disjoint_math`
 * (called directly by `__pgs_check_2regions_disjoint`) is observationally identical
 * to calling `pgs_validate_range_math` twice plus `pgs_validate_disjoint_math`,
 * including status code, failed_region diagnostic code, and computed byte lengths.
 */
static size_t decode_align(uint64_t code) {
    uint64_t kind = code & 3u;
    if (kind == 0u) {
        return 0u; /* invalid: zero */
    }
    if (kind == 1u) {
        return 3u; /* invalid: non-power-of-2 */
    }
    return (size_t)1u << ((code >> 2) & 63u);
}

static uint64_t pack_result(pgs_status_t st, int failed_region, size_t len1, size_t len2) {
    if (st != PGS_OK) {
        return ((uint64_t)(uint32_t)st) | (((uint64_t)(uint32_t)failed_region) << 16);
    }
    /* On PGS_OK, mix exact byte lengths into the 64-bit observational result (multiplier-free). */
    uint64_t l1 = (uint64_t)len1;
    uint64_t l2 = (uint64_t)len2;
    return ((l1 ^ ((l2 << 13) | (l2 >> 51))) << 8) | 0xffu;
}

uint64_t rt_check_2regions_fused(uintptr_t a1,
                                 size_t c1,
                                 size_t sz1,
                                 uintptr_t a2,
                                 size_t c2,
                                 size_t sz2,
                                 uint64_t flags) {
    size_t al1 = decode_align(flags & 0xffu);
    size_t al2 = decode_align((flags >> 8) & 0xffu);
    int allow_null1 = (int)((flags >> 16) & 1u);
    int allow_null2 = (int)((flags >> 17) & 1u);

    size_t len1 = 0, len2 = 0;
    int failed_region = 0;
    pgs_status_t st = pgs_validate_2regions_disjoint_math(
        a1, c1, sz1, al1, allow_null1,
        a2, c2, sz2, al2, allow_null2,
        &len1, &len2, &failed_region);
    return pack_result(st, failed_region, len1, len2);
}

uint64_t rt_check_2regions_separate(uintptr_t a1,
                                    size_t c1,
                                    size_t sz1,
                                    uintptr_t a2,
                                    size_t c2,
                                    size_t sz2,
                                    uint64_t flags) {
    size_t al1 = decode_align(flags & 0xffu);
    size_t al2 = decode_align((flags >> 8) & 0xffu);
    int allow_null1 = (int)((flags >> 16) & 1u);
    int allow_null2 = (int)((flags >> 17) & 1u);

    size_t len1 = 0, len2 = 0;
    pgs_status_t st1 = pgs_validate_range_math(a1, c1, sz1, al1, allow_null1, &len1);
    if (st1 != PGS_OK) {
        return pack_result(st1, 1, 0, 0);
    }
    pgs_status_t st2 = pgs_validate_range_math(a2, c2, sz2, al2, allow_null2, &len2);
    if (st2 != PGS_OK) {
        return pack_result(st2, 2, 0, 0);
    }
    pgs_status_t st_d = pgs_validate_disjoint_math(a1, c1, sz1, a2, c2, sz2);
    if (st_d != PGS_OK) {
        return pack_result(st_d, 3, 0, 0);
    }
    return pack_result(PGS_OK, 0, len1, len2);
}
