#include <assert.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern void add_one_u16(int32_t *dst, const uint16_t *src, size_t len);
extern void xor_cipher(uint8_t *dst, const uint8_t *src, size_t len, uint8_t key);
extern int32_t weight_scalar(uint16_t x);
extern void weight_map(int32_t *dst, const uint16_t *src, size_t len);
extern uint32_t bounded_sum_u16(const uint16_t *src, size_t len);
extern int32_t unverified_add(int32_t a, int32_t b);
extern void unverified_write(int32_t *buf, size_t idx, int32_t val);
extern int32_t rejected_c2pulse_cheat(int32_t x);
extern int32_t rejected_complex_req(int32_t x, int32_t y);

static int run_valid_all(void) {
    /* Empty with NULL */
    add_one_u16(NULL, NULL, 0);
    xor_cipher(NULL, NULL, 0, 0x5A);
    weight_map(NULL, NULL, 0);
    assert(bounded_sum_u16(NULL, 0) == 0);

    size_t lengths[] = {1, 7, 15, 16, 17, 63, 64, 65, 1024};
    for (size_t li = 0; li < sizeof(lengths) / sizeof(lengths[0]); li++) {
        size_t n = lengths[li];
        uint16_t *src = (uint16_t *)malloc(n * sizeof(uint16_t));
        int32_t *dst = (int32_t *)malloc(n * sizeof(int32_t));
        uint8_t *bsrc = (uint8_t *)malloc(n);
        uint8_t *bdst = (uint8_t *)malloc(n);
        assert(src && dst && bsrc && bdst);

        uint32_t expected_sum = 0;
        for (size_t i = 0; i < n; i++) {
            src[i] = (uint16_t)((i * 131 + 17) & 0xFFFF);
            bsrc[i] = (uint8_t)(i & 0xFF);
            expected_sum += src[i];
        }

        add_one_u16(dst, src, n);
        for (size_t i = 0; i < n; i++) {
            assert(dst[i] == (int32_t)src[i] + 1);
        }

        xor_cipher(bdst, bsrc, n, 0xA5);
        for (size_t i = 0; i < n; i++) {
            assert(bdst[i] == (uint8_t)(bsrc[i] ^ 0xA5));
        }

        weight_map(dst, src, n);
        for (size_t i = 0; i < n; i++) {
            int64_t x = src[i];
            int32_t want = (int32_t)(x * (65535LL - x));
            assert(dst[i] == want);
            assert(weight_scalar(src[i]) == want);
        }

        assert(bounded_sum_u16(src, n) == expected_sum);

        free(src);
        free(dst);
        free(bsrc);
        free(bdst);
    }

    assert(unverified_add(10, 20) == 30);
    assert(rejected_complex_req(10, 20) == 30);
    return 0;
}

static int run_pict_case(const char *caller_kind,
                         const char *region_state,
                         const char *aliasing,
                         const char *scalar_precond,
                         int unproven_mode) {
    int is_verified_caller = (strcmp(caller_kind, "Verified") == 0);
    int is_overlapping = (strcmp(aliasing, "Overlapping") == 0);
    int is_precond_violated = (strcmp(scalar_precond, "Violated") == 0);

    if (unproven_mode) {
        if (strcmp(region_state, "HeapOOB") == 0) {
            int32_t *b = (int32_t *)calloc(4, sizeof(int32_t));
            unverified_write(b, 4, 1);
            free(b);
            return 0;
        }
        if (strcmp(region_state, "StackOOB") == 0) {
            int32_t b[4] = {0};
            unverified_write(b, 4, 1);
            return 0;
        }
        if (strcmp(region_state, "HeapUAF") == 0) {
            int32_t *b = (int32_t *)calloc(4, sizeof(int32_t));
            free(b);
            unverified_write(b, 0, 1);
            return 0;
        }
        if (strcmp(region_state, "NullNonZero") == 0) {
            unverified_write(NULL, 0, 1);
            return 0;
        }
        if (strcmp(region_state, "Misaligned") == 0) {
            char raw[32] = {0};
            unverified_write((int32_t *)(raw + 1), 0, 1);
            return 0;
        }
        if (strcmp(region_state, "SizeOverflow") == 0) {
            int32_t b[4] = {0};
            unverified_write(b, SIZE_MAX / 2, 1);
            return 0;
        }
        if (is_precond_violated) {
            volatile int32_t a = INT32_MAX, b = 1;
            return unverified_add(a, b) == 0 ? 0 : 0;
        }
        return run_valid_all();
    }

    if (is_verified_caller) {
        /* Exercises verified-to-verified internal call (weight_map -> __pgs_verified_weight_scalar). */
        uint16_t src[16];
        int32_t dst[16];
        for (size_t i = 0; i < 16; i++) src[i] = (uint16_t)(i * 100);
        weight_map(dst, src, 16);
        for (size_t i = 0; i < 16; i++) {
            int64_t x = src[i];
            assert(dst[i] == (int32_t)(x * (65535LL - x)));
        }
        return 0;
    }

    /* Unverified caller: construct exact combination of (RegionState, Aliasing, ScalarPrecond). */
    if (strcmp(region_state, "EmptyLen") == 0) {
        add_one_u16(NULL, NULL, 0);
        xor_cipher(NULL, NULL, 0, 0x5A);
        assert(bounded_sum_u16(NULL, 0) == 0);
    } else if (strcmp(region_state, "Valid") == 0) {
        if (is_overlapping) {
            uint8_t buf[32] = {0};
            xor_cipher(buf + 1, buf, 16, 0xFF);
        } else {
            uint16_t src[16] = {1, 2, 3, 4};
            int32_t dst[16] = {0};
            add_one_u16(dst, src, 16);
            assert(dst[0] == 2 && dst[3] == 5);
        }
    } else if (strcmp(region_state, "HeapOOB") == 0) {
        if (is_overlapping) {
            uint8_t *b = (uint8_t *)calloc(16, 1);
            xor_cipher(b + 1, b, 16, 0xFF);
            free(b);
        } else {
            uint16_t *src = (uint16_t *)calloc(16, sizeof(uint16_t));
            int32_t *dst = (int32_t *)calloc(15, sizeof(int32_t));
            add_one_u16(dst, src, 16);
            free(src); free(dst);
        }
    } else if (strcmp(region_state, "StackOOB") == 0) {
        if (is_overlapping) {
            uint8_t b[16] = {0};
            xor_cipher(b + 1, b, 16, 0xFF);
        } else {
            uint16_t src[16] = {0};
            int32_t dst[15] = {0};
            add_one_u16(dst, src, 16);
        }
    } else if (strcmp(region_state, "HeapUAF") == 0) {
        if (is_overlapping) {
            uint8_t *b = (uint8_t *)calloc(32, 1);
            free(b);
            xor_cipher(b + 1, b, 16, 0xFF);
        } else {
            uint16_t *src = (uint16_t *)calloc(16, sizeof(uint16_t));
            int32_t *dst = (int32_t *)calloc(16, sizeof(int32_t));
            free(src);
            add_one_u16(dst, src, 16);
            free(dst);
        }
    } else if (strcmp(region_state, "NullNonZero") == 0) {
        uint16_t src[4] = {1, 2, 3, 4};
        add_one_u16(NULL, src, 4);
    } else if (strcmp(region_state, "Misaligned") == 0) {
        char raw[64] = {0};
        if (is_overlapping) {
            add_one_u16((int32_t *)(raw + 1), (const uint16_t *)(raw + 2), 4);
        } else {
            uint16_t src[4] = {1, 2, 3, 4};
            add_one_u16((int32_t *)(raw + 1), src, 4);
        }
    } else if (strcmp(region_state, "SizeOverflow") == 0) {
        uint16_t src[4] = {1, 2, 3, 4};
        int32_t dst[4] = {0};
        add_one_u16(dst, src, SIZE_MAX / 2);
    } else {
        fprintf(stderr, "unknown region_state: %s\n", region_state);
        return 2;
    }

    if (is_precond_violated) {
        uint16_t *src = (uint16_t *)calloc(65536, sizeof(uint16_t));
        (void)bounded_sum_u16(src, 65536);
        free(src);
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <case>\n", argv[0]);
        return 2;
    }
    const char *c = argv[1];

    if (strcmp(c, "pict") == 0 && argc >= 6) {
        return run_pict_case(argv[2], argv[3], argv[4], argv[5], 0);
    }
    if (strcmp(c, "pict_unproven") == 0 && argc >= 6) {
        return run_pict_case(argv[2], argv[3], argv[4], argv[5], 1);
    }

    if (strcmp(c, "valid_all") == 0) {
        return run_valid_all();
    }
    if (strcmp(c, "heap_oob_write") == 0) {
        uint16_t *src = (uint16_t *)calloc(16, sizeof(uint16_t));
        int32_t *dst = (int32_t *)calloc(15, sizeof(int32_t));
        add_one_u16(dst, src, 16);
        free(src); free(dst);
        return 0;
    }
    if (strcmp(c, "heap_oob_read") == 0) {
        uint16_t *src = (uint16_t *)calloc(15, sizeof(uint16_t));
        int32_t *dst = (int32_t *)calloc(16, sizeof(int32_t));
        add_one_u16(dst, src, 16);
        free(src); free(dst);
        return 0;
    }
    if (strcmp(c, "stack_oob") == 0) {
        uint16_t src[16] = {0};
        int32_t dst[15] = {0};
        add_one_u16(dst, src, 16);
        return 0;
    }
    if (strcmp(c, "heap_uaf") == 0) {
        uint16_t *src = (uint16_t *)calloc(16, sizeof(uint16_t));
        int32_t *dst = (int32_t *)calloc(16, sizeof(int32_t));
        free(src);
        add_one_u16(dst, src, 16);
        free(dst);
        return 0;
    }
    if (strcmp(c, "null_nonzero") == 0) {
        uint16_t src[4] = {1, 2, 3, 4};
        add_one_u16(NULL, src, 4);
        return 0;
    }
    if (strcmp(c, "misaligned") == 0) {
        uint16_t src[4] = {1, 2, 3, 4};
        char raw[32] = {0};
        int32_t *bad_dst = (int32_t *)(raw + 1);
        add_one_u16(bad_dst, src, 4);
        return 0;
    }
    if (strcmp(c, "size_overflow") == 0) {
        uint16_t src[4] = {1, 2, 3, 4};
        int32_t dst[4] = {0};
        add_one_u16(dst, src, SIZE_MAX / 2);
        return 0;
    }
    if (strcmp(c, "overlapping") == 0) {
        uint8_t buf[32] = {0};
        xor_cipher(buf + 1, buf, 16, 0xFF);
        return 0;
    }
    if (strcmp(c, "scalar_precond") == 0) {
        uint16_t *src = (uint16_t *)calloc(65536, sizeof(uint16_t));
        uint32_t s = bounded_sum_u16(src, 65536);
        free(src);
        return (int)s;
    }
    if (strcmp(c, "unverified_ubsan") == 0) {
        volatile int32_t a = INT32_MAX;
        volatile int32_t b = 1;
        return unverified_add(a, b);
    }
    if (strcmp(c, "unverified_asan") == 0) {
        int32_t *buf = (int32_t *)calloc(4, sizeof(int32_t));
        unverified_write(buf, 4, 99);
        free(buf);
        return 0;
    }
    if (strcmp(c, "rejected_c2pulse") == 0) {
        volatile int32_t x = 1;
        return rejected_c2pulse_cheat(x);
    }
    if (strcmp(c, "rejected_complex") == 0) {
        volatile int32_t a = INT32_MAX;
        volatile int32_t b = 1;
        return rejected_complex_req(a, b);
    }

    fprintf(stderr, "unknown case: %s\n", c);
    return 2;
}
