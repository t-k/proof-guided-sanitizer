#include "pgs_rt.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#define PGS_HAS_ASAN 1
#endif
#endif

#ifndef PGS_NO_ASAN_LINK
/* Weakly referenced so non-ASan unit tests can link pgs_validate_* directly. */
extern void *__asan_region_is_poisoned(void *beg, size_t size)
    __attribute__((weak));
extern void __sanitizer_print_stack_trace(void)
    __attribute__((weak));
#endif

pgs_status_t pgs_validate_range_math(uintptr_t addr,
                                     size_t count,
                                     size_t elem_size,
                                     size_t align,
                                     int allow_null_policy,
                                     size_t *out_byte_len) {
    if (elem_size == 0 || align == 0 || (align & (align - 1)) != 0 ||
        out_byte_len == NULL ||
        allow_null_policy < PGS_NULL_FORBIDDEN ||
        allow_null_policy > PGS_NULL_ALWAYS) {
        return PGS_ERR_INVALID_META;
    }

    size_t byte_len = 0;
    if (__builtin_mul_overflow(count, elem_size, &byte_len)) {
        return PGS_ERR_SIZE_OVERFLOW;
    }

    if (addr == 0 && allow_null_policy == PGS_NULL_ALWAYS) {
        *out_byte_len = 0;
        return PGS_OK;
    }

    *out_byte_len = byte_len;

    if (byte_len == 0) {
        if (addr == 0 && allow_null_policy == PGS_NULL_FORBIDDEN) {
            return PGS_ERR_NULL_POINTER;
        }
        return PGS_OK;
    }

    if (addr == 0) {
        return PGS_ERR_NULL_POINTER;
    }

    if ((addr & (align - 1)) != 0) {
        return PGS_ERR_MISALIGNED;
    }

    uintptr_t end = 0;
    if (__builtin_add_overflow(addr, (uintptr_t)byte_len, &end)) {
        return PGS_ERR_ADDR_WRAPAROUND;
    }

    return PGS_OK;
}

pgs_status_t pgs_validate_disjoint_math(uintptr_t a1,
                                        size_t c1,
                                        size_t sz1,
                                        uintptr_t a2,
                                        size_t c2,
                                        size_t sz2) {
    if (sz1 == 0 || sz2 == 0) {
        return PGS_ERR_INVALID_META;
    }

    size_t len1 = 0;
    size_t len2 = 0;
    if (__builtin_mul_overflow(c1, sz1, &len1) ||
        __builtin_mul_overflow(c2, sz2, &len2)) {
        return PGS_ERR_SIZE_OVERFLOW;
    }

    if (len1 == 0 || len2 == 0) {
        return PGS_OK;
    }

    uintptr_t end1 = 0;
    uintptr_t end2 = 0;
    if (__builtin_add_overflow(a1, (uintptr_t)len1, &end1) ||
        __builtin_add_overflow(a2, (uintptr_t)len2, &end2)) {
        return PGS_ERR_ADDR_WRAPAROUND;
    }

    if (end1 <= a2 || end2 <= a1) {
        return PGS_OK;
    }

    return PGS_ERR_OVERLAP;
}

pgs_status_t pgs_validate_2regions_disjoint_math(uintptr_t a1,
                                                 size_t c1,
                                                 size_t sz1,
                                                 size_t al1,
                                                 int allow_null1,
                                                 uintptr_t a2,
                                                 size_t c2,
                                                 size_t sz2,
                                                 size_t al2,
                                                 int allow_null2,
                                                 size_t *out_len1,
                                                 size_t *out_len2,
                                                 int *out_failed_region) {
    if (out_len1 == NULL || out_len2 == NULL) {
        if (out_failed_region != NULL) {
            *out_failed_region = 0;
        }
        return PGS_ERR_INVALID_META;
    }

    size_t len1 = 0, len2 = 0;
    pgs_status_t st1 = pgs_validate_range_math(a1, c1, sz1, al1, allow_null1, &len1);
    if (__builtin_expect(st1 != PGS_OK, 0)) {
        if (out_failed_region != NULL) {
            *out_failed_region = 1;
        }
        return st1;
    }

    pgs_status_t st2 = pgs_validate_range_math(a2, c2, sz2, al2, allow_null2, &len2);
    if (__builtin_expect(st2 != PGS_OK, 0)) {
        if (out_failed_region != NULL) {
            *out_failed_region = 2;
        }
        return st2;
    }

    *out_len1 = len1;
    *out_len2 = len2;

    if (len1 > 0 && len2 > 0) {
        if (__builtin_expect(!(a1 + len1 <= a2 || a2 + len2 <= a1), 0)) {
            if (out_failed_region != NULL) {
                *out_failed_region = 3;
            }
            return PGS_ERR_OVERLAP;
        }
    }

    if (out_failed_region != NULL) {
        *out_failed_region = 0;
    }
    return PGS_OK;
}

static const char *pgs_status_name(pgs_status_t st) {
    switch (st) {
        case PGS_OK: return "ok";
        case PGS_ERR_INVALID_META: return "invalid-metadata";
        case PGS_ERR_SIZE_OVERFLOW: return "size-overflow";
        case PGS_ERR_NULL_POINTER: return "null-pointer";
        case PGS_ERR_MISALIGNED: return "misaligned-pointer";
        case PGS_ERR_ADDR_WRAPAROUND: return "pointer-wraparound";
        case PGS_ERR_POISONED: return "region-poisoned";
        case PGS_ERR_OVERLAP: return "overlapping-buffers";
        case PGS_ERR_PRECOND: return "precondition-violation";
    }
    return "unknown";
}

static void __attribute__((noreturn)) pgs_abort_now(void) {
    fflush(stderr);
#ifndef PGS_NO_ASAN_LINK
    if (__sanitizer_print_stack_trace != NULL) {
        __sanitizer_print_stack_trace();
        fflush(stderr);
    }
#endif
    abort();
}

void __pgs_check_region(const void *ptr,
                        size_t count,
                        size_t elem_size,
                        size_t align,
                        int is_write,
                        int allow_null_when_empty,
                        const char *func_name,
                        const char *param_name) {
    size_t byte_len = 0;
    pgs_status_t st = pgs_validate_range_math(
        (uintptr_t)ptr, count, elem_size, align, allow_null_when_empty, &byte_len);
    if (st != PGS_OK) {
        fprintf(stderr,
                "ERROR: ProofGuidedSanitizer: %s (%s) in %s param '%s' "
                "(ptr=%p, count=%zu, elem_size=%zu, align=%zu)\n",
                pgs_status_name(st),
                is_write ? "write" : "read",
                func_name ? func_name : "<unknown>",
                param_name ? param_name : "<param>",
                ptr, count, elem_size, align);
        pgs_abort_now();
    }

    if (byte_len == 0) {
        return;
    }

#ifndef PGS_NO_ASAN_LINK
    if (__asan_region_is_poisoned == NULL) {
        fprintf(stderr,
                "ERROR: ProofGuidedSanitizer: asan-runtime-missing in %s param '%s' "
                "(fail-closed: cannot verify %zu bytes without ASan runtime)\n",
                func_name ? func_name : "<unknown>",
                param_name ? param_name : "<param>",
                byte_len);
        pgs_abort_now();
    }
    void *poisoned = __asan_region_is_poisoned((void *)ptr, byte_len);
    if (poisoned != NULL) {
        fprintf(stderr,
                "ERROR: ProofGuidedSanitizer: %s (%s) in %s param '%s' "
                "at %p (base=%p, bytes=%zu)\n",
                pgs_status_name(PGS_ERR_POISONED),
                is_write ? "write" : "read",
                func_name ? func_name : "<unknown>",
                param_name ? param_name : "<param>",
                poisoned, ptr, byte_len);
        pgs_abort_now();
    }
#endif
}

void __pgs_check_disjoint(const void *p1,
                          size_t c1,
                          size_t sz1,
                          const void *p2,
                          size_t c2,
                          size_t sz2,
                          const char *func_name,
                          const char *p1_name,
                          const char *p2_name) {
    pgs_status_t st = pgs_validate_disjoint_math(
        (uintptr_t)p1, c1, sz1, (uintptr_t)p2, c2, sz2);
    if (__builtin_expect(st != PGS_OK, 0)) {
        fprintf(stderr,
                "ERROR: ProofGuidedSanitizer: %s in %s params '%s' (%p, %zu*%zu) "
                "and '%s' (%p, %zu*%zu)\n",
                pgs_status_name(st),
                func_name ? func_name : "<unknown>",
                p1_name ? p1_name : "<p1>", p1, c1, sz1,
                p2_name ? p2_name : "<p2>", p2, c2, sz2);
        pgs_abort_now();
    }
}

void __pgs_check_2regions_disjoint(const void *p1,
                                   size_t c1,
                                   size_t sz1,
                                   size_t al1,
                                   int w1,
                                   int allow_null1,
                                   const void *p2,
                                   size_t c2,
                                   size_t sz2,
                                   size_t al2,
                                   int w2,
                                   int allow_null2,
                                   const char *func_name,
                                   const char *p1_name,
                                   const char *p2_name) {
    size_t len1 = 0, len2 = 0;
    int failed_region = 0;
    pgs_status_t st = pgs_validate_2regions_disjoint_math(
        (uintptr_t)p1, c1, sz1, al1, allow_null1,
        (uintptr_t)p2, c2, sz2, al2, allow_null2,
        &len1, &len2, &failed_region);
    if (__builtin_expect(st != PGS_OK, 0)) {
        if (failed_region == 1) {
            fprintf(stderr,
                    "ERROR: ProofGuidedSanitizer: %s (%s) in %s param '%s' "
                    "(ptr=%p, count=%zu, elem_size=%zu, align=%zu)\n",
                    pgs_status_name(st), w1 ? "write" : "read",
                    func_name ? func_name : "<unknown>",
                    p1_name ? p1_name : "<p1>", p1, c1, sz1, al1);
        } else if (failed_region == 2) {
            fprintf(stderr,
                    "ERROR: ProofGuidedSanitizer: %s (%s) in %s param '%s' "
                    "(ptr=%p, count=%zu, elem_size=%zu, align=%zu)\n",
                    pgs_status_name(st), w2 ? "write" : "read",
                    func_name ? func_name : "<unknown>",
                    p2_name ? p2_name : "<p2>", p2, c2, sz2, al2);
        } else {
            fprintf(stderr,
                    "ERROR: ProofGuidedSanitizer: %s in %s params '%s' (%p, %zu*%zu) "
                    "and '%s' (%p, %zu*%zu)\n",
                    pgs_status_name(st),
                    func_name ? func_name : "<unknown>",
                    p1_name ? p1_name : "<p1>", p1, c1, sz1,
                    p2_name ? p2_name : "<p2>", p2, c2, sz2);
        }
        pgs_abort_now();
    }

#ifndef PGS_NO_ASAN_LINK
    if (len1 > 0 || len2 > 0) {
        if (__builtin_expect(__asan_region_is_poisoned == NULL, 0)) {
            fprintf(stderr,
                    "ERROR: ProofGuidedSanitizer: asan-runtime-missing in %s\n",
                    func_name ? func_name : "<unknown>");
            pgs_abort_now();
        }
        if (len1 > 0) {
            void *poisoned = __asan_region_is_poisoned((void *)p1, len1);
            if (__builtin_expect(poisoned != NULL, 0)) {
                fprintf(stderr,
                        "ERROR: ProofGuidedSanitizer: %s (%s) in %s param '%s' "
                        "at %p (base=%p, bytes=%zu)\n",
                        pgs_status_name(PGS_ERR_POISONED), w1 ? "write" : "read",
                        func_name ? func_name : "<unknown>",
                        p1_name ? p1_name : "<p1>", poisoned, p1, len1);
                pgs_abort_now();
            }
        }
        if (len2 > 0) {
            void *poisoned = __asan_region_is_poisoned((void *)p2, len2);
            if (__builtin_expect(poisoned != NULL, 0)) {
                fprintf(stderr,
                        "ERROR: ProofGuidedSanitizer: %s (%s) in %s param '%s' "
                        "at %p (base=%p, bytes=%zu)\n",
                        pgs_status_name(PGS_ERR_POISONED), w2 ? "write" : "read",
                        func_name ? func_name : "<unknown>",
                        p2_name ? p2_name : "<p2>", poisoned, p2, len2);
                pgs_abort_now();
            }
        }
    }
#endif
}

void __pgs_report_precond_violation(const char *func_name,
                                    const char *expr_text) {
    fprintf(stderr,
            "ERROR: ProofGuidedSanitizer: %s in %s: %s\n",
            pgs_status_name(PGS_ERR_PRECOND),
            func_name ? func_name : "<unknown>",
            expr_text ? expr_text : "<expr>");
    pgs_abort_now();
}
