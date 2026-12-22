#ifndef PGS_RT_H
#define PGS_RT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum pgs_status {
    PGS_OK = 0,
    PGS_ERR_INVALID_META = 1,
    PGS_ERR_SIZE_OVERFLOW = 2,
    PGS_ERR_NULL_POINTER = 3,
    PGS_ERR_MISALIGNED = 4,
    PGS_ERR_ADDR_WRAPAROUND = 5,
    PGS_ERR_POISONED = 6,
    PGS_ERR_OVERLAP = 7,
    PGS_ERR_PRECOND = 8
} pgs_status_t;

/* Null-pointer policy values passed to pgs_validate_range_math / __pgs_check_region. */
#define PGS_NULL_FORBIDDEN  0
#define PGS_NULL_WHEN_EMPTY 1
#define PGS_NULL_ALWAYS     2

/* Pure arithmetic validators (verified with CBMC & TMT-C). */
pgs_status_t pgs_validate_range_math(uintptr_t addr,
                                     size_t count,
                                     size_t elem_size,
                                     size_t align,
                                     int allow_null_policy,
                                     size_t *out_byte_len);

pgs_status_t pgs_validate_disjoint_math(uintptr_t a1,
                                        size_t c1,
                                        size_t sz1,
                                        uintptr_t a2,
                                        size_t c2,
                                        size_t sz2);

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
                                                 int *out_failed_region);

/* Runtime boundary entry points called by LLVM-generated wrappers. */
void __pgs_check_region(const void *ptr,
                        size_t count,
                        size_t elem_size,
                        size_t align,
                        int is_write,
                        int allow_null_when_empty,
                        const char *func_name,
                        const char *param_name);

void __pgs_check_disjoint(const void *p1,
                          size_t c1,
                          size_t sz1,
                          const void *p2,
                          size_t c2,
                          size_t sz2,
                          const char *func_name,
                          const char *p1_name,
                          const char *p2_name);

/* Fused fast-path for 2 regions + pairwise disjointness (1 call instead of 3). */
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
                                   const char *p2_name);

void __pgs_report_precond_violation(const char *func_name,
                                    const char *expr_text);

#ifdef __cplusplus
}
#endif

#endif /* PGS_RT_H */
