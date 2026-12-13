#include "pgs.h"
#ifdef PGS_GUIDED
#define guided pgs
#include "kernel.c"
#else
#define baseline pgs
#include "baseline.c"
#endif

void pgs_map(int32_t *restrict dst, const uint16_t *restrict src, size_t n) {
    for (size_t i = 0; i < n; ++i)
        dst[i] = pgs(src[i]);
}
