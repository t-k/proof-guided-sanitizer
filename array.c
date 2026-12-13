#include "pgs.h"
#include <string.h>
#ifdef PGS_GUIDED
#define guided pgs
#include "kernel.c"
#else
#define baseline pgs
#include "baseline.c"
#endif

#ifdef PGS_TEST
extern void count_block(void);
#endif

void pgs_map(int32_t *restrict dst, const uint16_t *restrict src, size_t n) {
    size_t i = 0;
    for (; n - i >= 16; i += 16) {
#ifdef PGS_TEST
        count_block();
#endif
        uint16_t input[16];
        int32_t output[16];
        memcpy(input, src + i, sizeof input);
        for (size_t j = 0; j < 16; ++j)
            output[j] = pgs(input[j]);
        memcpy(dst + i, output, sizeof output);
    }
    for (; i < n; ++i)
        dst[i] = pgs(src[i]);
}
