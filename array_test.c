#include "pgs.h"
#include <assert.h>
#include <stdio.h>

enum { capacity = 65544 };
static uint16_t src[capacity];
static int32_t dst[capacity];

#ifdef PGS_TEST
static size_t blocks;
void count_block(void) { ++blocks; }
#endif

int main(void) {
    char header[128];
    assert(fgets(header, sizeof header, stdin));
    pgs_map(NULL, NULL, 0);
    unsigned n, offset, pattern, rows = 0;
    while (scanf("%u%u%u", &n, &offset, &pattern) == 3) {
        assert(n <= 65536 && offset <= 3 && pattern <= 2);
        unsigned start = offset + 4;
        for (unsigned i = 0; i < capacity; ++i) {
            src[i] = pattern == 0 ? (uint16_t)i :
                     pattern == 1 ? (i % 2 ? 65535 : 0) : (32767 + i % 2);
            dst[i] = -1;
        }
#ifdef PGS_TEST
        blocks = 0;
#endif
        pgs_map(dst + start, src + start, n);
#ifdef PGS_TEST
        assert(blocks == n / 16);
#endif
        for (unsigned i = 0; i < capacity; ++i) {
            int64_t x = src[i];
            assert(dst[i] == (i >= start && i < start + n ? x * (65535 - x) : -1));
        }
        ++rows;
    }
    assert(feof(stdin) && rows);
    printf("%u cases passed\n", rows);
}
