#include <stdint.h>
#ifdef __CPROVER__
#define assert(p) __CPROVER_assert((p), #p)
#else
#include <assert.h>
#endif
int32_t baseline(uint16_t);
int32_t guided(uint16_t);

void check(uint16_t x) {
    int64_t expected = (int64_t)x * (65535LL - x);
    assert(expected >= 0 && expected <= 1073709056);
    assert(baseline(x) == expected);
    assert(guided(x) == expected);
}

#ifndef __CPROVER__
int main(void) {
    for (uint32_t i = 0; i <= UINT16_MAX; ++i)
        check((uint16_t)i);
}
#endif
