#include <stdint.h>
#include <assert.h>
int32_t baseline(uint16_t);
int32_t guided(uint16_t);

static void check(uint16_t x) {
    int64_t expected = (int64_t)x * (65535LL - x);
    assert(expected >= 0 && expected <= 1073709056);
    assert(baseline(x) == expected);
    assert(guided(x) == expected);
}

#ifdef __CPROVER__
uint16_t arbitrary(void);
int main(void) { check(arbitrary()); }
#else
int main(void) {
    for (uint32_t i = 0; i <= UINT16_MAX; ++i)
        check((uint16_t)i);
}
#endif
