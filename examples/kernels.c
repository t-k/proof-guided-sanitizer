#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* 1. User's motivating example: dst[i] = src[i] + 1 (overflow-free for uint16_t -> int32_t) */
void add_one_u16(_array int32_t *dst, _array const uint16_t *src, size_t len)
    _requires(dst._length >= len && src._length >= len)
{
    size_t i = 0;
    while (i < len)
        _invariant(_live(i) && i <= len && dst._length >= len && src._length >= len)
        _decreases(len - i)
    {
        dst[i] = (int32_t)src[i] + 1;
        i = i + 1;
    }
}

/* 2. Byte stream XOR cipher */
void xor_cipher(_array uint8_t *dst, _array const uint8_t *src, size_t len, uint8_t key)
    _requires(dst._length >= len && src._length >= len)
{
    size_t i = 0;
    while (i < len)
        _invariant(_live(i) && i <= len && dst._length >= len && src._length >= len)
        _decreases(len - i)
    {
        dst[i] = src[i] ^ key;
        i = i + 1;
    }
}

/* 3. Original 16-bit weight kernel: x * (65535 - x) */
int32_t weight_scalar(uint16_t x)
    _ensures(return == (_specint)x * (65535 - (_specint)x))
{
    int64_t a = (int64_t)x;
    return (int32_t)(a * (65535LL - a));
}

/* 4. Verified-to-verified call chain: weight_map calls weight_scalar directly */
void weight_map(_array int32_t *dst, _array const uint16_t *src, size_t len)
    _requires(dst._length >= len && src._length >= len)
{
    size_t i = 0;
    while (i < len)
        _invariant(_live(i) && i <= len && dst._length >= len && src._length >= len)
        _decreases(len - i)
    {
        dst[i] = weight_scalar(src[i]);
        i = i + 1;
    }
}

/* 5. Scalar precondition + array bounds: sum of uint16_t with len <= 65535 never overflows uint32_t */
uint32_t bounded_sum_u16(_array const uint16_t *src, size_t len)
    _requires(src._length >= len && len <= 65535)
{
    size_t i = 0;
    uint32_t acc = 0;
    while (i < len)
        _invariant(_live(i) && _live(acc) && i <= len && len <= 65535 &&
                   src._length >= len && acc <= i * 65535)
        _decreases(len - i)
    {
        acc = acc + (uint32_t)src[i];
        i = i + 1;
    }
    return acc;
}

/* 6. Unverified function in the SAME translation unit (must keep full ASan + UBSan) */
int32_t unverified_add(int32_t a, int32_t b) {
    return a + b;
}

void unverified_write(int32_t *buf, size_t idx, int32_t val) {
    buf[idx] = val;
}

/* 7. Soundness rejection test: #ifndef C2PULSE divergence (must be REJECTED) */
int32_t rejected_c2pulse_cheat(int32_t x)
    _requires(x >= 0 && x <= 100)
{
#ifndef C2PULSE
    return x + 2147483647;
#else
    return x + 1;
#endif
}

/* 8. Soundness rejection test: untranslatable _requires (must be REJECTED) */
int32_t rejected_complex_req(int32_t x, int32_t y)
    _requires((_specint)x + (_specint)y <= INT32_MAX && (_specint)x + (_specint)y >= INT32_MIN)
{
    return x + y;
}
