#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* 1. Constant-time cryptographic equality */
uint8_t ct_memeq(_array const uint8_t *a, _array const uint8_t *b, size_t len)
    _requires(a._length >= len && b._length >= len)
{
    size_t i = 0;
    uint8_t diff = 0;
    while (i < len)
        _invariant(_live(i) && _live(diff) && i <= len &&
                   a._length >= len && b._length >= len)
        _decreases(len - i)
    {
        diff = diff | (a[i] ^ b[i]);
        i = i + 1;
    }
    return diff == 0 ? 1 : 0;
}

/* 2. Hex encoder with 2 * len linear output bound */
static uint8_t hex_nibble(uint8_t v)
    _requires(v < 16)
{
    if (v < 10) {
        return (uint8_t)(48 + v);
    } else {
        return (uint8_t)(87 + v);
    }
}

void hex_encode(_array uint8_t *dst, _array const uint8_t *src, size_t len)
    _requires(dst._length >= 2 * len && src._length >= len)
{
    size_t i = 0;
    while (i < len)
        _invariant(_live(i) && i <= len && dst._length >= 2 * len && src._length >= len)
        _decreases(len - i)
    {
        uint8_t b = src[i];
        uint8_t hi = b / 16;
        uint8_t lo = b % 16;
        dst[2 * i] = hex_nibble(hi);
        dst[2 * i + 1] = hex_nibble(lo);
        i = i + 1;
    }
}

/* 3. Struct pointer + member-length contract */
typedef struct PacketView {
    _array uint8_t *data;
    size_t len;
} PacketView;

void mask_packet(PacketView *pkt, uint8_t mask)
    _requires(pkt->data._length >= pkt->len)
{
    size_t i = 0;
    while (i < pkt->len)
        _invariant(_live(i) && i <= pkt->len && pkt->data._length >= pkt->len)
        _decreases(pkt->len - i)
    {
        pkt->data[i] = pkt->data[i] ^ mask;
        i = i + 1;
    }
}
