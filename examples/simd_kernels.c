#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/*
 * Example kernels demonstrating 2-stage verification:
 *   Stage 1 (PAL + F*): proves memory/arithmetic safety on the C2PULSE scalar reference.
 *   Stage 2 (PulseEquiv, F*-verified LRAT checker): proves observational equivalence
 *           between the shipped optimized implementation and the C2PULSE scalar reference.
 */

#ifdef C2PULSE
_pure
#endif
uint32_t bit_parity_u32(uint32_t x) {
#ifdef C2PULSE
    uint32_t p = 0;
    for (uint32_t i = 0; i < 32; i++) {
        p ^= (x >> i) & 1u;
    }
    return p;
#else
    x ^= x >> 16;
    x ^= x >> 8;
    x ^= x >> 4;
    x &= 0xfu;
    return (0x6996u >> x) & 1u;
#endif
}

#ifdef C2PULSE
_requires(buf._length >= 16)
#endif
uint32_t is_ascii_block16(_array const uint8_t *buf) {
#ifdef C2PULSE
    uint32_t acc = 0;
    for (size_t i = 0; i < 16; i++) {
        acc |= (uint32_t)buf[i];
    }
    return (acc & 0x80u) == 0u ? 1u : 0u;
#else
    /* 4-way unrolled OR reduction (different IR from scalar loop) */
    uint32_t a = (uint32_t)buf[0] | (uint32_t)buf[1] | (uint32_t)buf[2] | (uint32_t)buf[3];
    uint32_t b = (uint32_t)buf[4] | (uint32_t)buf[5] | (uint32_t)buf[6] | (uint32_t)buf[7];
    uint32_t c = (uint32_t)buf[8] | (uint32_t)buf[9] | (uint32_t)buf[10] | (uint32_t)buf[11];
    uint32_t d = (uint32_t)buf[12] | (uint32_t)buf[13] | (uint32_t)buf[14] | (uint32_t)buf[15];
    return (((a | b) | (c | d)) & 0x80u) == 0u ? 1u : 0u;
#endif
}

/* Deliberate buggy #ifdef C2PULSE divergence: MUST be rejected even with --pulse-equiv! */
#ifdef C2PULSE
_pure
#endif
uint32_t buggy_c2pulse_parity(uint32_t x) {
#ifdef C2PULSE
    uint32_t p = 0;
    for (uint32_t i = 0; i < 32; i++) {
        p ^= (x >> i) & 1u;
    }
    return p;
#else
    x ^= x >> 16;
    x ^= x >> 8;
    x ^= x >> 4;
    x &= 0xfu;
    /* Bug: wrong lookup mask 0x6997 instead of 0x6996 */
    return (0x6997u >> x) & 1u;
#endif
}
