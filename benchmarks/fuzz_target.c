#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

extern void xor_cipher(uint8_t *dst, const uint8_t *src, size_t len, uint8_t key);
extern void add_one_u16(int32_t *dst, const uint16_t *src, size_t len);
extern void weight_map(int32_t *dst, const uint16_t *src, size_t len);

/*
 * Realistic libFuzzer target:
 * Untrusted fuzzer input -> verified PAL/Pulse kernels (xor_cipher + weight_map).
 * Under PGS, the inner loops run at native NEON speed while every call boundary
 * and the unverified harness itself retain full ASan + UBSan protection.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 4096) {
        return 0;
    }

    uint8_t key = data[0];
    size_t payload_len = size - 1;
    uint8_t *xored = (uint8_t *)malloc(payload_len);
    if (!xored) {
        return 0;
    }

    xor_cipher(xored, data + 1, payload_len, key);

    size_t n16 = payload_len / 2;
    if (n16 > 0) {
        uint16_t *u16_in = (uint16_t *)malloc(n16 * sizeof(uint16_t));
        int32_t *out = (int32_t *)malloc(n16 * sizeof(int32_t));
        if (u16_in && out) {
            memcpy(u16_in, xored, n16 * sizeof(uint16_t));
#ifdef PGS_FUZZ_INJECT_OOB
            /* Deliberate boundary bug when input starts with magic "PGS!" */
            if (size >= 5 && data[0] == 'P' && data[1] == 'G' && data[2] == 'S' && data[3] == '!') {
                add_one_u16(out, u16_in, n16 + 1);
            }
#endif
            weight_map(out, u16_in, n16);
        }
        free(u16_in);
        free(out);
    }

    free(xored);
    return 0;
}
