#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

extern void add_one_u16(int32_t *dst, const uint16_t *src, size_t len);
extern void xor_cipher(uint8_t *dst, const uint8_t *src, size_t len, uint8_t key);
extern void weight_map(int32_t *dst, const uint16_t *src, size_t len);
extern uint32_t bounded_sum_u16(const uint16_t *src, size_t len);

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

static double median(double *arr, size_t n) {
    qsort(arr, n, sizeof(double), cmp_double);
    return arr[n / 2];
}

int main(void) {
    const size_t N = 65536;
    const size_t N_SUM = 65535;
    const size_t TRIALS = 7;

    uint16_t *src = (uint16_t *)malloc(N * sizeof(uint16_t));
    int32_t *dst = (int32_t *)malloc(N * sizeof(int32_t));
    uint8_t *bsrc = (uint8_t *)malloc(N);
    uint8_t *bdst = (uint8_t *)malloc(N);
    assert(src && dst && bsrc && bdst);

    for (size_t i = 0; i < N; i++) {
        src[i] = (uint16_t)(i & 0xFFFF);
        bsrc[i] = (uint8_t)(i & 0xFF);
    }

    double t_add[TRIALS], t_xor[TRIALS], t_weight[TRIALS], t_sum[TRIALS], t_fuzz[TRIALS];
    volatile uint64_t sink = 0;

    for (size_t tr = 0; tr < TRIALS; tr++) {
        double t0 = now_ms();
        for (int it = 0; it < 2000; it++) {
            add_one_u16(dst, src, N);
            sink += (uint64_t)dst[it & 1023];
        }
        t_add[tr] = now_ms() - t0;

        t0 = now_ms();
        for (int it = 0; it < 4000; it++) {
            xor_cipher(bdst, bsrc, N, (uint8_t)it);
            sink += bdst[it & 1023];
        }
        t_xor[tr] = now_ms() - t0;

        t0 = now_ms();
        for (int it = 0; it < 2000; it++) {
            weight_map(dst, src, N);
            sink += (uint64_t)dst[it & 1023];
        }
        t_weight[tr] = now_ms() - t0;

        t0 = now_ms();
        for (int it = 0; it < 4000; it++) {
            sink += bounded_sum_u16(src, N_SUM);
        }
        t_sum[tr] = now_ms() - t0;

        t0 = now_ms();
        for (int it = 0; it < 200000; it++) {
            add_one_u16(dst, src, 256);
            sink += (uint64_t)dst[it & 255];
        }
        t_fuzz[tr] = now_ms() - t0;
    }

    printf("add_one_u16=%.3f\n", median(t_add, TRIALS));
    printf("xor_cipher=%.3f\n", median(t_xor, TRIALS));
    printf("weight_map=%.3f\n", median(t_weight, TRIALS));
    printf("bounded_sum_u16=%.3f\n", median(t_sum, TRIALS));
    printf("fuzz_small_256=%.3f\n", median(t_fuzz, TRIALS));
    (void)sink;

    free(src);
    free(dst);
    free(bsrc);
    free(bdst);
    return 0;
}
