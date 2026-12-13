#include <stdio.h>
#include <time.h>
#include <assert.h>
#include "baseline.c"
#include "kernel.c"

enum { N = 65536, rounds = 512, samples = 9 };
static uint16_t input[N];
static int32_t output[N];

#define MAP(fn) \
static __attribute__((noinline)) void map_##fn(void) { \
    for (size_t i = 0; i < N; ++i) output[i] = fn(input[i]); \
}
MAP(baseline)
MAP(guided)

static double measure(void (*map)(void)) {
    clock_t start = clock();
    for (int j = 0; j < rounds; ++j) {
        map();
        __asm__ volatile("" ::: "memory");
    }
    double elapsed = (double)(clock() - start) / CLOCKS_PER_SEC;
    for (size_t i = 0; i < N; ++i)
        assert(output[i] == (int64_t)i * (65535 - i));
    return elapsed;
}

static double median(double *v) {
    for (int i = 1; i < samples; ++i)
        for (int j = i; j && v[j] < v[j-1]; --j) {
            double tmp = v[j];
            v[j] = v[j-1];
            v[j-1] = tmp;
        }
    return v[samples/2];
}

int main(void) {
    for (size_t i = 0; i < N; ++i) input[i] = (uint16_t)i;
    void (*maps[])(void) = { map_baseline, map_guided };
    double t[2][samples];
    for (int i = 0; i < samples; ++i)
        for (int j = 0; j < 2; ++j) {
            int k = (i + j) % 2;
            t[k][i] = measure(maps[k]);
        }
    double a = median(t[0]), b = median(t[1]);
    printf("baseline %.6f s, guided %.6f s, %.3fx\n", a, b, a/b);
}
