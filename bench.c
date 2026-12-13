#include <stdio.h>
#include <time.h>
#include <assert.h>
#include "pgs.h"
void reference_map(int32_t *, const uint16_t *, size_t);

enum { N = 65536, rounds = 512, samples = 9 };
static uint16_t input[N];
static int32_t output[N];

static double measure(void (*map)(int32_t *, const uint16_t *, size_t)) {
    clock_t start = clock();
    for (int j = 0; j < rounds; ++j) {
        map(output, input, N);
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
    void (*maps[])(int32_t *, const uint16_t *, size_t) = { reference_map, pgs_map };
    double t[2][samples];
    for (int i = 0; i < samples; ++i)
        for (int j = 0; j < 2; ++j) {
            int k = (i + j) % 2;
            t[k][i] = measure(maps[k]);
        }
    double a = median(t[0]), b = median(t[1]);
    printf("baseline %.6f s, guided %.6f s, %.3fx\n", a, b, a/b);
}
