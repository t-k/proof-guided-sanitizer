#include <stdint.h>
int32_t baseline(uint16_t x) {
    return (int32_t)x * (65535 - (int32_t)x);
}
