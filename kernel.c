#include <stdint.h>
#ifdef C2PULSE
#include "pal.h"
#endif

int32_t guided(uint16_t x)
#ifdef C2PULSE
    _ensures(return == (_specint)x * (65535 - (_specint)x))
#endif
{
    int64_t a = (int64_t)x;
    return (int32_t)(a * (65535LL - a));
}
