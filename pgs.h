#ifndef PGS_H
#define PGS_H
#include <stddef.h>
#include <stdint.h>

int32_t pgs(uint16_t x);
/* 長さnの読み書き可能な別々の領域を渡す。nが0なら両方ともNULLでよい。 */
void pgs_map(int32_t *dst, const uint16_t *src, size_t n);
#endif
