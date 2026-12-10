/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Description: urma_diag bit-level memory check and fault injection
 * Author: qianguoxin
 * Create: 2026-12-07
 * Note:
 * History: 2026-12-07   create file
 */

#include "diag_check.h"

int diag_check_buf(const diag_pattern_cfg_t *cfg, const void *base, uint64_t len,
                   uint64_t base_bit_pos, diag_bit_error_t *errors, uint32_t cap,
                   uint32_t *truncated)
{
    const uint8_t *p = (const uint8_t *)base;
    uint32_t cnt = 0;

    *truncated = 0;

    diag_prbs31_state_t prbs_st;
    if (cfg->pattern_index == DIAG_PATTERN_PRBS31) {
        diag_prbs31_init(cfg->pattern_seed, &prbs_st);
    }

    for (uint64_t off = 0; off < len; off += DIAG_BYTES_PER_WORD) {
        /* PRBS31 advances a continuous LFSR; other patterns use random access */
        uint32_t expect = (cfg->pattern_index == DIAG_PATTERN_PRBS31)
                              ? diag_prbs31_next(&prbs_st)
                              : diag_pattern_word(cfg, off);
        uint64_t n = (len - off >= DIAG_BYTES_PER_WORD) ? DIAG_BYTES_PER_WORD : (len - off);
        uint32_t actual = 0;
        uint32_t diff;
        /* mask the high bytes of a trailing partial word, otherwise the
         * (zero) high bytes of `actual` would diff against `expect` and yield
         * phantom bit errors beyond the buffer's actual bit length. */
        uint32_t mask = (n == DIAG_BYTES_PER_WORD)
                            ? UINT32_MAX
                            : ((1u << (DIAG_BITS_PER_BYTE * n)) - 1);

        /* assemble actual 32-bit word, LSB-first */
        for (uint64_t b = 0; b < n; b++) {
            actual |= (uint32_t)p[off + b] << (DIAG_BITS_PER_BYTE * b);
        }

        diff = (expect ^ actual) & mask;
        while (diff != 0) {
            int bit = __builtin_ctz(diff); /* LSB-first, 0..31 */

            diff &= diff - 1u; /* clear the lowest set bit */

            if (cnt < cap) {
                errors[cnt].bit_pos = base_bit_pos + off * DIAG_BITS_PER_BYTE + (uint64_t)bit;
                cnt++;
            } else {
                *truncated = 1;
                break;
            }
        }
        if (*truncated) {
            break;
        }
    }
    return (int)cnt;
}

#ifdef DIAG_ENABLE_INJECT
void diag_inject_bit_error(void *buf, uint64_t byte_offset, uint32_t bit)
{
    uint8_t *p = (uint8_t *)buf;

    p[byte_offset] ^= (uint8_t)(1u << bit);
}
#endif
