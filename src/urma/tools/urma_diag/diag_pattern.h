/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Description: urma_diag pattern generation / fill
 * Author: qianguoxin
 * Create: 2026-12-07
 * Note:
 * History: 2026-12-07   create file
 */

#ifndef DIAG_PATTERN_H
#define DIAG_PATTERN_H

#include <stdint.h>

/* Pattern kinds (--pattern_index). */
#define DIAG_PATTERN_BASE_A (1) /* 4 KiB table A: triangle */
#define DIAG_PATTERN_BASE_B (2) /* 4 KiB table B: sliding window */
#define DIAG_PATTERN_PRBS31  (3) /* pseudo random, seed = pattern_seed */
#define DIAG_PATTERN_STR     (4) /* custom string, content = pattern_str */

typedef struct diag_pattern_cfg {
    uint32_t pattern_index; /* 1/2/3/4 */
    uint64_t pattern_seed;  /* used when pattern_index == 3 */
    const char *pattern_str; /* used when pattern_index == 4 */
    uint32_t pattern_str_len; /* cached strlen(pattern_str) */
} diag_pattern_cfg_t;

/*
 * Return the expected 32-bit word at byte offset @offset.
 * All patterns except STR have a 4 KiB period, so offset wraps every 4096 bytes.
 */
uint32_t diag_pattern_word(const diag_pattern_cfg_t *cfg, uint64_t offset);

/*
 * Fill [base, base+len) with the configured pattern, byte by byte.
 * Returns 0 on success, -1 on invalid config.
 */
int diag_pattern_fill(const diag_pattern_cfg_t *cfg, void *base, uint64_t len);

/* PRBS31 continuous LFSR state. Unlike diag_pattern_word (random access),
 * fill/check advance this stream so PRBS31 keeps its full 2^31-1 period
 * instead of truncating to the 4 KiB table period. */
typedef struct diag_prbs31_state {
    uint32_t lfsr;
} diag_prbs31_state_t;

/* PRBS31 (x^31 + x^28 + 1) geometry */
#define DIAG_PRBS31_MASK          (0x7FFFFFFFu) /* 31-bit LFSR mask */
#define DIAG_PRBS31_FALLBACK_SEED (0x12345678u) /* non-zero seed fallback */
#define DIAG_PRBS31_TAP_HI        (30)          /* x^31 tap bit */
#define DIAG_PRBS31_TAP_LO        (27)          /* x^28 tap bit */

void diag_prbs31_init(uint64_t seed, diag_prbs31_state_t *st);
uint32_t diag_prbs31_next(diag_prbs31_state_t *st);

#endif
