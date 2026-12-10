/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Description: urma_diag pattern generation / fill implementation
 * Author: qianguoxin
 * Create: 2026-12-07
 * Note:
 * History: 2026-12-07   create file
 */

#include <stdbool.h>
#include <string.h>

#include "diag.h"
#include "diag_pattern.h"

/* log level shared by all modules (single-threaded tool) */
diag_vlog_level_t g_diag_vlog = DIAG_VLOG_INFO;

/* 4 KiB pattern table geometry (from the xlsx requirement) */
#define DIAG_PATTERN_WORDS_PER_ROW   (32) /* 128-byte row = 32 words */
#define DIAG_PATTERN_TRI_MAX         (31) /* tri(x) = min(x, 31 - x) */
#define DIAG_PATTERN_TRI_HALF        (16) /* peak of the triangle index */
#define DIAG_PATTERN_WORDS_PER_BLOCK (8)  /* pattern 2: 8 words (32B) per block */

/*
 * L[16] base word table (32-bit), shared by pattern 1 and pattern 2.
 * Extracted verbatim from the xlsx 4 KiB pattern requirement.
 *
 * A full 4 KiB pattern = 1024 x 32-bit words = 32 rows x 32 words/row
 * (each row is 128 bytes). Row r selects a base via the "triangle" index:
 *
 *     tri(x) = min(x, 31 - x)          // 0,1,...,15, 15,...,1,0
 *
 * pattern 1: word(row, col) = L[ tri(row          ) ]  (whole row identical)
 * pattern 2: word(row, col) = L[ tri(row + col / 8) ]  (4 blocks x 8 words,
 *                                                       sliding diagonal)
 */
static const uint32_t g_diag_base[16] = {
    0x00000000, 0xFFFFFFFF, 0x55555555, 0xAAAAAAAA,
    0x0F0F0F0F, 0xF0F0F0F0, 0x5A5A5A5A, 0xA5A5A5A5,
    0x33333333, 0xCCCCCCCC, 0xE7E7E7E7, 0x18181818,
    0x00FF00FF, 0xFF00FF00, 0x55AA55AA, 0xAA55AA55,
};

/* ------------------------------------------------------------------ */
/* PRBS31 (x^31 + x^28 + 1), continuous LFSR stream                    */
/* ------------------------------------------------------------------ */
void diag_prbs31_init(uint64_t seed, diag_prbs31_state_t *st)
{
    uint32_t state = (uint32_t)(seed & DIAG_PRBS31_MASK);

    if (state == 0) {
        state = DIAG_PRBS31_FALLBACK_SEED; /* LFSR must not be all zero */
    }
    st->lfsr = state;
}

uint32_t diag_prbs31_next(diag_prbs31_state_t *st)
{
    uint32_t bit = ((st->lfsr >> DIAG_PRBS31_TAP_HI) ^ (st->lfsr >> DIAG_PRBS31_TAP_LO)) & 1u;

    st->lfsr = ((st->lfsr << 1) | bit) & DIAG_PRBS31_MASK;
    return st->lfsr;
}

/* ------------------------------------------------------------------ */
/* pattern word                                                        */
/* ------------------------------------------------------------------ */
uint32_t diag_pattern_word(const diag_pattern_cfg_t *cfg, uint64_t offset)
{
    uint32_t word;

    if (cfg == NULL) {
        return 0;
    }

    switch (cfg->pattern_index) {
        case DIAG_PATTERN_BASE_A:
        case DIAG_PATTERN_BASE_B: {
            /* 4 KiB period = 1024 words = 32 rows * 32 words/row (128B/row) */
            word = (uint32_t)((offset / DIAG_BYTES_PER_WORD) % DIAG_PATTERN_WORDS);
            uint32_t row = word / DIAG_PATTERN_WORDS_PER_ROW;
            uint32_t col = word % DIAG_PATTERN_WORDS_PER_ROW;
            /* triangle index tri(x) = min(x, 31-x): 0..15 then 15..0 */
            uint32_t x;

            if (cfg->pattern_index == DIAG_PATTERN_BASE_A) {
                /* pattern 1: whole row uses one base, tri(row) */
                x = row;
                return g_diag_base[(x < DIAG_PATTERN_TRI_HALF) ? x : (DIAG_PATTERN_TRI_MAX - x)];
            }
            /* pattern 2: sliding diagonal; each DIAG_PATTERN_WORDS_PER_BLOCK-word
             * block steps one base forward, wrapping every DIAG_PATTERN_WORDS_PER_ROW words */
            x = (row + col / DIAG_PATTERN_WORDS_PER_BLOCK) % DIAG_PATTERN_WORDS_PER_ROW;
            return g_diag_base[(x < DIAG_PATTERN_TRI_HALF) ? x : (DIAG_PATTERN_TRI_MAX - x)];
        }
        case DIAG_PATTERN_PRBS31: {
            /* random access: re-run the LFSR from seed to the requested word */
            diag_prbs31_state_t st;

            diag_prbs31_init(cfg->pattern_seed, &st);
            for (uint64_t i = 0; i < offset / DIAG_BYTES_PER_WORD; i++) {
                (void)diag_prbs31_next(&st);
            }
            return diag_prbs31_next(&st);
        }
        case DIAG_PATTERN_STR:
        default: {
            const char *s = cfg->pattern_str;
            uint32_t len = cfg->pattern_str_len;
            uint32_t v = 0;

            if (s == NULL || len == 0) {
                return 0;
            }
            /* assemble 4 bytes LSB-first: byte b = str[(offset+b) % len] */
            for (uint32_t b = 0; b < DIAG_BYTES_PER_WORD; b++) {
                v |= (uint32_t)(uint8_t)s[(offset + b) % len] << (DIAG_BITS_PER_BYTE * b);
            }
            return v;
        }
    }
}

/* ------------------------------------------------------------------ */
/* pattern fill                                                        */
/* ------------------------------------------------------------------ */
int diag_pattern_fill(const diag_pattern_cfg_t *cfg, void *base, uint64_t len)
{
    uint8_t *p = (uint8_t *)base;

    if (cfg == NULL || base == NULL) {
        return -1;
    }

    if (cfg->pattern_index == DIAG_PATTERN_PRBS31) {
        /* continuous LFSR: keep the full 2^31-1 period, no 4KiB truncation */
        diag_prbs31_state_t st;

        diag_prbs31_init(cfg->pattern_seed, &st);
        for (uint64_t off = 0; off < len; off += DIAG_BYTES_PER_WORD) {
            uint32_t v = diag_prbs31_next(&st);
            uint64_t n = (len - off >= DIAG_BYTES_PER_WORD) ? DIAG_BYTES_PER_WORD : (len - off);

            for (uint64_t b = 0; b < n; b++) {
                p[off + b] = (uint8_t)(v >> (DIAG_BITS_PER_BYTE * b));
            }
        }
        return 0;
    }

    for (uint64_t off = 0; off < len; off += DIAG_BYTES_PER_WORD) {
        uint32_t v = diag_pattern_word(cfg, off);
        uint64_t n = (len - off >= DIAG_BYTES_PER_WORD) ? DIAG_BYTES_PER_WORD : (len - off);

        for (uint64_t b = 0; b < n; b++) {
            p[off + b] = (uint8_t)(v >> (DIAG_BITS_PER_BYTE * b));
        }
    }
    return 0;
}
