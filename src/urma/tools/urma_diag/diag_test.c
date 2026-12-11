/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Description: urma_diag pattern/check self-test (no URMA device required)
 * Author: qianguoxin
 * Create: 2026-12-07
 * Note:
 * History: 2026-12-07   create file
 */

#include <stdint.h>
#include <stdlib.h>

#include "diag.h"
#include "diag_pattern.h"
#include "diag_check.h"

#define TEST_BUF_LEN (DIAG_PATTERN_PERIOD * 2) /* two periods, verify wrap */

static int g_pass;
static int g_fail;

static void check(int cond, const char *msg)
{
    if (cond) {
        g_pass++;
        DIAG_INFO("[PASS] %s\n", msg);
    } else {
        g_fail++;
        DIAG_ERROR("[FAIL] %s\n", msg);
    }
}

static int fill_and_check(const diag_pattern_cfg_t *cfg, uint8_t *buf, uint64_t len)
{
    diag_bit_error_t errs[64];
    uint32_t trunc = 0;

    if (diag_pattern_fill(cfg, buf, len) != 0) {
        return -1;
    }
    return diag_check_buf(cfg, buf, len, 0, errs, 64, &trunc);
}

static void test_pattern1(void)
{
    diag_pattern_cfg_t cfg = { .pattern_index = DIAG_PATTERN_BASE_A };
    uint8_t *buf = malloc(TEST_BUF_LEN);

    check(buf != NULL, "pattern1 alloc");
    if (buf == NULL) {
        return;
    }
    check(fill_and_check(&cfg, buf, TEST_BUF_LEN) == 0, "pattern1 fill+check no error");
    check(*(uint32_t *)(buf + 0) == 0x00000000u, "p1 w0 = L[0]");
    check(*(uint32_t *)(buf + 128) == 0xFFFFFFFFu, "p1 w32 = L[1]");
    check(*(uint32_t *)(buf + 15 * 128) == 0xAA55AA55u, "p1 w480 = L[15]");
    check(*(uint32_t *)(buf + 16 * 128) == 0xAA55AA55u, "p1 w512 = L[15]");
    check(*(uint32_t *)(buf + 31 * 128) == 0x00000000u, "p1 w992 = L[0]");
    check(*(uint32_t *)(buf + DIAG_PATTERN_PERIOD) == *(uint32_t *)buf, "p1 period wrap");
    free(buf);
}

static void test_pattern2(void)
{
    diag_pattern_cfg_t cfg = { .pattern_index = DIAG_PATTERN_BASE_B };
    uint8_t *buf = malloc(TEST_BUF_LEN);

    check(buf != NULL, "pattern2 alloc");
    if (buf == NULL) {
        return;
    }
    check(fill_and_check(&cfg, buf, TEST_BUF_LEN) == 0, "pattern2 fill+check no error");
    check(*(uint32_t *)(buf + 0 * 4) == 0x00000000u, "p2 w0 = L[0]");
    check(*(uint32_t *)(buf + 8 * 4) == 0xFFFFFFFFu, "p2 w8 = L[1]");
    check(*(uint32_t *)(buf + 16 * 4) == 0x55555555u, "p2 w16 = L[2]");
    check(*(uint32_t *)(buf + 24 * 4) == 0xAAAAAAAAu, "p2 w24 = L[3]");
    check(*(uint32_t *)(buf + 14 * 128 + 96) == 0x55AA55AAu, "p2 w472 = L[14]");
    check(*(uint32_t *)(buf + DIAG_PATTERN_PERIOD) == *(uint32_t *)buf, "p2 period wrap");
    free(buf);
}

static void test_pattern3(void)
{
    diag_pattern_cfg_t cfg = { .pattern_index = DIAG_PATTERN_PRBS31, .pattern_seed = 0x12345 };
    uint8_t *buf = malloc(TEST_BUF_LEN);

    check(buf != NULL, "pattern3 alloc");
    if (buf == NULL) {
        return;
    }
    check(fill_and_check(&cfg, buf, TEST_BUF_LEN) == 0, "pattern3 fill+check no error");
    /* continuous LFSR: word at 4KiB must differ from word 0 (no truncation) */
    check(*(uint32_t *)(buf + DIAG_PATTERN_PERIOD) != *(uint32_t *)buf, "p3 no 4KiB repeat");
    check(diag_pattern_word(&cfg, 0) != 0, "p3 word0 != 0");
    free(buf);
}

static void test_pattern4(void)
{
    diag_pattern_cfg_t cfg = { .pattern_index = DIAG_PATTERN_STR, .pattern_str = "AB",
                               .pattern_str_len = 2 };
    uint8_t *buf = malloc(8);

    check(buf != NULL, "pattern4 alloc");
    if (buf == NULL) {
        return;
    }
    check(fill_and_check(&cfg, buf, 8) == 0, "pattern4 fill+check no error");
    check(buf[0] == 'A' && buf[1] == 'B' && buf[2] == 'A' && buf[3] == 'B',
          "pattern4 bytes alternate AB");
    free(buf);
}

static void test_inject(void)
{
    diag_pattern_cfg_t cfg = { .pattern_index = DIAG_PATTERN_BASE_A };
    uint8_t *buf = malloc(512);
    diag_bit_error_t errs[64];
    uint32_t trunc = 0;
    int n;

    check(buf != NULL, "inject alloc");
    if (buf == NULL) {
        return;
    }

    (void)diag_pattern_fill(&cfg, buf, 512);

    buf[0] ^= (uint8_t)(1u << 0);
    n = diag_check_buf(&cfg, buf, 512, 0, errs, 64, &trunc);
    check(n == 1 && errs[0].bit_pos == 0, "inject bit0 -> bit_pos 0");

    (void)diag_pattern_fill(&cfg, buf, 512);
    buf[0] ^= (uint8_t)(1u << 7);
    n = diag_check_buf(&cfg, buf, 512, 0, errs, 64, &trunc);
    check(n == 1 && errs[0].bit_pos == 7, "inject bit7 -> bit_pos 7");

    (void)diag_pattern_fill(&cfg, buf, 512);
    buf[8] ^= (uint8_t)(1u << 1);
    n = diag_check_buf(&cfg, buf, 512, 0, errs, 64, &trunc);
    check(n == 1 && errs[0].bit_pos == 65, "inject cross-word -> bit_pos 65");

    (void)diag_pattern_fill(&cfg, buf, 512);
    buf[0] ^= (uint8_t)((1u << 0) | (1u << 3));
    n = diag_check_buf(&cfg, buf, 512, 0, errs, 64, &trunc);
    check(n == 2, "inject multi-bit count=2");

    free(buf);
}

static void test_truncate(void)
{
    diag_pattern_cfg_t cfg = { .pattern_index = DIAG_PATTERN_BASE_A };
    uint8_t *buf = malloc(512);
    diag_bit_error_t errs[DIAG_MAX_BIT_ERRORS];
    uint32_t trunc = 0;
    int n;

    check(buf != NULL, "truncate alloc");
    if (buf == NULL) {
        return;
    }

    (void)diag_pattern_fill(&cfg, buf, 512);
    for (int i = 0; i < 51; i++) {
        buf[i / 8] ^= (uint8_t)(1u << (i % 8));
    }
    n = diag_check_buf(&cfg, buf, 512, 0, errs, DIAG_MAX_BIT_ERRORS, &trunc);
    check(n == DIAG_MAX_BIT_ERRORS && trunc == 1, "truncate cap=50 truncated=1");
    free(buf);
}

int main(void)
{
    diag_vlog_set(DIAG_VLOG_INFO);

    DIAG_QUIET("===== urma_diag self-test =====\n");
    test_pattern1();
    test_pattern2();
    test_pattern3();
    test_pattern4();
    test_inject();
    test_truncate();
    DIAG_QUIET("===== %d passed, %d failed =====\n", g_pass, g_fail);

    return g_fail == 0 ? 0 : 1;
}
