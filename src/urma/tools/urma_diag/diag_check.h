/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Description: urma_diag bit-level memory check and fault injection
 * Author: qianguoxin
 * Create: 2026-12-07
 * Note:
 * History: 2026-12-07   create file
 */

#ifndef DIAG_CHECK_H
#define DIAG_CHECK_H

#include <stddef.h>
#include <stdint.h>

#include "diag.h"
#include "diag_pattern.h"

#define DIAG_CHECK_OK (0)

typedef struct diag_bit_error {
    uint64_t bit_pos; /* absolute bit position (LSB-first) within the checked data */
} diag_bit_error_t;

/* per-round status carried in diag_verify_result_t.status */
#define DIAG_ROUND_OK      (0) /* data path complete, landing data verified */
#define DIAG_ROUND_BIT_ERR (1) /* data path complete, bit errors found */
#define DIAG_ROUND_FAILED  (2) /* data path failed: no verify (reason tells why) */

/* why a round has status DIAG_ROUND_FAILED */
typedef enum diag_fail_reason {
    DIAG_FAIL_NONE = 0,
    DIAG_FAIL_POLL_TIMEOUT = 1, /* expected CQEs not collected in time */
    DIAG_FAIL_FATAL = 2,        /* local fatal error: the sender aborts after this exchange */
    DIAG_FAIL_STOPPED = 3,      /* local SIGINT: the sender stops after this exchange */
} diag_fail_reason_t;

/* per-round verify result, transferred from the data-landing side to the client,
 * so both write and read print their result on the client side. Packed to keep
 * a deterministic wire layout across builds/architectures; bit_pos stays at
 * offset 24 so its 64-bit entries are naturally aligned. */
typedef struct diag_verify_result {
    uint32_t round;
    uint32_t status;    /* DIAG_ROUND_* */
    uint32_t err_cnt;   /* bit error count (<= DIAG_MAX_BIT_ERRORS) */
    uint32_t truncated; /* 1 = errors exceed DIAG_MAX_BIT_ERRORS */
    uint32_t cqe_err;   /* non-success CQEs seen by the reporting side this round */
    uint32_t reason;    /* diag_fail_reason_t, valid when status == DIAG_ROUND_FAILED */
    uint64_t bit_pos[DIAG_MAX_BIT_ERRORS];
} __attribute__((packed)) diag_verify_result_t;

/*
 * Compare [base, base+len) against the expected pattern.
 * @base_bit_pos: absolute bit position of base[0], used to report global bit_pos.
 * @errors: output array, at most @cap entries filled.
 * @cap: capacity of @errors.
 * @truncated: set to 1 if errors exceed @cap (remaining compare skipped).
 * Returns number of error bits found (<= cap).
 */
int diag_check_buf(const diag_pattern_cfg_t *cfg, const void *base, uint64_t len,
                   uint64_t base_bit_pos, diag_bit_error_t *errors, uint32_t cap,
                   uint32_t *truncated);

/*
 * Fault injection helper: flip one bit at @byte_offset / @bit (LSB-first 0..7).
 * Compiled only when -DDIAG_ENABLE_INJECT is defined; otherwise an empty inline.
 */
#ifdef DIAG_ENABLE_INJECT
void diag_inject_bit_error(void *buf, uint64_t byte_offset, uint32_t bit);
#else
static inline void diag_inject_bit_error(void *buf, uint64_t byte_offset, uint32_t bit)
{
    (void)buf;
    (void)byte_offset;
    (void)bit;
}
#endif

#endif
