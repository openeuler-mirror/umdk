/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Description: urma_diag data path (WR post / CQE poll)
 * Author: qianguoxin
 * Create: 2026-12-07
 * Note:
 * History: 2026-12-07   create file
 */

#ifndef DIAG_DATA_H
#define DIAG_DATA_H

#include "diag_res.h"

/*
 * Client sends one round:
 *   write: post l x J WRITE_IMM (imm=round), poll jfc_s for send CQEs
 *   read : post l x J READ, poll jfc_s for read CQEs
 * Server (write mode) receives: poll jfc_r for recv CQEs, then refill recv.
 * Returns:
 *   0 on success;
 *   DIAG_ROUND_FAIL (-2) when this round failed (poll timeout, or a CQE error
 *     without --enable_err_continue) and the caller should mark the round
 *     failed and continue;
 *   DIAG_ROUND_STOPPED (-3) when SIGINT interrupted the polling; the caller
 *     still exchanges the round result so the peer learns about the stop;
 *   -1 on a fatal error (abort all rounds).
 * On 0, *bad_cqe (if non-NULL) carries the number of send CQEs with a
 * non-success status (only collected with --enable_err_continue).
 */
#define DIAG_ROUND_FAIL (-2)
#define DIAG_ROUND_STOPPED (-3)
int diag_data_send_round(diag_res_t *res, const diag_config_t *cfg, uint32_t round,
                         uint32_t *bad_cqe);
int diag_data_recv_round(diag_res_t *res, const diag_config_t *cfg, uint32_t round,
                         uint32_t *bad_cqe);

#define DIAG_POLL_TIMEOUT_MS (10000)
#define DIAG_POLL_BATCH_MAX  (16)

#endif
