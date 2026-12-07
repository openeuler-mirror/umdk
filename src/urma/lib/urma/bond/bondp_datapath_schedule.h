/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 * Description: Bond provider datapath schedule header file
 * Author: Wang Hang
 * Create: 2026-04-06
 * Note:
 * History: 2026-04-06   Create File
 */

#ifndef BONDP_DATAPATH_SCHEDULE_H
#define BONDP_DATAPATH_SCHEDULE_H

#include <stdbool.h>
#include <stdint.h>

#include "bondp_connection.h"
#include "bondp_wr_buf.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BONDP_CHIP_ID_MIN    1
#define BONDP_CHIP_ID_MAX    2
#define ACTIVE_PORT_PER_CHIP 2
#define CHIP_ROUTE_NUM       3
#define BONDP_INVALID_IDX    UINT32_MAX

/* send_idx and target_idx are in/out: balance affinity may reuse the previous path.
 * Initialize them to BONDP_INVALID_IDX when no previous path exists. Consume scheduler
 * output indices only after a successful return (also applies to fixed send and receive). */
int schedule_send(urma_target_jetty_t *tjetty, bondp_comp_t *bdp_comp, uint32_t *send_idx, uint32_t *target_idx,
                  bondp_chip_id_info_t *info);
int schedule_send_fixed(urma_target_jetty_t *tjetty, bondp_comp_t *bdp_comp, uint32_t fixed_target_idx,
                        uint32_t *send_idx);

int schedule_recv(bondp_comp_t *bdp_comp, uint32_t *recv_idx);
int schedule_recv_n(bondp_comp_t *bdp_comp, uint32_t wr_num, uint32_t recv_wr_cnt[URMA_UBAGG_DEV_MAX_NUM]);

#ifdef __cplusplus
}
#endif

#endif // BONDP_DATAPATH_SCHEDULE_H
