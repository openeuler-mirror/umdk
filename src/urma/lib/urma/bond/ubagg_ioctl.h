/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 * Description: ubagg ioctl and user ctl cmd and struct header
 * Author: Ma Chuan
 * Create: 2025-06-10
 * Note:
 * History:
 */

#ifndef UBAGG_IOCTL_H
#define UBAGG_IOCTL_H

#include <stdint.h>

#include "bondp_topo_info.h"
#include "urma_types.h"
#include "urma_ubagg.h"

#define UBAGG_MAX_DEV_NAME_LEN (64)

typedef enum ubagg_userctl_opcode {
    GET_SLAVE_DEVICE = 1,
    GET_TOPO_INFO = 2,
    GET_RJETTY = 9,
    GET_SEG_CTX = 10,
    FAILBACK_START = 11,
    FAILBACK_RESULT = 12,
    GET_TOPO_BY_EID = 13,
    UPDATE_JETTY_ID = 14,
} ubagg_userctl_opcode_t;

/* Must match struct ubagg_update_jetty_id_in in the ubagg kernel driver. */
typedef struct ubagg_update_jetty_id_in {
    uint32_t vjetty_id;
    uint32_t reserved;
    urma_jetty_id_t slaves[URMA_UBAGG_DEV_MAX_NUM];
} ubagg_update_jetty_id_in_t;

typedef struct bondp_physical_device {
    char dev_name[UBAGG_MAX_DEV_NAME_LEN];
    uint32_t chip_id;
    uint32_t primary_eid_idx;
    uint32_t port_eid_idx[PORT_NUM];
} bondp_physical_device_t;

typedef struct bondp_userctl_physical_device_out {
    int physical_dev_num;
    bondp_physical_device_t physical_devs[IODIE_NUM];
} bondp_userctl_physical_device_out_t;

/* Must match the ubagg kernel GET_TOPO_BY_EID user_ctl ABI. */
struct ubagg_topo_by_eid_in {
    urma_eid_t eid; /* aggregation, primary, or port EID */
};

struct ubagg_topo_by_eid_out {
    uint32_t type;
    uint32_t super_node_id;
    uint32_t node_id;
    uint32_t is_current;
    uint32_t dev_idx;
    /* Row is a current-node port and column is a matched-node port. */
    bool links[IODIE_NUM * PORT_NUM][IODIE_NUM * PORT_NUM];
    bondp_topo_agg_dev_t agg_dev;
};
#endif // UBAGG_IOCTL_H
