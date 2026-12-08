/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 * Description: Helper structure and functions to handle topo info
 * Author: Ma Chuan
 * Create: 2025-06-04
 * Note:
 * History: 2025-06-04
 */

#ifndef BONDP_TOPO_INFO_H
#define BONDP_TOPO_INFO_H

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "urma_types.h"

#define EID_LEN                (16)
#define PORT_NUM               (9)
#define MAX_NODE_NUM           (4096)
#define IODIE_NUM_PER_CHIP     (1)
#define CHIP_NUM               (2)
#define IODIE_NUM              (2)
#define TOPO_CONNECTED_MAX_NUM (IODIE_NUM + IODIE_NUM * PORT_NUM)

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bondp_topo_ue {
    uint32_t chip_id;
    uint32_t die_id;
    uint32_t entity_id;
    char primary_eid[EID_LEN];
    char port_eid[PORT_NUM][EID_LEN];
    char cna[PORT_NUM][EID_LEN]; // Only for CTP
} bondp_topo_ue_t;

typedef struct bondp_topo_agg_dev {
    char agg_eid[EID_LEN];
    bondp_topo_ue_t ues[IODIE_NUM];
} bondp_topo_agg_dev_t;

struct ubagg_topo_by_eid_out;

/**
 * @brief Query one aggregation device and its node links from the kernel.
 * @param[in] ctx context used to issue GET_TOPO_BY_EID.
 * @param[in] eid aggregation, primary, or port EID.
 * @param[out] info topology information for the matched aggregation device.
 * @return 0 on success, nonzero on invalid parameters or a failed query.
 */
int bondp_topo_query(urma_context_t *ctx, const urma_eid_t *eid,
                     struct ubagg_topo_by_eid_out *info);

/* Invalidate all thread-local EID caches on provider uninit. */
void bondp_topo_cache_invalidate(void);

/**
 * @brief Build the connection matrix from an already queried topology result.
 * @param[in] info topology information for the target node; must not be NULL.
 * @param[out] connected non-NULL connection matrix. Indices [0, IODIE_NUM) represent
 * primary EIDs, and the remaining indices represent port EIDs grouped by I/O die.
 * Primary-to-primary connectivity is set when any corresponding port pair is linked.
 */
void bondp_topo_fill_connected(const struct ubagg_topo_by_eid_out *info,
                                bool connected[TOPO_CONNECTED_MAX_NUM][TOPO_CONNECTED_MAX_NUM]);

/**
 * @brief Query the bonding EID associated with a topology EID.
 * @param[in] ctx context used to query the kernel on a cache miss.
 * @param[in] target_eid aggregate, primary, or port EID to query.
 * @param[out] output bonding EID associated with target_eid.
 * @return 0 on success, nonzero on invalid parameters or a failed query.
 */
int bondp_topo_query_bonding_eid(urma_context_t *ctx, const urma_eid_t *target_eid, urma_eid_t *output);

static inline bool is_empty_eid(const urma_eid_t *eid)
{
    return eid->in6.interface_id == 0 && eid->in6.subnet_prefix == 0;
}

static inline bool is_empty_eid_raw(const char *eid)
{
    urma_eid_t empty = {0};
    return memcmp(eid, &empty, sizeof(urma_eid_t)) == 0;
}

static inline bool is_eid_equal(const urma_eid_t *eid1, const urma_eid_t *eid2)
{
    return !memcmp(eid1, eid2, sizeof(urma_eid_t));
}

#ifdef __cplusplus
}
#endif

#endif // BONDP_TOPO_INFO_H
