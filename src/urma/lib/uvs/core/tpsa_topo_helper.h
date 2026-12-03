/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 * Description: tpsa topo internal helpers
 */

#ifndef TPSA_TOPO_HELPER_H
#define TPSA_TOPO_HELPER_H

#include "uvs_api.h"

/* No API locking; outputs must be non-NULL. The caller frees *nodes on success.
 * An empty topology succeeds with *nodes = NULL and *node_num = 0.
 */
int uvs_get_topo_info_alloc(struct urma_topo_node **nodes, uint32_t *node_num);

int uvs_update_main_ue_eid_table_by_topo(const struct urma_topo_node *topo,
    uint32_t topo_num);
int uvs_update_host_eid_table_by_share_topo(
    const struct urma_topo_node *share_topo, uint32_t share_topo_num);

#endif
