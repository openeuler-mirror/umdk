/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 * Description: uvs ubagg netlink interface
 */

#ifndef UVS_UBAGG_NETLINK_H
#define UVS_UBAGG_NETLINK_H

#include <stdint.h>
#include "uvs_api.h"

/* Keep this ABI consistent with UBAGG_GENL's single-node query. */
struct uvs_ubagg_get_topo_node_arg {
    struct {
        int node_idx;
    } in;
    struct {
        uint32_t node_num;
        struct urma_topo_node topo_info;
    } out;
};

struct nl_sock;

/* Owned by one topology update; do not share between concurrent batches. */
struct uvs_ubagg_nl_ctx {
    struct nl_sock *sock;
    int family;
};

int uvs_ubagg_nl_init(struct uvs_ubagg_nl_ctx *ctx);
void uvs_ubagg_nl_uninit(struct uvs_ubagg_nl_ctx *ctx);
/* Call after successfully setting topology in ubagg. */
void uvs_ubagg_nl_cache_topo(const struct urma_topo_node *nodes, uint32_t node_num);
int uvs_ubagg_nl_get_topo_node(const struct uvs_ubagg_nl_ctx *ctx,
    uint32_t node_id, struct uvs_ubagg_get_topo_node_arg *arg);

#endif
