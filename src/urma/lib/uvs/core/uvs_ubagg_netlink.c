/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 * Description: uvs ubagg netlink implementation
 */

#include "uvs_ubagg_netlink.h"

#include <errno.h>
#include <netlink/errno.h>
#include <netlink/genl/ctrl.h>
#include <netlink/genl/genl.h>
#include <netlink/netlink.h>
#include <netlink/socket.h>
#include <pthread.h>
#include <string.h>

#include "tpsa_log.h"

#define UVS_UBAGG_GENL_FAMILY_NAME "UBAGG_GENL"
#define UVS_UBAGG_GENL_VERSION     1
#define UVS_UBAGG_NL_GET_TOPO      1
#define UVS_UBAGG_HDR_ARGS_ADDR    4

static uint32_t g_topo_node_ids[MAX_NODE_NUM];
static uint32_t g_topo_node_num;
static pthread_mutex_t g_topo_node_lock = PTHREAD_MUTEX_INITIALIZER;

void uvs_ubagg_nl_cache_topo(const struct urma_topo_node *nodes, uint32_t node_num)
{
    uint32_t i;

    if (nodes == NULL || node_num > MAX_NODE_NUM) {
        return;
    }

    (void)pthread_mutex_lock(&g_topo_node_lock);
    /* Match ubagg_topo_update: existing slots stay, new node IDs append. */
    for (i = 0; i < node_num; i++) {
        uint32_t j;

        for (j = 0; j < g_topo_node_num; j++) {
            if (g_topo_node_ids[j] == nodes[i].node_id) {
                break;
            }
        }
        if (j == g_topo_node_num && g_topo_node_num < MAX_NODE_NUM) {
            g_topo_node_ids[g_topo_node_num++] = nodes[i].node_id;
        }
    }
    (void)pthread_mutex_unlock(&g_topo_node_lock);
}

static uint32_t uvs_ubagg_get_topo_start_idx(uint32_t node_id)
{
    uint32_t node_idx = 0;
    uint32_t i;

    (void)pthread_mutex_lock(&g_topo_node_lock);
    for (i = 0; i < g_topo_node_num; i++) {
        if (g_topo_node_ids[i] == node_id) {
            node_idx = i;
            break;
        }
    }
    (void)pthread_mutex_unlock(&g_topo_node_lock);
    return node_idx;
}

int uvs_ubagg_nl_init(struct uvs_ubagg_nl_ctx *ctx)
{
    int ret;

    if (ctx == NULL) {
        return -EINVAL;
    }

    ctx->family = 0;
    ctx->sock = nl_socket_alloc();
    if (ctx->sock == NULL) {
        return -ENOMEM;
    }
    ret = genl_connect(ctx->sock);
    if (ret != 0) {
        goto err;
    }
    ret = genl_ctrl_resolve(ctx->sock, UVS_UBAGG_GENL_FAMILY_NAME);
    if (ret < 0) {
        goto err;
    }
    ctx->family = ret;
    return 0;

err:
    TPSA_LOG_ERR("Failed to initialize ubagg netlink session, ret=%d.\n", ret);
    uvs_ubagg_nl_uninit(ctx);
    return ret;
}

void uvs_ubagg_nl_uninit(struct uvs_ubagg_nl_ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }
    nl_socket_free(ctx->sock);
    ctx->sock = NULL;
    ctx->family = 0;
}

int uvs_ubagg_nl_get_topo_node(const struct uvs_ubagg_nl_ctx *ctx,
    uint32_t node_id, struct uvs_ubagg_get_topo_node_arg *arg)
{
    struct nl_msg *msg = NULL;
    uint32_t node_num = 1;
    uint32_t queried_num = 0;
    uint32_t node_idx;
    int ret;

    if (ctx == NULL || ctx->sock == NULL || arg == NULL || node_id == 0) {
        return -EINVAL;
    }

    /* The cache is only a hint; always match the returned node ID. */
    node_idx = uvs_ubagg_get_topo_start_idx(node_id);
    while (queried_num < node_num) {
        nlmsg_free(msg);
        msg = NULL;
        (void)memset(arg, 0, sizeof(*arg));
        arg->in.node_idx = (int)node_idx;
        msg = nlmsg_alloc();
        if (msg == NULL) {
            ret = -ENOMEM;
            goto out;
        }
        if (genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, ctx->family, 0, 0,
            UVS_UBAGG_NL_GET_TOPO, UVS_UBAGG_GENL_VERSION) == NULL) {
            ret = -ENOMEM;
            goto out;
        }
        ret = nla_put_u64(msg, UVS_UBAGG_HDR_ARGS_ADDR, (uint64_t)(uintptr_t)arg);
        if (ret != 0) {
            goto out;
        }
        ret = nl_send_auto(ctx->sock, msg);
        if (ret < 0) {
            goto out;
        }
        ret = nl_recvmsgs_default(ctx->sock);
        if (ret != 0) {
            if (queried_num == 0 && node_idx != 0 &&
                (ret == -NLE_INVAL || ret == -NLE_OBJ_NOTFOUND || ret == -NLE_RANGE)) {
                node_idx = 0;
                continue;
            }
            goto out;
        }
        node_num = arg->out.node_num;
        if (node_num == 0 || node_num > MAX_NODE_NUM) {
            ret = -EINVAL;
            goto out;
        }
        if (node_idx >= node_num) {
            if (queried_num == 0 && node_idx != 0) {
                node_idx = 0;
                continue;
            }
            ret = -EINVAL;
            goto out;
        }
        if (arg->out.topo_info.node_id == node_id) {
            goto out;
        }
        queried_num++;
        node_idx = (node_idx + 1) % node_num;
    }
    ret = -ENOENT;

out:
    nlmsg_free(msg);
    if (ret != 0) {
        TPSA_LOG_ERR("Failed to query ubagg topo node, node_id=%u, node_idx=%d, "
            "node_num=%u, returned_node_id=%u, ret=%d.\n",
            node_id, arg->in.node_idx, arg->out.node_num,
            arg->out.topo_info.node_id, ret);
    }
    return ret;
}
