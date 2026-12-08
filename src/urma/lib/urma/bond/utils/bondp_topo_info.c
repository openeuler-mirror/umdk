/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 * Description: Helper structure and functions to handle topo info. Implementation.
 * Author: Ma Chuan
 * Create: 2025-06-04
 * Note:
 * History: 2025-06-04
 */

#include <errno.h>
#include <stdatomic.h>
#include <string.h>

#include "ubagg_ioctl.h"
#include "urma_provider.h"

#include "bondp_topo_info.h"

#define TL_EID_CACHE_SLOTS (8)

/* The kernel ABI has no topology generation. Cached mappings retain the former
 * initialization-time semantics until explicitly invalidated; no full topology
 * or global EID index is retained in userspace. */
static atomic_uint_fast64_t g_topo_cache_epoch = ATOMIC_VAR_INIT(1);

void bondp_topo_cache_invalidate(void)
{
    (void)atomic_fetch_add_explicit(&g_topo_cache_epoch, 1, memory_order_relaxed);
}

int bondp_topo_query(urma_context_t *ctx, const urma_eid_t *eid,
                     struct ubagg_topo_by_eid_out *info)
{
    if (ctx == NULL || eid == NULL || info == NULL || is_empty_eid(eid)) {
        return -EINVAL;
    }

    struct ubagg_topo_by_eid_in query = {.eid = *eid};
    struct ubagg_topo_by_eid_out result = {0};
    urma_user_ctl_in_t in = {
        .addr = (uint64_t)(uintptr_t)&query,
        .len = sizeof(query),
        .opcode = GET_TOPO_BY_EID,
    };
    urma_user_ctl_out_t out = {
        .addr = (uint64_t)(uintptr_t)&result,
        .len = sizeof(result),
    };
    urma_udrv_t data = {0};
    int ret = urma_cmd_user_ctl(ctx, &in, &out, &data);
    if (ret != 0) {
        return ret;
    }
    if (is_empty_eid_raw(result.agg_dev.agg_eid)) {
        return -EINVAL;
    }

    *info = result;
    return 0;
}

static bool topo_has_port_link(const bool connected[TOPO_CONNECTED_MAX_NUM][TOPO_CONNECTED_MAX_NUM],
                               uint32_t local_iodie, uint32_t remote_iodie)
{
    for (uint32_t local_port = 0; local_port < PORT_NUM; ++local_port) {
        uint32_t local_indice = IODIE_NUM + local_iodie * PORT_NUM + local_port;
        for (uint32_t remote_port = 0; remote_port < PORT_NUM; ++remote_port) {
            uint32_t remote_indice = IODIE_NUM + remote_iodie * PORT_NUM + remote_port;
            if (connected[local_indice][remote_indice]) {
                return true;
            }
        }
    }
    return false;
}

void bondp_topo_fill_connected(const struct ubagg_topo_by_eid_out *info,
                               bool connected[TOPO_CONNECTED_MAX_NUM][TOPO_CONNECTED_MAX_NUM])
{
    (void)memset(connected, 0, sizeof(bool) * TOPO_CONNECTED_MAX_NUM * TOPO_CONNECTED_MAX_NUM);
    for (uint32_t local_idx = 0; local_idx < IODIE_NUM * PORT_NUM; ++local_idx) {
        for (uint32_t remote_idx = 0; remote_idx < IODIE_NUM * PORT_NUM; ++remote_idx) {
            connected[IODIE_NUM + local_idx][IODIE_NUM + remote_idx] = info->links[local_idx][remote_idx];
        }
    }
    for (uint32_t local_iodie = 0; local_iodie < IODIE_NUM; ++local_iodie) {
        for (uint32_t remote_iodie = 0; remote_iodie < IODIE_NUM; ++remote_iodie) {
            connected[local_iodie][remote_iodie] = topo_has_port_link(connected, local_iodie, remote_iodie);
        }
    }
}

int bondp_topo_query_bonding_eid(urma_context_t *ctx, const urma_eid_t *target_eid, urma_eid_t *output)
{
    static __thread const urma_context_t *tl_ctx;
    static __thread int tl_dev_fd;
    static __thread uint64_t tl_epoch;
    static __thread uint32_t tl_count;
    static __thread uint32_t tl_next;
    static __thread struct {
        urma_eid_t target;
        urma_eid_t bonding;
    } tl_slots[TL_EID_CACHE_SLOTS];

    if (ctx == NULL || target_eid == NULL || output == NULL || is_empty_eid(target_eid)) {
        return -EINVAL;
    }

    uint64_t epoch = atomic_load_explicit(&g_topo_cache_epoch, memory_order_relaxed);
    if (tl_ctx != ctx || tl_dev_fd != ctx->dev_fd || tl_epoch != epoch) {
        tl_ctx = ctx;
        tl_dev_fd = ctx->dev_fd;
        tl_epoch = epoch;
        tl_count = 0;
        tl_next = 0;
    }

    for (uint32_t i = 0; i < tl_count; ++i) {
        if (is_eid_equal(&tl_slots[i].target, target_eid)) {
            *output = tl_slots[i].bonding;
            return 0;
        }
    }

    struct ubagg_topo_by_eid_out info;
    int ret = bondp_topo_query(ctx, target_eid, &info);
    if (ret != 0) {
        return ret;
    }

    /* Keep the input key before writing output, which may alias target_eid. */
    urma_eid_t key = *target_eid;
    (void)memcpy(output, info.agg_dev.agg_eid, sizeof(*output));
    tl_slots[tl_next].target = key;
    tl_slots[tl_next].bonding = *output;
    tl_next = (tl_next + 1) % TL_EID_CACHE_SLOTS;
    if (tl_count < TL_EID_CACHE_SLOTS) {
        tl_count++;
    }
    return 0;
}
