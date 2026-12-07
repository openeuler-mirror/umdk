/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 * Description: Bond provider datapath schedule implementation file
 * Author: Wang Hang
 * Create: 2026-04-06
 * Note:
 * History: 2026-04-06   Create File
 */

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "bondp_cp_tjetty.h"
#include "bondp_dp_health.h"
#include "bondp_env.h"
#include "bondp_types.h"
#include "urma_log.h"

#include "bondp_datapath_schedule.h"

static urma_transport_mode_t get_comp_urma_trans_mode(const bondp_comp_t *bdp_comp)
{
    switch (bdp_comp->comp_type) {
        case BONDP_COMP_JFS:
            return bdp_comp->v_jfs.jfs_cfg.trans_mode;
        case BONDP_COMP_JETTY:
            return bdp_comp->v_jetty.jetty_cfg.jfs_cfg.trans_mode;
        case BONDP_COMP_JFR:
            return bdp_comp->v_jfr.jfr_cfg.trans_mode;
        default:
            return URMA_TM_RM;
    }
}

/* When auto_skip_faulty is enabled (BONDP_USER_CTL_AUTO_SKIP_FAULTY), balance
 * mode skips paths whose local port is marked BAD in the port status recorded
 * on CR status 4 (URMA_CR_LOC_ACCESS_ERR). auto_skip_active is computed once
 * per scheduling pass by the caller (bondp_jetty_auto_skip_active), so the
 * context switch is not re-read per candidate port. */
static inline bool is_port_faulty_skip(const bondp_comp_t *bdp_comp, uint32_t local_idx,
                                       bool auto_skip_active)
{
    return auto_skip_active &&
           atomic_load(&bdp_comp->bondp_ctx->port_status_bad[local_idx]);
}

static int select_path_by_priority(const bondp_comp_t *bdp_comp,
                                        const bondp_target_jetty_t *bdp_tjetty,
                                        const bondp_chip_id_info_t *chip_pri,
                                        bondp_path_t *path, bool auto_skip_active)
{
    uint32_t local_idx = 0;
    uint32_t target_idx = 0;
    for (uint32_t i = 0; i < CHIP_ROUTE_NUM; i++) {
        local_idx = chip_pri[i].src_chip_id - BONDP_CHIP_ID_MIN;
        if (!atomic_load(&bdp_comp->valid[local_idx])) {
            continue;
        }
        if (is_port_faulty_skip(bdp_comp, local_idx, auto_skip_active)) {
            continue;
        }
        target_idx = chip_pri[i].dst_chip_id - BONDP_CHIP_ID_MIN;
        const bondp_p_target_jetty_t *p_tjetty = bondp_find_p_tjetty_const(bdp_tjetty, local_idx, target_idx);
        if (!bondp_p_tjetty_available(p_tjetty)) {
            continue;
        }
        /* p_jetty[local_idx] may be transiently NULL during a concurrent
         * failback/health rebuild (the swap happens under send_lock, but this
         * scheduling pass runs lockless); skip the path rather than deref NULL. */
        if (bdp_comp->p_jetty[local_idx] == NULL) {
            continue;
        }
        if (get_comp_urma_trans_mode(bdp_comp) == URMA_TM_RC && bdp_comp->comp_type == BONDP_COMP_JETTY &&
            bdp_comp->p_jetty[local_idx]->remote_jetty != p_tjetty->p_tjetty) {
            continue;
        }
        path->local_idx = local_idx;
        path->target_idx = target_idx;
        path->least_load = atomic_load(&bdp_comp->sqe_cnt[local_idx][target_idx]);
        return URMA_SUCCESS;
    }
    return URMA_FAIL;
}

static int select_path_by_chip(const bondp_comp_t *bdp_comp,
                                    const bondp_target_jetty_t *bdp_tjetty,
                                    const bondp_chip_id_info_t *info,
                                    uint32_t route_id,
                                    bondp_path_t *path, bool auto_skip_active)
{
    uint32_t src_chip_id = info->src_chip_id - 1;
    uint32_t dst_chip_id = info->dst_chip_id - 1;
    uint32_t path_idx = 0;
    uint32_t local_idx = 0;
    uint32_t target_idx = 0;

    // printf("src_chip_id=%u, dst_chip_id=%u\n", info->src_chip_id, info->dst_chip_id);
    const uint32_t *failover_route =
        g_bondp_env.failover_route[src_chip_id][dst_chip_id][route_id];
    for (uint32_t i = 0; i < URMA_FAILOVER_LINK_NUM; i++) {
        path_idx = failover_route[i];
        if (path_idx > IODIE_NUM * IODIE_NUM * URMA_ACTIVE_PORT_PER_DIE) {
            break;
        }
        local_idx = g_bondp_env.path[path_idx].local_idx;
        if (!atomic_load(&bdp_comp->valid[local_idx])) {
            continue;
        }
        if (is_port_faulty_skip(bdp_comp, local_idx, auto_skip_active)) {
            continue;
        }
        target_idx = g_bondp_env.path[path_idx].target_idx;
        const bondp_p_target_jetty_t *p_tjetty = bondp_find_p_tjetty_const(bdp_tjetty, local_idx, target_idx);
        if (!bondp_p_tjetty_available(p_tjetty)) {
            continue;
        }
        if (bdp_comp->p_jetty[local_idx] == NULL) {
            continue;
        }
        if (get_comp_urma_trans_mode(bdp_comp) == URMA_TM_RC && bdp_comp->comp_type == BONDP_COMP_JETTY &&
            bdp_comp->p_jetty[local_idx]->remote_jetty != p_tjetty->p_tjetty) {
            continue;
        }
        path->local_idx = local_idx;
        path->target_idx = target_idx;
        path->least_load = atomic_load(&bdp_comp->sqe_cnt[local_idx][target_idx]);
        return URMA_SUCCESS;
    }
    return URMA_FAIL;
}

static void filter_least_load_path(bondp_path_t least_load_path[], uint32_t *least_load_cnt)
{
    if (*least_load_cnt <= 1) {
        return;
    }

    uint32_t out_cnt = 1;
    uint32_t min_load = least_load_path[0].least_load;
    for (uint32_t i = 1; i < *least_load_cnt; i++) {
        if (least_load_path[i].least_load < min_load) {
            min_load = least_load_path[i].least_load;
            out_cnt = 1;
            least_load_path[0] = least_load_path[i];
        } else if (least_load_path[i].least_load == min_load) {
            least_load_path[out_cnt] = least_load_path[i];
            out_cnt++;
        }
    }
    *least_load_cnt = out_cnt;
}

static void select_least_load_path(const bondp_comp_t *bdp_comp, const bondp_target_jetty_t *bdp_tjetty,
                                   uint32_t min_idx[], uint32_t max_idx[], bondp_path_t least_load_path[],
                                   uint32_t *least_load_cnt, bool auto_skip_active)
{
    urma_transport_mode_t trans_mode = get_comp_urma_trans_mode(bdp_comp);
    bool target_used[URMA_UBAGG_DEV_MAX_NUM] = {0};
    for (uint32_t i = 0; i < bdp_comp->active_count; i++) {
        uint32_t local_idx = bdp_comp->active_indices[i];
        if (local_idx < min_idx[0] || local_idx >= max_idx[0]) {
            continue;
        }
        for (uint32_t j = 0; j < bdp_tjetty->p_tjetty_count; j++) {
            if (bdp_tjetty->p_tjettys[j].local_indice != local_idx) {
                continue;
            }
            uint32_t target_idx = bdp_tjetty->p_tjettys[j].remote_indice;
            if (target_idx < min_idx[1] || target_idx >= max_idx[1]) {
                continue;
            }
            if (bdp_comp->p_jetty[local_idx] == NULL || target_used[target_idx]) {
                continue;
            }
            if (trans_mode == URMA_TM_RC && bdp_comp->comp_type == BONDP_COMP_JETTY &&
                bdp_comp->p_jetty[local_idx]->remote_jetty != bdp_tjetty->p_tjettys[j].p_tjetty) {
                continue;
            }
            target_used[target_idx] = true;
            if (atomic_load(&bdp_comp->valid[local_idx]) &&
                bondp_p_tjetty_available(&bdp_tjetty->p_tjettys[j]) &&
                !is_port_faulty_skip(bdp_comp, local_idx, auto_skip_active)) {
                uint32_t sqe_cnt = atomic_load(&bdp_comp->sqe_cnt[local_idx][target_idx]);
                least_load_path[*least_load_cnt] = (bondp_path_t){local_idx, target_idx, sqe_cnt};
                (*least_load_cnt)++;
            }
            break;
        }
    }
    filter_least_load_path(least_load_path, least_load_cnt);
}

static __thread struct random_data schedule_rand_data;
static __thread char schedule_rand_state[32] = {0};
static __thread bool schedule_rand_inited = false;

static uint32_t select_random_path(uint32_t candidate_cnt)
{
    uint32_t selected_pos;
    int32_t rand_val;

    if (!schedule_rand_inited) {
        unsigned int seed = (unsigned int)time(NULL) ^ (unsigned int)getpid() ^
                            (unsigned int)(uintptr_t)pthread_self();
        (void)memset(&schedule_rand_data, 0, sizeof(schedule_rand_data));
        (void)initstate_r((unsigned int)seed, schedule_rand_state, sizeof(schedule_rand_state),
                          &schedule_rand_data);
        schedule_rand_inited = true;
    }

    (void)random_r(&schedule_rand_data, &rand_val);
    selected_pos = (uint32_t)rand_val % candidate_cnt;
    return selected_pos;
}

static int schedule_send_standalone(const bondp_comp_t *bdp_comp, const bondp_target_jetty_t *bdp_tjetty,
                                    uint32_t *send_idx, uint32_t *target_idx)
{
    for (uint32_t i = 0; i < bdp_comp->active_count; i++) {
        uint32_t loc_idx = bdp_comp->active_indices[i];
        if (!atomic_load(&bdp_comp->valid[loc_idx])) {
            continue;
        }
        for (uint32_t j = 0; j < bdp_tjetty->p_tjetty_count; j++) {
            if (bdp_tjetty->p_tjettys[j].local_indice != loc_idx) {
                continue;
            }
            uint32_t tar_idx = bdp_tjetty->p_tjettys[j].remote_indice;
            if (!bondp_p_tjetty_available(&bdp_tjetty->p_tjettys[j])) {
                continue;
            }
            *send_idx = loc_idx;
            *target_idx = tar_idx;
            return 0;
        }
    }
    return -1;
}

static int schedule_send_active_backup(const bondp_comp_t *bdp_comp, const bondp_target_jetty_t *bdp_tjetty,
                                       uint32_t *send_idx, uint32_t *target_idx)
{
    bool target_used[URMA_UBAGG_DEV_MAX_NUM] = {0};

    // active_backup mode only use 4 paths
    for (uint32_t i = 0; i < bdp_comp->active_count; i++) {
        uint32_t loc_idx = bdp_comp->active_indices[i];
        for (uint32_t j = 0; j < bdp_tjetty->p_tjetty_count; j++) {
            if (bdp_tjetty->p_tjettys[j].local_indice != loc_idx) {
                continue;
            }
            uint32_t tar_idx = bdp_tjetty->p_tjettys[j].remote_indice;
            if (bdp_tjetty->p_tjettys[j].p_tjetty == NULL || target_used[tar_idx]) {
                continue;
            }
            target_used[tar_idx] = true;
            if (atomic_load(&bdp_tjetty->p_tjettys[j].valid) &&
                atomic_load(&bdp_comp->valid[loc_idx]) &&
                !atomic_load(&bdp_comp->bondp_ctx->port_status_bad[loc_idx])) {
                *send_idx = loc_idx;
                *target_idx = tar_idx;
                return 0;
            }
            break;
        }
    }
    return -1;
}

static inline uint32_t switch_iodie(uint32_t iodie_num)
{
    return iodie_num == BONDP_CHIP_ID_MIN ? BONDP_CHIP_ID_MAX : BONDP_CHIP_ID_MIN;
}

static void init_chip_priority(bondp_chip_id_info_t chip_priority[], const bondp_chip_id_info_t *info)
{
    uint32_t src_id = info->src_chip_id;
    uint32_t dst_id = info->dst_chip_id;

    chip_priority[0] = *info;

    chip_priority[1].src_chip_id = src_id;
    chip_priority[1].dst_chip_id = switch_iodie(dst_id);

    chip_priority[CHIP_ROUTE_NUM - 1].src_chip_id = switch_iodie(src_id);
    chip_priority[CHIP_ROUTE_NUM - 1].dst_chip_id = dst_id;
}

static bool is_in_failover_route(const bondp_chip_id_info_t *info, uint32_t route_id, bondp_path_t *old_path)
{
    uint32_t src_chip_id = info->src_chip_id - 1;
    uint32_t dst_chip_id = info->dst_chip_id - 1;
    const uint32_t *failover_route =
        g_bondp_env.failover_route[src_chip_id][dst_chip_id][route_id];
    for (uint32_t i = 0; i < URMA_FAILOVER_LINK_NUM; i++) {
        uint32_t path_idx = failover_route[i];
        if (path_idx > IODIE_NUM * IODIE_NUM * URMA_ACTIVE_PORT_PER_DIE) {
            break;
        }
        if (g_bondp_env.path[path_idx].local_idx == old_path->local_idx &&
            g_bondp_env.path[path_idx].target_idx == old_path->target_idx) {
            return true;
        }
    }
    return false;
}

static uint32_t select_affinity_path(
    const bondp_comp_t *bdp_comp,
    const bondp_target_jetty_t *bdp_tjetty,
    const bondp_chip_id_info_t *info,
    bondp_path_t least_load_path[],
    bondp_path_t *old_path,
    bool auto_skip_active)
{
    bondp_chip_id_info_t chip_priority[CHIP_ROUTE_NUM];
    uint32_t least_load_cnt = 0;

    if (bdp_comp->bondp_ctx->bonding_level == BONDP_BONDING_LEVEL_IODIE) {
        init_chip_priority(chip_priority, info);
        if (select_path_by_priority(bdp_comp, bdp_tjetty, chip_priority,
                                    &least_load_path[least_load_cnt], auto_skip_active) == URMA_SUCCESS) {
            least_load_cnt++;
        }
    } else if (bdp_comp->bondp_ctx->bonding_level == BONDP_BONDING_LEVEL_PORT) {
        for (uint32_t i = 0; i < ACTIVE_PORT_PER_CHIP; i++) {
            if (old_path->local_idx > 0 && old_path->local_idx < URMA_UBAGG_DEV_MAX_NUM &&
                old_path->target_idx > 0 && old_path->target_idx < URMA_UBAGG_DEV_MAX_NUM &&
                !is_in_failover_route(info, i, old_path)) {
                continue;
            }
            if (select_path_by_chip(bdp_comp, bdp_tjetty, info,
                                    i, &least_load_path[least_load_cnt], auto_skip_active) == URMA_SUCCESS) {
                least_load_cnt++;
            }
        }
    }
    return least_load_cnt;
}

static int schedule_send_balance(const bondp_comp_t *bdp_comp, const bondp_target_jetty_t *bdp_tjetty,
                                 uint32_t *send_idx, uint32_t *target_idx, const bondp_chip_id_info_t *info)
{
    uint32_t min_active_count = MIN(bdp_comp->active_count, bdp_tjetty->active_count);
    bondp_path_t least_load_path[URMA_UBAGG_MAX_CONNECTION] = {{0, 0}};
    uint32_t least_load_cnt = 0;
    uint32_t min[2] = {0};
    uint32_t max[2] = {0};

    if (min_active_count == 0) {
        URMA_LOG_ERR_RL("Invalid min_active_count.\n");
        return URMA_EINVAL;
    }

    /* Compute the AUTO_SKIP switch once per scheduling pass; it stays false
     * for JFS and RC Jetty so their path selection keeps legacy behavior. */
    bool auto_skip_active = bondp_jetty_auto_skip_active(bdp_comp);

    if (info != NULL) {
        bondp_path_t old_path = {BONDP_INVALID_IDX, BONDP_INVALID_IDX, 0};
        if (*send_idx < URMA_UBAGG_DEV_MAX_NUM && *target_idx < URMA_UBAGG_DEV_MAX_NUM) {
            old_path.local_idx = *send_idx;
            old_path.target_idx = *target_idx;
        }
        least_load_cnt = select_affinity_path(bdp_comp, bdp_tjetty, info,
                                              least_load_path, &old_path, auto_skip_active);
        if (least_load_cnt == 0 && !bdp_comp->bondp_ctx->enable_failover) {
            return URMA_FAIL;
        }
        filter_least_load_path(least_load_path, &least_load_cnt);
    }

    if (least_load_cnt == 0) {
        if (bdp_comp->bondp_ctx->bonding_level == BONDP_BONDING_LEVEL_IODIE) {
            min[0] = min[1] = 0;
            max[0] = max[1] = IODIE_NUM;
        } else if (bdp_comp->bondp_ctx->bonding_level == BONDP_BONDING_LEVEL_PORT) {
            min[0] = min[1] = IODIE_NUM;
            max[0] = max[1] = URMA_UBAGG_DEV_MAX_NUM;
        } else {
            URMA_LOG_ERR_RL("Unsupported bonding level=%d.\n", bdp_comp->bondp_ctx->bonding_level);
            return URMA_EINVAL;
        }
        select_least_load_path(bdp_comp, bdp_tjetty, min, max, least_load_path,
                               &least_load_cnt, auto_skip_active);
    }

    if (least_load_cnt == 0) {
        return URMA_FAIL;
    }

    uint32_t selected_pos = select_random_path(least_load_cnt);
    *send_idx = least_load_path[selected_pos].local_idx;
    *target_idx = least_load_path[selected_pos].target_idx;
    return 0;
}

static int schedule_recv_standalone(const bondp_comp_t *bdp_comp, uint32_t *recv_idx)
{
    if (bdp_comp->comp_type != BONDP_COMP_JETTY || bdp_comp->v_jetty.remote_jetty == NULL) {
        *recv_idx = bdp_comp->active_indices[0];
        return 0;
    }

    const bondp_target_jetty_t *bdp_tjetty =
        CONTAINER_OF_FIELD(bdp_comp->v_jetty.remote_jetty, bondp_target_jetty_t, v_tjetty);

    for (uint32_t i = 0; i < bdp_comp->active_count; i++) {
        uint32_t loc_idx = bdp_comp->active_indices[i];
        if (!atomic_load(&bdp_comp->valid[loc_idx])) {
            continue;
        }
        for (uint32_t j = 0; j < bdp_tjetty->p_tjetty_count; j++) {
            if (bdp_tjetty->p_tjettys[j].local_indice != loc_idx) {
                continue;
            }
            if (!bondp_p_tjetty_available(&bdp_tjetty->p_tjettys[j])) {
                continue;
            }
            *recv_idx = loc_idx;
            return 0;
        }
    }
    return -1;
}

static int schedule_recv_balance(const bondp_comp_t *bdp_comp, uint32_t *recv_idx)
{
    uint32_t least_load_idx = BONDP_INVALID_IDX;
    uint32_t least_load = UINT32_MAX;

    for (uint32_t i = 0; i < bdp_comp->active_count; i++) {
        uint32_t active_idx = bdp_comp->active_indices[i];
        /* Cold/hot standby: only HOT pjettys physically exist, never steer a
         * receive WR onto a COLD/FAULTY index (its p_jetty is absent). */
        if (bdp_comp->comp_type == BONDP_COMP_JETTY && bondp_coldhot_active(bdp_comp) &&
            atomic_load(&bdp_comp->pjetty_state[active_idx]) != BONDP_PJETTY_HOT) {
            continue;
        }
        uint32_t rqe_cnt = bdp_comp->rqe_cnt[active_idx];
        if (rqe_cnt < least_load) {
            least_load = rqe_cnt;
            least_load_idx = active_idx;
        }
    }

    if (least_load_idx >= URMA_UBAGG_DEV_MAX_NUM) {
        return -1;
    }

    *recv_idx = least_load_idx;
    return 0;
}

/*
 * The enabled port set of a component and the imported path table of a target jetty are both
 * filled once, when the component/target jetty is created: failover and failback only flip the
 * per-port and per-path validity flags, they never add or remove coordinates. A pinned remote
 * port that no imported path of this component names can therefore never become reachable,
 * while a path that exists but is currently invalid may recover.
 */
static bool local_port_enabled(const bondp_comp_t *bdp_comp, uint32_t local_idx)
{
    for (uint32_t i = 0; i < bdp_comp->enabled_count; i++) {
        if (bdp_comp->enabled_indices[i] == local_idx) {
            return true;
        }
    }
    return false;
}

static bool fixed_edge_exists(const bondp_comp_t *bdp_comp, const bondp_target_jetty_t *bdp_tjetty,
                              uint32_t fixed_target_idx)
{
    for (uint32_t i = 0; i < bdp_tjetty->p_tjetty_count; i++) {
        const bondp_p_target_jetty_t *path = &bdp_tjetty->p_tjettys[i];
        if (path->remote_indice != fixed_target_idx) {
            continue;
        }
        /* The path table covers every connected pair of the context; only the ports this
         * component was created on can actually carry its WRs. */
        if (local_port_enabled(bdp_comp, path->local_indice)) {
            return true;
        }
    }
    return false;
}

int schedule_send(urma_target_jetty_t *tjetty, bondp_comp_t *bdp_comp, uint32_t *send_idx, uint32_t *target_idx,
                  bondp_chip_id_info_t *info)
{
    bondp_target_jetty_t *bdp_tjetty = CONTAINER_OF_FIELD(tjetty, bondp_target_jetty_t, v_tjetty);
    if (bdp_tjetty == NULL) {
        URMA_LOG_ERR_RL("Invalid wr->tjetty: NULL\n");
        return URMA_EINVAL;
    }

    if (bdp_comp->active_count == 0) {
        URMA_LOG_ERR_RL("No active port\n");
        return -1;
    }
    if (bdp_tjetty->active_count == 0) {
        /* The target jetty was imported without a single usable port: no failover can fix it. */
        URMA_LOG_ERR_RL("Target jetty has no active port\n");
        return URMA_EINVAL;
    }

    switch (bdp_comp->bondp_ctx->bonding_mode) {
        case BONDP_BONDING_MODE_STANDALONE:
            return schedule_send_standalone(bdp_comp, bdp_tjetty, send_idx, target_idx);
        case BONDP_BONDING_MODE_ACTIVE_BACKUP:
            return schedule_send_active_backup(bdp_comp, bdp_tjetty, send_idx, target_idx);
        case BONDP_BONDING_MODE_BALANCE:
            return schedule_send_balance(bdp_comp, bdp_tjetty, send_idx, target_idx, info);
        default:
            URMA_LOG_ERR_RL("Unsupported bonding mode=%d.\n", bdp_comp->bondp_ctx->bonding_mode);
            return URMA_EINVAL;
    }
}

int schedule_send_fixed(urma_target_jetty_t *tjetty, bondp_comp_t *bdp_comp,
                        uint32_t fixed_target_idx, uint32_t *send_idx)
{
    if (fixed_target_idx >= URMA_UBAGG_DEV_MAX_NUM) {
        return URMA_EINVAL;
    }

    bondp_target_jetty_t *bdp_tjetty = CONTAINER_OF_FIELD(tjetty, bondp_target_jetty_t, v_tjetty);
    if (bdp_tjetty == NULL) {
        return -1;
    }

    for (uint32_t i = 0; i < bdp_comp->active_count; i++) {
        uint32_t loc_idx = bdp_comp->active_indices[i];
        for (uint32_t j = 0; j < bdp_tjetty->p_tjetty_count; j++) {
            const bondp_p_target_jetty_t *path = &bdp_tjetty->p_tjettys[j];
            if (path->local_indice != loc_idx) {
                continue;
            }
            uint32_t tar_idx = path->remote_indice;
            if (path->p_tjetty == NULL || tar_idx != fixed_target_idx) {
                /* Keep scanning: this egress may hold other paths, and the
                 * fixed target may be reachable from a later local egress. */
                continue;
            }
            if (!atomic_load(&path->valid) || !atomic_load(&bdp_comp->valid[loc_idx])) {
                continue;
            }
            if (bdp_comp->comp_type == BONDP_COMP_JETTY && bdp_comp->p_jetty[loc_idx] == NULL) {
                continue;
            }
            /* Same as the normal schedule: a RC pjetty is bound to exactly one
             * remote p_tjetty, so only a path whose physical target matches
             * that binding may use this egress. */
            if (get_comp_urma_trans_mode(bdp_comp) == URMA_TM_RC &&
                bdp_comp->comp_type == BONDP_COMP_JETTY &&
                bdp_comp->p_jetty[loc_idx]->remote_jetty != path->p_tjetty) {
                continue;
            }
            *send_idx = loc_idx;
            return 0;
        }
    }
    /* Nothing could serve the pinned target: report a permanent mismatch only when the port is
     * not part of this connection at all, and keep the retryable error when every candidate path
     * merely happens to be down right now. */
    return fixed_edge_exists(bdp_comp, bdp_tjetty, fixed_target_idx) ? -1 : URMA_EINVAL;
}

int schedule_recv(bondp_comp_t *bdp_comp, uint32_t *recv_idx)
{
    if (bdp_comp->active_count == 0) {
        URMA_LOG_ERR_RL("No active port\n");
        return -1;
    }

    switch (bdp_comp->bondp_ctx->bonding_mode) {
        case BONDP_BONDING_MODE_STANDALONE:
            return schedule_recv_standalone(bdp_comp, recv_idx);
        case BONDP_BONDING_MODE_ACTIVE_BACKUP:
        case BONDP_BONDING_MODE_BALANCE:
            return schedule_recv_balance(bdp_comp, recv_idx);
        default:
            return -1;
    }
}

int schedule_recv_n(bondp_comp_t *bdp_comp, uint32_t wr_num, uint32_t recv_wr_cnt[URMA_UBAGG_DEV_MAX_NUM])
{
    uint32_t current_load[URMA_UBAGG_DEV_MAX_NUM] = {0};

    if (recv_wr_cnt == NULL) {
        URMA_LOG_ERR_RL("Invalid recv_wr_cnt: NULL\n");
        return URMA_EINVAL;
    }

    if (bdp_comp->active_count == 0) {
        URMA_LOG_ERR_RL("No active port\n");
        return -1;
    }
    uint32_t *rqe_cnt;
    if (bdp_comp->comp_type == BONDP_COMP_JETTY && bdp_comp->v_jetty.jetty_cfg.shared.jfr != NULL) {
        bondp_comp_t *jfr = CONTAINER_OF_FIELD(bdp_comp->v_jetty.jetty_cfg.shared.jfr, bondp_comp_t, v_jfr);
        rqe_cnt = jfr->rqe_cnt;
    } else {
        rqe_cnt = bdp_comp->rqe_cnt;
    }

    (void)memset(recv_wr_cnt, 0, sizeof(uint32_t) * URMA_UBAGG_DEV_MAX_NUM);
    if (wr_num == 0) {
        return 0;
    }

    for (uint32_t i = 0; i < bdp_comp->active_count; i++) {
        uint32_t active_idx = bdp_comp->active_indices[i];
        current_load[active_idx] = rqe_cnt[active_idx];
    }

    for (uint32_t wr_idx = 0; wr_idx < wr_num; wr_idx++) {
        uint32_t least_load_idx = BONDP_INVALID_IDX;
        uint32_t least_load = UINT32_MAX;

        for (uint32_t i = 0; i < bdp_comp->active_count; i++) {
            uint32_t active_idx = bdp_comp->active_indices[i];
            if (bdp_comp->comp_type == BONDP_COMP_JETTY && bondp_coldhot_active(bdp_comp) &&
                atomic_load(&bdp_comp->pjetty_state[active_idx]) != BONDP_PJETTY_HOT) {
                continue;
            }
            if (current_load[active_idx] < least_load) {
                least_load = current_load[active_idx];
                least_load_idx = active_idx;
            }
        }

        if (least_load_idx >= URMA_UBAGG_DEV_MAX_NUM) {
            return -1;
        }

        recv_wr_cnt[least_load_idx]++;
        current_load[least_load_idx]++;
    }

    return 0;
}
