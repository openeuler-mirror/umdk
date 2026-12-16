/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 * Description: Bond provider health check v2 implementation (per-context)
 *   - Node-granularity health probing (one-to-many / many-to-one)
 *   - Out-of-band jetty per path, isolated from user datapath
 *   - Driven by bondp_worker (epoll + timewheel)
 */

#include <errno.h>
#include <malloc.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ub_list.h"
#include "urma_api.h"
#include "urma_log.h"

#include "bondp_context_table.h"
#include "bondp_cp_coldhot.h"
#include "bondp_cp_tjetty.h"
#include "bondp_topo_info.h"
#include "bondp_types.h"
#include "bondp_worker.h"
#include "ubagg_ioctl.h"

#include "bondp_dp_health.h"

#define HC_CQE_BATCH             (8)
#define HC_PROBE_BUF_LEN         (1)
#define HC_PROBE_QUEUE_DEPTH     (1024)
#define HC_PATH_INIT_CAP         (8)
/* Dump the status of all CRs received in a probe round every N rounds. If the
 * trigger round polls no CR, the print defers to the next round that does. */
#define HC_STATUS_PRINT_INTERVAL (2000)
/* ummu_grant requires page-aligned VA and a length multiple of the page size.
 * The probe payload is only HC_PROBE_BUF_LEN bytes, but the registered segment
 * must cover a full page; the data path keeps its 1-byte sge length. */
#define HC_PROBE_SEG_LEN         (getpagesize())

typedef struct bondp_hc_ctx bondp_hc_ctx_t;

typedef struct bondp_probe_res {
    int local_idx;
    void *buf;
    urma_jfc_t *jfc;
    urma_jfr_t *jfr;
    urma_target_seg_t *seg;
    /* No lock needed for the jetty pointer: while the probe task is alive it
     * is only written by the single worker thread (rebuild). The start paths
     * (hc_create_probe_jettys / hc_destroy_probe_jettys) and uninit
     * (hc_destroy_probe_resource) are serialized against the worker by
     * ctx->mutex plus bondp_worker_cancel's wait-for-task-completion
     * semantics, and against each other by ctx->mutex. */
    urma_jetty_t *jetty;
    /* Number of probe WRs posted but not yet completed. Only touched on the
     * single worker thread, so a plain counter is safe. Used to stop posting
     * when the probe SQ nears capacity, otherwise urma_post_jetty_send_wr
     * returns ENOMEM and the SQ wedges. */
    uint32_t inflight;
} bondp_probe_res_t;

typedef struct bondp_hc_path {
    struct bondp_target_jetty *tjetty;
    urma_target_seg_t *tseg;
#ifndef __cplusplus
    atomic_bool valid;
#else
    std::atomic_bool valid;
#endif
    uint8_t local_idx;
    uint8_t target_idx;
    uint8_t no_cqe_round;
    bool probe_checked;
    uint64_t probe_seq; /* Low 32 bits identify the outstanding WR in user_ctx. */
} bondp_hc_path_t;

typedef struct bondp_hc_node {
    uint32_t node_idx;
    /* Protected by node_map_lock; a slot's key is never reused. */
    bool key_valid;
    uint32_t super_node_id;
    uint32_t node_id;
    uint16_t path_cnt;
    uint16_t path_cap;
    pthread_rwlock_t lock;
    struct ub_list tjetty_list;
    bondp_hc_path_t *paths;
} bondp_hc_node_t;

/* Per-context health-check context */
struct bondp_hc_ctx {
    bondp_hc_cfg_t cfg;
    uint8_t priority;
    bondp_probe_res_t probes[URMA_UBAGG_DEV_MAX_NUM];
    atomic_uint_fast64_t probe_task_id;
    atomic_bool started;    /* Probe jettys and task are started lazily by bondp_hc_start */
    atomic_bool stopping;   /* Set by uninit to stop the probe task from rescheduling */
    uint32_t probe_cur_idx; /* Current polling position for batched node probing */
    uint32_t probe_round;   /* Probe round counter, only touched by the worker thread */
    /* Sticky CR-status print flag, set every HC_STATUS_PRINT_INTERVAL rounds, cleared
     * only after hc_print_cr_status has actually printed at least one CR. */
    bool probe_print_pending;
    pthread_mutex_t node_map_lock;
    /* Fixed initialized slot capacity, independent of kernel node IDs. */
    uint32_t node_num;
    bondp_hc_node_t nodes[MAX_NODE_NUM];
};

/* [63:32] probe id, [31:16] node slot, [15:0] target index. */
static inline uint64_t hc_encode_user_ctx(uint32_t node_idx, uint32_t target_idx, uint32_t probe_id)
{
    return ((uint64_t)probe_id << 32) | (node_idx << 16) | target_idx;
}

static inline void hc_decode_user_ctx(uint64_t user_ctx, uint32_t *node_idx, uint32_t *target_idx)
{
    *node_idx = (uint16_t)(user_ctx >> 16);
    *target_idx = (uint16_t)user_ctx;
}

static bondp_hc_path_t *hc_find_path(bondp_hc_node_t *node, uint32_t local_idx, uint32_t target_idx)
{
    for (uint32_t i = 0; i < node->path_cnt; ++i) {
        if (node->paths[i].local_idx == (uint8_t)local_idx &&
            node->paths[i].target_idx == (uint8_t)target_idx) {
            return &node->paths[i];
        }
    }
    return NULL;
}

static bondp_hc_path_t *hc_append_path(bondp_hc_node_t *node, uint8_t local_idx, uint8_t target_idx)
{
    if (node->path_cnt >= node->path_cap) {
        uint16_t new_cap = (node->path_cap == 0) ? HC_PATH_INIT_CAP
                                                 : (uint16_t)(node->path_cap * 2);
        new_cap = MIN(new_cap, URMA_UBAGG_MAX_CONNECTION);
        if (node->path_cnt >= new_cap) {
            return NULL;
        }
        bondp_hc_path_t *paths = (bondp_hc_path_t *)calloc(new_cap, sizeof(*paths));
        if (paths == NULL) {
            return NULL;
        }
        if (node->paths != NULL) {
            (void)memcpy(paths, node->paths, (size_t)node->path_cnt * sizeof(*paths));
            free(node->paths);
        }
        node->paths = paths;
        node->path_cap = new_cap;
    }

    bondp_hc_path_t *path = &node->paths[node->path_cnt++];
    path->tjetty = NULL;
    path->tseg = NULL;
    atomic_store(&path->valid, true);
    path->local_idx = local_idx;
    path->target_idx = target_idx;
    path->no_cqe_round = 0;
    path->probe_checked = false;
    return path;
}

static urma_jetty_t *hc_create_probe_jetty(urma_context_t *p_ctx, urma_jfc_t *jfc,
                                           urma_jfr_t *jfr, int local_idx, uint8_t priority)
{
    urma_jetty_cfg_t p_cfg = {
        .flag = {.bs = {.share_jfr = URMA_SHARE_JFR}},
        .jfs_cfg = {
            .depth = HC_PROBE_QUEUE_DEPTH,
            .trans_mode = URMA_TM_RM,
            .priority = priority,
            .max_sge = 1,
            .rnr_retry = URMA_TYPICAL_RNR_RETRY,
            .err_timeout = 0,
            .jfc = jfc,
        },
        .shared.jfr = jfr,
        .shared.jfc = NULL,
        .jetty_grp = NULL,
    };
    urma_jetty_t *jetty = urma_create_jetty(p_ctx, &p_cfg);
    if (jetty == NULL) {
        URMA_LOG_ERR_RL("Failed to create health probe jetty, local_idx=%d.\n", local_idx);
    }
    return jetty;
}

static void hc_rebuild_probe_jetty(bondp_hc_ctx_t *hc_ctx, bondp_probe_res_t *res)
{
    int local_idx = res->local_idx;
    if (res->jfc == NULL || res->jfc->urma_ctx == NULL || res->jfr == NULL) {
        URMA_LOG_ERR_RL("Invalid health probe resource for jetty rebuild, local_idx=%d.\n", local_idx);
        return;
    }
    if (res->jetty == NULL) {
        return;
    }

    urma_context_t *p_ctx = res->jfc->urma_ctx;
    urma_jetty_attr_t attr = {
        .mask = JETTY_STATE,
        .state = URMA_JETTY_STATE_ERROR,
    };

    urma_status_t ret = urma_modify_jetty(res->jetty, &attr);
    if (ret != URMA_SUCCESS) {
        URMA_LOG_WARN_RL("Failed to modify health probe jetty to error, local_idx=%d, ret=%d.\n",
                         local_idx, ret);
    }
    ret = urma_delete_jetty(res->jetty);
    if (ret != URMA_SUCCESS) {
        URMA_LOG_ERR_RL("Failed to delete old health probe jetty, local_idx=%d, ret=%d.\n",
                        local_idx, ret);
        return;
    }
    res->jetty = NULL;
    res->inflight = 0; /* The old SQ is gone; its outstanding WRs are flushed. */

    for (uint32_t i = 0; i < hc_ctx->node_num; ++i) {
        bondp_hc_node_t *node = &hc_ctx->nodes[i];

        pthread_rwlock_wrlock(&node->lock);
        for (uint32_t p = 0; p < node->path_cnt; ++p) {
            if (node->paths[p].local_idx == (uint8_t)local_idx) {
                node->paths[p].no_cqe_round = 0;
            }
        }
        pthread_rwlock_unlock(&node->lock);
    }

    /* Don't recreate if uninit raced in; destroy thread will see NULL and skip. */
    if (atomic_load(&hc_ctx->stopping)) {
        return;
    }
    /* res->jetty is NULL here and rebuild runs only on the worker thread, so
     * no other writer can race: uninit cancels (waits for) this task before
     * destroying, and the start paths are serialized by ctx->mutex. */
    res->jetty = hc_create_probe_jetty(p_ctx, res->jfc, res->jfr, local_idx, hc_ctx->priority);
    if (res->jetty == NULL) {
        URMA_LOG_ERR_RL("Failed to rebuild health probe jetty, local_idx=%d.\n", local_idx);
    }
}

/* Caller holds node->lock to keep targets alive during the scan. */
static uint32_t hc_set_tjetty_list_target_valid(bondp_context_t *bdp_ctx, bondp_hc_node_t *node,
                                                uint32_t local_idx, uint32_t target_idx, uint64_t probe_seq)
{
    bondp_target_jetty_t *bdp_tjetty = NULL;
    uint32_t recovered_cnt = 0;

    UB_LIST_FOR_EACH (bdp_tjetty, hc_entry, &node->tjetty_list) {
        bondp_p_target_jetty_t *p_tjetty = bondp_find_p_tjetty(bdp_tjetty, local_idx, target_idx);
        if (p_tjetty == NULL || atomic_load(&p_tjetty->valid)) {
            continue;
        }

        /* A port fault can invalidate the probe between two target updates. */
        pthread_spin_lock(&bdp_ctx->hc_state_lock);
        if (probe_seq < bdp_ctx->port_fault_seq[local_idx]) {
            pthread_spin_unlock(&bdp_ctx->hc_state_lock);
            break;
        }
        bool expected = false;
        if (atomic_compare_exchange_strong(&p_tjetty->valid, &expected, true)) {
            recovered_cnt++;
        }
        pthread_spin_unlock(&bdp_ctx->hc_state_lock);
    }
    return recovered_cnt;
}

static void hc_set_local_idx_jettys_hc_valid(bondp_context_t *bdp_ctx, uint32_t local_idx, uint64_t probe_seq)
{
    if (bdp_ctx == NULL || local_idx >= URMA_UBAGG_DEV_MAX_NUM) {
        return;
    }

    uint32_t ready_cnt = 0;
    bondp_comp_t *comp = NULL;

    /* Enumerate the vjetty registry, not the pjetty-id table: a vjetty whose
     * pjettys are all cold/faulty still needs to be told to create one. */
    pthread_rwlock_rdlock(&bdp_ctx->vjetty_list_lock);
    UB_LIST_FOR_EACH (comp, vjetty_node, &bdp_ctx->vjetty_list) {
        bool coldhot = bondp_coldhot_active(comp);
        if (!coldhot && comp->p_jetty[local_idx] == NULL) {
            continue;
        }
        pthread_spin_lock(&bdp_ctx->hc_state_lock);
        if (probe_seq < bdp_ctx->port_fault_seq[local_idx]) {
            pthread_spin_unlock(&bdp_ctx->hc_state_lock);
            break;
        }
        atomic_store(&bdp_ctx->port_status_bad[local_idx], false);
        /* A probe on another path must not revive a more recent jetty fault. */
        if (probe_seq < comp->fault_seq[local_idx]) {
            pthread_spin_unlock(&bdp_ctx->hc_state_lock);
            continue;
        }
        comp->recovery_seq[local_idx] = probe_seq;
        if (coldhot) {
            /* Cold/hot standby owns the pjetty lifecycle: a recovery only
             * arms a failback request for the manager thread, which promotes
             * the COLD pjetty and swaps out the lowest-priority HOT one. */
            pthread_spin_unlock(&bdp_ctx->hc_state_lock);
            /* Only a pjetty that was removed on fault is a failback candidate.
             * A never-created or demoted COLD pjetty is not probed-for-recovery:
             * it is promoted on demand by the manager. */
            if (atomic_load(&comp->pjetty_state[local_idx]) == BONDP_PJETTY_FAULTY) {
                (void)bondp_coldhot_post_failback(bdp_ctx, comp->v_jetty.jetty_id.id, local_idx);
            }
            continue;
        }
        if (atomic_exchange(&comp->rebuild_done[local_idx], false)) {
            atomic_store(&comp->hc_valid[local_idx], true);
            ready_cnt++;
        }
        pthread_spin_unlock(&bdp_ctx->hc_state_lock);
    }
    pthread_rwlock_unlock(&bdp_ctx->vjetty_list_lock);

    if (ready_cnt != 0) {
        URMA_LOG_WARN("Path ready: local jettys ready for failback, "
                      "local_idx=%u, cnt=%u\n",
                      local_idx, ready_cnt);
    }
}

/*
 * Whether every imported tjetty is registered for health checking. Bond peers
 * share the same topology, so a registered tjetty covers all of its local
 * ports and comparing tjetty counts equals per-port coverage. Counting also
 * stays correct when one local vjetty imports several tjettys. Called under
 * ctx->mutex.
 */
bool bondp_hc_tjettys_all_registered(const struct bondp_context *bdp_ctx)
{
    bondp_hc_ctx_t *hc_ctx = atomic_load(&bdp_ctx->hc_ctx);
    if (hc_ctx == NULL) {
        return false;
    }

    uint32_t registered_cnt = 0;
    for (uint32_t i = 0; i < hc_ctx->node_num; ++i) {
        bondp_hc_node_t *node = &hc_ctx->nodes[i];
        (void)pthread_rwlock_rdlock(&node->lock);
        bondp_target_jetty_t *tjetty = NULL;
        UB_LIST_FOR_EACH (tjetty, hc_entry, &node->tjetty_list) {
            registered_cnt++;
        }
        (void)pthread_rwlock_unlock(&node->lock);
    }

    uint32_t imported_cnt = atomic_load(&bdp_ctx->imported_tjetty_cnt);
    if (imported_cnt != registered_cnt) {
        URMA_LOG_ERR("AUTO_SKIP enable rejected: imported tjetty cnt=%u, health check "
                     "registered tjetty cnt=%u.\n",
                     imported_cnt, registered_cnt);
        return false;
    }
    return true;
}

static bool hc_switch_probe_target(bondp_hc_node_t *node, bondp_hc_path_t *path,
                                   bondp_context_t *bdp_ctx);

/* Notify the cold/hot manager that every HOT pjetty reaching this local port
 * is faulty; the manager owns the demote/promote. A duplicate after safe
 * retirement acknowledges late-parked WRs, while an unsafe retirement keeps its
 * barrier until error completion. */
static void hc_post_fault_local_idx(bondp_context_t *bdp_ctx, uint32_t local_idx)
{
    bondp_comp_t *comp = NULL;

    if (bdp_ctx == NULL || local_idx >= URMA_UBAGG_DEV_MAX_NUM)
        return;

    pthread_rwlock_rdlock(&bdp_ctx->vjetty_list_lock);
    UB_LIST_FOR_EACH (comp, vjetty_node, &bdp_ctx->vjetty_list) {
        if (!bondp_coldhot_active(comp))
            continue;
        if (atomic_load(&comp->pjetty_state[local_idx]) != BONDP_PJETTY_HOT)
            continue;
        struct bondp_coldhot_event *fault_event = bondp_coldhot_alloc_fault_event(
            bdp_ctx, comp->v_jetty.jetty_id.id, local_idx);
        if (fault_event == NULL) {
            URMA_LOG_ERR("Failed to allocate cold/hot FAULT, vjetty_id=%u, pjetty_idx=%u\n",
                         comp->v_jetty.jetty_id.id, local_idx);
            continue;
        }
        pthread_spin_lock(&comp->send_lock);
        bondp_coldhot_mark_fault_retire(comp, local_idx);
        pthread_spin_unlock(&comp->send_lock);
        if (bondp_coldhot_submit_event(fault_event) != 0) {
            URMA_LOG_ERR("Failed to queue cold/hot FAULT, vjetty_id=%u, pjetty_idx=%u\n",
                         comp->v_jetty.jetty_id.id, local_idx);
        }
    }
    pthread_rwlock_unlock(&bdp_ctx->vjetty_list_lock);
}

static void hc_process_probe_cr(bondp_hc_ctx_t *hc_ctx, int local_idx, const urma_cr_t *cr)
{
    uint32_t node_idx;
    uint32_t target_idx;

    hc_decode_user_ctx(cr->user_ctx, &node_idx, &target_idx);

    if (node_idx >= hc_ctx->node_num) {
        return;
    }
    bondp_hc_node_t *node = &hc_ctx->nodes[node_idx];

    if (target_idx >= URMA_UBAGG_DEV_MAX_NUM) {
        return;
    }
    bool ok = (cr->status == URMA_CR_SUCCESS);

    /* A replaced target may already have a different probe in flight. */
    pthread_rwlock_wrlock(&node->lock);
    bondp_hc_path_t *path = hc_find_path(node, (uint32_t)local_idx, target_idx);
    if (path == NULL || path->no_cqe_round == 0 || (uint32_t)path->probe_seq != (uint32_t)(cr->user_ctx >> 32)) {
        pthread_rwlock_unlock(&node->lock);
        return;
    }
    bondp_target_jetty_t *bdp_tjetty = path->tjetty;
    if (cr->status == URMA_CR_REM_ACCESS_ABORT_ERR) { /* status 8 */
        if (bdp_tjetty != NULL) {
            bondp_context_t *bdp_ctx = CONTAINER_OF_FIELD(bdp_tjetty->v_tjetty.urma_ctx, bondp_context_t, v_ctx);
            (void)hc_switch_probe_target(node, path, bdp_ctx);
        }
        path->no_cqe_round = 0;
        path->probe_checked = false;
        /* This target's access error says nothing about path health. Retry
         * with the next target without counting this as a checked result. */
        pthread_rwlock_unlock(&node->lock);
        return;
    }
    path->no_cqe_round = 0;
    if (bdp_tjetty == NULL) {
        pthread_rwlock_unlock(&node->lock);
        return;
    }
    bondp_context_t *bdp_ctx = CONTAINER_OF_FIELD(bdp_tjetty->v_tjetty.urma_ctx, bondp_context_t, v_ctx);
    uint64_t probe_seq = path->probe_seq;
    pthread_spin_lock(&bdp_ctx->hc_state_lock);
    if (ok && probe_seq < bdp_ctx->port_fault_seq[local_idx]) {
        /* Retire the old WR, but leave the path eligible for a fresh probe. */
        path->probe_checked = false;
        pthread_spin_unlock(&bdp_ctx->hc_state_lock);
        pthread_rwlock_unlock(&node->lock);
        return;
    }
    atomic_store(&path->valid, ok);
    path->probe_checked = true;
    pthread_spin_unlock(&bdp_ctx->hc_state_lock);

    uint32_t recovered_cnt = 0;
    if (ok) {
        recovered_cnt = hc_set_tjetty_list_target_valid(bdp_ctx, node, (uint32_t)local_idx, target_idx, probe_seq);
    }
    pthread_rwlock_unlock(&node->lock);

    if (recovered_cnt != 0) {
        URMA_LOG_WARN("Path restored: target jettys recovered, node_idx=%u, "
                      "path=[%u, %u], cnt=%u\n",
                      node_idx, (uint32_t)local_idx, target_idx, recovered_cnt);
    }
    if (ok) {
        hc_set_local_idx_jettys_hc_valid(bdp_ctx, (uint32_t)local_idx, probe_seq);
    } else if (cr->status == URMA_CR_LOC_ACCESS_ERR) {
        bondp_set_port_status_bad(bdp_ctx, (uint32_t)local_idx);
        hc_post_fault_local_idx(bdp_ctx, (uint32_t)local_idx);
    }
}

static void hc_print_cr_status(bondp_hc_ctx_t *hc_ctx, int local_idx, const urma_cr_t *cr)
{
    uint32_t node_idx;
    uint32_t target_idx;

    hc_decode_user_ctx(cr->user_ctx, &node_idx, &target_idx);
    URMA_LOG_DEBUG_RL("Health probe cr status: round=%u, node_idx=%u, path=[%u, %u], cr_status=%d.\n",
                      hc_ctx->probe_round, node_idx, (uint32_t)local_idx, target_idx,
                      (int)cr->status);
    /* Clear only after a print, so a CR-less trigger round does not consume it. */
    hc_ctx->probe_print_pending = false;
}

static void hc_poll_probe_cq(bondp_hc_ctx_t *hc_ctx, int local_idx, bool print_status)
{
    if (hc_ctx == NULL || local_idx < 0 || local_idx >= URMA_UBAGG_DEV_MAX_NUM) {
        return;
    }
    bondp_probe_res_t *res = &hc_ctx->probes[local_idx];
    if (res->jfc == NULL) {
        return;
    }

    bool has_timeout_cqe = false;
    urma_cr_t cr[HC_CQE_BATCH];
    while (true) {
        int n = urma_poll_jfc(res->jfc, HC_CQE_BATCH, cr);
        if (n <= 0) {
            break;
        }
        for (int i = 0; i < n; i++) {
            if (print_status) {
                hc_print_cr_status(hc_ctx, local_idx, &cr[i]);
            }
            if (!has_timeout_cqe) {
                hc_process_probe_cr(hc_ctx, local_idx, &cr[i]);
            }
            if (cr[i].status == URMA_CR_ACK_TIMEOUT_ERR) { /* status 9 */
                has_timeout_cqe = true;
            }
        }
        if ((uint32_t)n > res->inflight) {
            URMA_LOG_WARN_RL("Health probe inflight underflow, local_idx=%d, inflight=%u, poll_cnt=%d.\n",
                             local_idx, res->inflight, n);
            res->inflight = 0;
        } else {
            res->inflight -= (uint32_t)n;
        }
    }
    if (has_timeout_cqe) {
        hc_rebuild_probe_jetty(hc_ctx, res);
    }
}

static void hc_probe_link(bondp_hc_ctx_t *hc_ctx, bondp_hc_node_t *node, bondp_hc_path_t *path)
{
    if (hc_ctx == NULL || node == NULL || path == NULL) {
        return;
    }
    uint32_t local_idx = path->local_idx;
    uint32_t target_idx = path->target_idx;

    bondp_probe_res_t *res = &hc_ctx->probes[local_idx];
    if (res->jetty == NULL || res->seg == NULL || res->buf == NULL) {
        return;
    }

    if (res->inflight >= HC_PROBE_QUEUE_DEPTH) {
        return;
    }
    if (path->no_cqe_round != 0) {
        if (path->no_cqe_round != UINT8_MAX) {
            path->no_cqe_round++;
        }
        return;
    }

    bondp_target_jetty_t *bdp_tjetty = path->tjetty;
    if (bdp_tjetty == NULL) {
        return;
    }

    bondp_p_target_jetty_t *p_tjetty = bondp_find_p_tjetty(bdp_tjetty, local_idx, target_idx);
    if (p_tjetty == NULL) {
        return;
    }

    urma_target_jetty_t *tjetty = p_tjetty->p_tjetty;
    urma_target_seg_t *tseg = path->tseg;
    if (tjetty == NULL || tseg == NULL) {
        return;
    }

    urma_sge_t src_sge = {
        .addr = (uint64_t)res->buf,
        .len = HC_PROBE_BUF_LEN,
        .tseg = res->seg,
        .user_tseg = NULL,
    };
    urma_sge_t dst_sge = {
        .addr = tseg->seg.ubva.va,
        .len = HC_PROBE_BUF_LEN,
        .tseg = tseg,
        .user_tseg = NULL,
    };

    bondp_context_t *bdp_ctx = CONTAINER_OF_FIELD(bdp_tjetty->v_tjetty.urma_ctx, bondp_context_t, v_ctx);
    pthread_spin_lock(&bdp_ctx->hc_state_lock);
    path->probe_seq = ++bdp_ctx->hc_seq;
    pthread_spin_unlock(&bdp_ctx->hc_state_lock);

    urma_jfs_wr_t wr = {
        .opcode = URMA_OPC_WRITE,
        .flag.bs.complete_enable = 1,
        .tjetty = tjetty,
        .user_ctx = hc_encode_user_ctx(node->node_idx, target_idx, (uint32_t)path->probe_seq),
        .rw = {
            .src = {.sge = &src_sge, .num_sge = 1},
            .dst = {.sge = &dst_sge, .num_sge = 1},
        },
        .next = NULL,
    };

    urma_jfs_wr_t *bad_wr = NULL;
    urma_status_t ret = urma_post_jetty_send_wr(res->jetty, &wr, &bad_wr);
    if (ret == URMA_SUCCESS) {
        res->inflight++;
        path->no_cqe_round = 1;
    } else {
        URMA_LOG_WARN_RL("Failed to send health probe, node_idx=%u, local_idx=%u, target_idx=%u, ret=%d.\n",
                         node->node_idx, local_idx, target_idx, ret);
        atomic_store(&path->valid, false);
    }
}

static bool hc_probe_node(bondp_hc_ctx_t *hc_ctx, bondp_hc_node_t *node)
{
    bool any_connected = false;
    bool all_checked = true;

    pthread_rwlock_rdlock(&node->lock);
    for (uint32_t p = 0; p < node->path_cnt; ++p) {
        bondp_hc_path_t *path = &node->paths[p];
        if (path->tjetty == NULL) {
            continue;
        }
        any_connected = true;
        if (path->probe_checked) {
            continue;
        }
        all_checked = false;
        hc_probe_link(hc_ctx, node, path);
    }

    if (any_connected && all_checked) {
        for (uint32_t p = 0; p < node->path_cnt; ++p) {
            node->paths[p].probe_checked = false;
        }
    }
    pthread_rwlock_unlock(&node->lock);

    return any_connected;
}

static void hc_probe_fn(bondp_worker_task_reason_t reason, void *arg)
{
    bondp_hc_ctx_t *hc_ctx = (bondp_hc_ctx_t *)arg;
    /* Cancelled (e.g. by bondp_hc_uninit) or already stopping: do not run
     * probes and, crucially, do not reschedule. Otherwise the next firing
     * accesses hc_ctx after it has been freed. */
    if (reason == BONDP_WORKER_TASK_CANCELED || hc_ctx == NULL ||
        atomic_load(&hc_ctx->stopping)) {
        return;
    }
    if (hc_ctx->node_num == 0) {
        return;
    }

    if ((hc_ctx->probe_round % HC_STATUS_PRINT_INTERVAL) == 0) {
        hc_ctx->probe_print_pending = true;
    }
    bool print_cr_status = hc_ctx->probe_print_pending;
    for (uint32_t i = 0; i < URMA_UBAGG_DEV_MAX_NUM; ++i) {
        if (hc_ctx->probes[i].jetty == NULL) {
            continue;
        }
        hc_poll_probe_cq(hc_ctx, (int)i, print_cr_status);
    }
    hc_ctx->probe_round++;

    uint32_t batch_cnt = MIN(hc_ctx->cfg.batch_node_num, hc_ctx->node_num);
    uint32_t node_idx = hc_ctx->probe_cur_idx % hc_ctx->node_num;
    uint32_t probe_cnt = 0;
    for (uint32_t scan_cnt = 0; scan_cnt < hc_ctx->node_num && probe_cnt < batch_cnt; ++scan_cnt) {
        bondp_hc_node_t *node = &hc_ctx->nodes[node_idx];
        if (hc_probe_node(hc_ctx, node)) {
            probe_cnt++;
        }
        node_idx = (node_idx + 1) % hc_ctx->node_num;
    }
    hc_ctx->probe_cur_idx = node_idx;

    /* Reschedule next global probe only if not being torn down. The
     * stopping flag is checked again to close the window between a concurrent
     * uninit and this reschedule. */
    if (atomic_load(&hc_ctx->stopping)) {
        return;
    }
    bondp_worker_task_id_t task_id = 0;
    int ret = bondp_worker_schedule(hc_ctx->cfg.probe_interval_ms,
                                    hc_probe_fn, hc_ctx, &task_id);
    if (ret == 0) {
        atomic_store(&hc_ctx->probe_task_id, task_id);
    } else {
        URMA_LOG_ERR_RL("Failed to reschedule health probe task, ret=%d.\n", ret);
    }
}

static int hc_init_node(bondp_hc_node_t *node, uint32_t node_idx)
{
    node->node_idx = node_idx;
    node->key_valid = false;
    ub_list_init(&node->tjetty_list);
    node->paths = NULL;
    node->path_cnt = 0;
    node->path_cap = 0;

    if (pthread_rwlock_init(&node->lock, NULL) != 0) {
        return -1;
    }
    return 0;
}

static void hc_destroy_node(bondp_hc_node_t *node)
{
    if (node == NULL) {
        return;
    }

    bondp_target_jetty_t *tjetty = NULL;
    bondp_target_jetty_t *next = NULL;
    UB_LIST_FOR_EACH_SAFE (tjetty, next, hc_entry, &node->tjetty_list) {
        ub_list_remove(&tjetty->hc_entry);
        tjetty->mask &= ~BONDP_TJETTY_FLAG_HC_REGISTERED;
        tjetty->hc_node_idx = 0;
    }

    for (uint32_t p = 0; p < node->path_cnt; ++p) {
        bondp_hc_path_t *path = &node->paths[p];
        if (path->tseg == NULL) {
            continue;
        }
        if (urma_unimport_seg(path->tseg) == URMA_SUCCESS) {
            path->tseg = NULL;
        } else {
            URMA_LOG_ERR("Failed to unimport health probe seg, local_idx=%u, target_idx=%u.\n",
                         path->local_idx, path->target_idx);
        }
    }
    free(node->paths);
    node->paths = NULL;
    node->path_cnt = 0;
    node->path_cap = 0;

    pthread_rwlock_destroy(&node->lock);
}

static void hc_destroy_nodes(bondp_hc_ctx_t *hc_ctx)
{
    if (hc_ctx == NULL || hc_ctx->node_num == 0) {
        return;
    }

    for (uint32_t i = 0; i < hc_ctx->node_num; ++i) {
        hc_destroy_node(&hc_ctx->nodes[i]);
    }
    hc_ctx->node_num = 0;
    pthread_mutex_destroy(&hc_ctx->node_map_lock);
}

static int hc_init_nodes(bondp_hc_ctx_t *hc_ctx)
{
    uint32_t init_node_num = 0;

    if (pthread_mutex_init(&hc_ctx->node_map_lock, NULL) != 0) {
        return -1;
    }

    for (uint32_t i = 0; i < MAX_NODE_NUM; ++i) {
        int ret = hc_init_node(&hc_ctx->nodes[i], i);
        if (ret != 0) {
            URMA_LOG_ERR("Failed to init health check node, node_idx=%u.\n", i);
            goto ERR_DESTROY_NODES;
        }
        init_node_num++;
    }

    hc_ctx->node_num = MAX_NODE_NUM;
    return 0;

ERR_DESTROY_NODES:
    for (uint32_t i = 0; i < init_node_num; ++i) {
        hc_destroy_node(&hc_ctx->nodes[i]);
    }
    hc_ctx->node_num = 0;
    pthread_mutex_destroy(&hc_ctx->node_map_lock);
    return -1;
}

static bondp_hc_node_t *hc_get_node(bondp_hc_ctx_t *hc_ctx, uint32_t super_node_id, uint32_t node_id)
{
    bondp_hc_node_t *node = NULL;
    bondp_hc_node_t *free_node = NULL;

    pthread_mutex_lock(&hc_ctx->node_map_lock);
    for (uint32_t i = 0; i < hc_ctx->node_num; ++i) {
        bondp_hc_node_t *entry = &hc_ctx->nodes[i];
        if (!entry->key_valid) {
            if (free_node == NULL) {
                free_node = entry;
            }
        } else if (entry->super_node_id == super_node_id && entry->node_id == node_id) {
            node = entry;
            break;
        }
    }
    if (node == NULL && free_node != NULL) {
        free_node->super_node_id = super_node_id;
        free_node->node_id = node_id;
        free_node->key_valid = true;
        node = free_node;
    }
    pthread_mutex_unlock(&hc_ctx->node_map_lock);
    return node;
}

static void hc_destroy_probe_resource(bondp_hc_ctx_t *hc_ctx, int local_idx)
{
    bondp_probe_res_t *res = &hc_ctx->probes[local_idx];

    if (res->jetty != NULL) {
        urma_delete_jetty(res->jetty);
        res->jetty = NULL;
    }
    if (res->jfr != NULL) {
        urma_delete_jfr(res->jfr);
        res->jfr = NULL;
    }
    if (res->seg != NULL) {
        urma_unregister_seg(res->seg);
        res->seg = NULL;
    }
    if (res->buf != NULL) {
        free(res->buf);
        res->buf = NULL;
    }
    if (res->jfc != NULL) {
        urma_delete_jfc(res->jfc);
        res->jfc = NULL;
    }
    *res = (bondp_probe_res_t){0};
}

static int hc_init_probe_resource(urma_context_t *p_ctx, bondp_probe_res_t *res)
{
    int local_idx = res->local_idx;
    urma_jfc_cfg_t jfc_cfg = {
        .depth = HC_PROBE_QUEUE_DEPTH,
    };
    urma_jfc_t *jfc = urma_create_jfc(p_ctx, &jfc_cfg);
    if (jfc == NULL) {
        URMA_LOG_ERR("Failed to create health probe jfc, local_idx=%d.\n", local_idx);
        return -1;
    }

    urma_jfr_cfg_t jfr_cfg = {
        .depth = 1,
        .trans_mode = URMA_TM_RM,
        .max_sge = 1,
        .jfc = jfc,
    };
    urma_jfr_t *jfr = urma_create_jfr(p_ctx, &jfr_cfg);
    if (jfr == NULL) {
        URMA_LOG_ERR("Failed to create health probe jfr, local_idx=%d.\n", local_idx);
        goto DELETE_JFC;
    }

    void *buf = memalign(getpagesize(), HC_PROBE_SEG_LEN);
    if (buf == NULL) {
        URMA_LOG_ERR("Failed to alloc health probe buf, local_idx=%d.\n", local_idx);
        goto DELETE_JFR;
    }

    urma_seg_cfg_t seg_cfg = {
        .va = (uint64_t)buf,
        .len = HC_PROBE_SEG_LEN,
        .flag = {
            .bs.token_policy = URMA_TOKEN_NONE,
            .bs.cacheable = URMA_NON_CACHEABLE,
            .bs.access = URMA_ACCESS_WRITE | URMA_ACCESS_READ,
        },
    };
    urma_target_seg_t *seg = urma_register_seg(p_ctx, &seg_cfg);
    if (seg == NULL) {
        URMA_LOG_ERR("Failed to register health probe seg, local_idx=%d.\n", local_idx);
        goto FREE_PROBE_BUF;
    }

    *res = (bondp_probe_res_t){
        .local_idx = local_idx,
        .buf = buf,
        .jfc = jfc,
        .jfr = jfr,
        .seg = seg,
        .jetty = NULL,
    };

    return 0;

FREE_PROBE_BUF:
    free(buf);
DELETE_JFR:
    urma_delete_jfr(jfr);
DELETE_JFC:
    urma_delete_jfc(jfc);
    return -1;
}

static void hc_init_cfg(bondp_hc_ctx_t *hc_ctx, const bondp_hc_cfg_t *cfg)
{
    hc_ctx->cfg.probe_interval_ms = BONDP_HC_DEFAULT_PROBE_INTERVAL_MS;
    hc_ctx->cfg.batch_node_num = BONDP_HC_DEFAULT_BATCH_NODE_NUM;

    if (cfg == NULL) {
        return;
    }

    if (cfg->probe_interval_ms != 0) {
        hc_ctx->cfg.probe_interval_ms = cfg->probe_interval_ms;
    }
    if (cfg->batch_node_num != 0) {
        hc_ctx->cfg.batch_node_num = cfg->batch_node_num;
    }
}

static void hc_destroy_probe_resources(bondp_hc_ctx_t *hc_ctx)
{
    for (uint32_t i = 0; i < URMA_UBAGG_DEV_MAX_NUM; ++i) {
        hc_destroy_probe_resource(hc_ctx, (int)i);
    }
}

static int hc_init_probe_resources(bondp_context_t *bdp_ctx, bondp_hc_ctx_t *hc_ctx, bool *has_probe_res)
{
    bool has_res = false;

    *has_probe_res = false;

    for (uint32_t i = 0; i < URMA_UBAGG_DEV_MAX_NUM; ++i) {
        urma_context_t *p_ctx = bdp_ctx->p_ctxs[i];
        if (p_ctx == NULL) {
            continue;
        }
        hc_ctx->probes[i].local_idx = i;
        int ret = hc_init_probe_resource(p_ctx, &hc_ctx->probes[i]);
        if (ret != 0) {
            URMA_LOG_ERR("Failed to create health probe resources, local_idx=%u.\n", i);
            goto ERR_DESTROY_PROBES;
        }
        has_res = true;
    }

    if (!has_res) {
        URMA_LOG_DEBUG("No health probe resource, skip probe task.\n");
        hc_destroy_probe_resources(hc_ctx);
        return 0;
    }

    *has_probe_res = true;
    return 0;

ERR_DESTROY_PROBES:
    hc_destroy_probe_resources(hc_ctx);
    return -1;
}

static void hc_destroy_probe_jettys(bondp_hc_ctx_t *hc_ctx)
{
    for (uint32_t i = 0; i < URMA_UBAGG_DEV_MAX_NUM; ++i) {
        bondp_probe_res_t *res = &hc_ctx->probes[i];
        if (res->jetty != NULL) {
            urma_delete_jetty(res->jetty);
            res->jetty = NULL;
        }
        res->inflight = 0;
    }
}

static int hc_create_probe_jettys(bondp_hc_ctx_t *hc_ctx)
{
    for (uint32_t i = 0; i < URMA_UBAGG_DEV_MAX_NUM; ++i) {
        bondp_probe_res_t *res = &hc_ctx->probes[i];
        if (res->jfc == NULL) {
            continue;
        }
        urma_context_t *p_ctx = res->jfc->urma_ctx;
        if (p_ctx == NULL || res->jfr == NULL) {
            URMA_LOG_ERR("Invalid health probe resource, local_idx=%u.\n", i);
            goto ERR_DESTROY_JETTYS;
        }
        res->jetty = hc_create_probe_jetty(p_ctx, res->jfc, res->jfr, res->local_idx, hc_ctx->priority);
        if (res->jetty == NULL) {
            goto ERR_DESTROY_JETTYS;
        }
    }
    return 0;

ERR_DESTROY_JETTYS:
    hc_destroy_probe_jettys(hc_ctx);
    return -1;
}

int bondp_hc_init(bondp_context_t *bdp_ctx, const bondp_hc_cfg_t *cfg)
{
    int ret;

    if (bdp_ctx == NULL) {
        return -EINVAL;
    }

    if (bdp_ctx->hc_ctx != NULL) {
        return 0;
    }

    bondp_hc_ctx_t *hc_ctx = (bondp_hc_ctx_t *)calloc(1, sizeof(bondp_hc_ctx_t));
    if (hc_ctx == NULL) {
        URMA_LOG_ERR("Failed to alloc health check context.\n");
        return -1;
    }

    hc_init_cfg(hc_ctx, cfg);

    ret = hc_init_nodes(hc_ctx);
    if (ret != 0) {
        goto ERR_FREE_CTX;
    }

    bool has_probe_res = false;
    ret = hc_init_probe_resources(bdp_ctx, hc_ctx, &has_probe_res);
    if (ret != 0) {
        goto ERR_DESTROY_NODES;
    }
    if (!has_probe_res) {
        URMA_LOG_INFO("No health probe resource, skip mounting context.\n");
        goto ERR_DESTROY_NODES;
    }

    bdp_ctx->hc_ctx = hc_ctx;
    return 0;

ERR_DESTROY_NODES:
    hc_destroy_nodes(hc_ctx);
ERR_FREE_CTX:
    free(hc_ctx);
    return ret;
}

int bondp_hc_start(bondp_context_t *bdp_ctx, uint8_t priority)
{
    int ret;

    if (bdp_ctx == NULL || bdp_ctx->hc_ctx == NULL) {
        return 0;
    }

    bondp_hc_ctx_t *hc_ctx = bdp_ctx->hc_ctx;
    bool expected = false;
    if (!atomic_compare_exchange_strong(&hc_ctx->started, &expected, true)) {
        return 0;
    }

    hc_ctx->priority = priority;

    ret = hc_create_probe_jettys(hc_ctx);
    if (ret != 0) {
        atomic_store(&hc_ctx->started, false);
        return ret;
    }

    bondp_worker_task_id_t task_id = 0;
    ret = bondp_worker_schedule(hc_ctx->cfg.probe_interval_ms,
                                hc_probe_fn, hc_ctx, &task_id);
    if (ret != 0) {
        URMA_LOG_ERR("Failed to schedule health probe task, ret=%d.\n", ret);
        goto ERR_DESTROY_PROBES;
    }
    atomic_store(&hc_ctx->probe_task_id, task_id);
    URMA_LOG_INFO("Health probe task scheduled, interval=%lums, node_num=%u, priority=%u.\n",
                  hc_ctx->cfg.probe_interval_ms, hc_ctx->node_num, hc_ctx->priority);

    return 0;

ERR_DESTROY_PROBES:
    hc_destroy_probe_jettys(hc_ctx);
    atomic_store(&hc_ctx->started, false);
    return ret;
}

void bondp_hc_uninit(bondp_context_t *bdp_ctx)
{
    if (bdp_ctx == NULL) {
        return;
    }

    /* Atomically detach hc_ctx: exactly one uninit caller wins the exchange
     * and owns the teardown. A concurrent or duplicate uninit (e.g.
     * bondp_delete_context racing bondp_set_bonding_mode, or the
     * bondp_init_ctx_features error rollback) gets NULL and returns instead
     * of tearing the same resources down twice (double free). */
    bondp_hc_ctx_t *hc_ctx = atomic_exchange(&bdp_ctx->hc_ctx, NULL);
    if (hc_ctx == NULL) {
        return;
    }

    /* Signal the probe task to stop running/rescheduling before cancelling it.
     * bondp_worker_cancel may invoke a concurrent hc_probe_fn(EXECUTED) to
     * completion (which would otherwise reschedule a new task that escapes
     * the cancel and fires after hc_ctx is freed). */
    atomic_store(&hc_ctx->stopping, true);
    bondp_worker_task_id_t task_id;
    while ((task_id = atomic_exchange(&hc_ctx->probe_task_id, 0)) != 0) {
        (void)bondp_worker_cancel(task_id);
    }
    hc_destroy_probe_resources(hc_ctx);
    hc_destroy_nodes(hc_ctx);

    free(hc_ctx);
    URMA_LOG_INFO("Health check resources cleaned up.\n");
}

int bondp_hc_fill_seg_info(const bondp_context_t *bdp_ctx,
                           urma_bond_seg_info_out_t *seg_info, bool *enabled)
{
    if (bdp_ctx == NULL || seg_info == NULL || enabled == NULL) {
        return -EINVAL;
    }

    *enabled = false;
    (void)memset(seg_info, 0, sizeof(*seg_info));
    if (bdp_ctx->hc_ctx == NULL) {
        return 0;
    }

    const bondp_hc_ctx_t *hc_ctx = bdp_ctx->hc_ctx;
    for (uint32_t i = 0; i < URMA_UBAGG_DEV_MAX_NUM; ++i) {
        if (hc_ctx->probes[i].seg == NULL) {
            continue;
        }
        bondp_seg_to_base(&hc_ctx->probes[i].seg->seg, &seg_info->slaves[i]);
        *enabled = true;
    }
    return 0;
}

static void hc_rollback_register_paths(bondp_hc_node_t *node, const bondp_target_jetty_t *bdp_tjetty,
                                       uint32_t upto)
{
    for (uint32_t rk = 0; rk <= upto && rk < bdp_tjetty->p_tjetty_count; ++rk) {
        uint32_t ri = bdp_tjetty->p_tjettys[rk].local_indice;
        uint32_t rj = bdp_tjetty->p_tjettys[rk].remote_indice;
        bondp_hc_path_t *path = hc_find_path(node, ri, rj);
        if (path == NULL || path->tjetty != bdp_tjetty) {
            continue;
        }
        if (path->tseg != NULL) {
            if (urma_unimport_seg(path->tseg) == URMA_SUCCESS) {
                path->tseg = NULL;
            } else {
                URMA_LOG_ERR("Failed to unimport health probe seg, local_idx=%u, target_idx=%u.\n", ri, rj);
            }
        }
        path->tjetty = NULL;
    }
}

int bondp_hc_register_tjetty(bondp_context_t *bdp_ctx, bondp_target_jetty_t *bdp_tjetty,
                             const urma_bond_id_info_out_t *rjetty_info,
                             const struct ubagg_topo_by_eid_out *topo)
{
    if (bdp_ctx == NULL || bdp_tjetty == NULL || rjetty_info == NULL) {
        return -EINVAL;
    }
    if (bdp_ctx->hc_ctx == NULL || !rjetty_info->is_health_check_enable) {
        return 0;
    }
    if (topo == NULL) {
        return -EINVAL;
    }
    if ((bdp_tjetty->mask & BONDP_TJETTY_FLAG_HC_REGISTERED) != 0) {
        return -1;
    }

    bondp_hc_ctx_t *hc_ctx = bdp_ctx->hc_ctx;

    bondp_hc_node_t *node = hc_get_node(hc_ctx, topo->super_node_id, topo->node_id);
    if (node == NULL) {
        return 0;
    }
    uint32_t node_idx = node->node_idx;

    urma_import_seg_flag_t flag = {
        .bs.cacheable = URMA_NON_CACHEABLE,
        .bs.mapping = URMA_SEG_NOMAP,
        .bs.access = URMA_ACCESS_READ | URMA_ACCESS_WRITE,
    };

    bool any_registered = false;

    /* Slot check and seg import must be atomic under the write lock to prevent
     * duplicate imports when multiple tjettys target the same [i][j] slot. */
    pthread_rwlock_wrlock(&node->lock);
    uint32_t k = 0;
    for (k = 0; k < bdp_tjetty->p_tjetty_count; ++k) {
        bondp_p_target_jetty_t *tjetty_path = &bdp_tjetty->p_tjettys[k];
        if (tjetty_path->p_tjetty == NULL) {
            continue;
        }
        uint32_t i = tjetty_path->local_indice;
        uint32_t j = tjetty_path->remote_indice;
        const urma_seg_base_t *base = &rjetty_info->health_check_seg.slaves[j];
        if (bdp_ctx->p_ctxs[i] == NULL || base->len == 0) {
            continue;
        }
        any_registered = true;
        tjetty_path->hc_va = base->ubva.va;
        tjetty_path->hc_token_id = base->token_id;

        bondp_hc_path_t *hc_path = hc_find_path(node, i, j);
        if (hc_path == NULL) {
            hc_path = hc_append_path(node, (uint8_t)i, (uint8_t)j);
            if (hc_path == NULL) {
                URMA_LOG_ERR("Failed to alloc health check path, node_idx=%u, local_idx=%u, target_idx=%u.\n",
                             node_idx, i, j);
                goto ERR_ROLLBACK;
            }
        }
        if (hc_path->tjetty != NULL) {
            continue;
        }

        /* Register the tjetty at this path slot */
        hc_path->tjetty = bdp_tjetty;
        hc_path->no_cqe_round = 0;

        /* Import health probe seg at node level if not already present */
        if (hc_path->tseg == NULL) {
            urma_seg_t seg = {0};
            bondp_seg_base_to_seg(base, &seg);
            hc_path->tseg = urma_import_seg(bdp_ctx->p_ctxs[i], &seg, NULL, 0, flag);
            if (hc_path->tseg == NULL) {
                URMA_LOG_ERR("Failed to import health probe seg, local_idx=%u, target_idx=%u.\n", i, j);
                goto ERR_ROLLBACK;
            }
        }
    }

    if (any_registered) {
        bdp_tjetty->mask |= BONDP_TJETTY_FLAG_HC_REGISTERED;
        bdp_tjetty->hc_node_idx = (uint16_t)node_idx;
        ub_list_push_back(&node->tjetty_list, &bdp_tjetty->hc_entry);
    }
    pthread_rwlock_unlock(&node->lock);

    URMA_LOG_DEBUG("Health check tjetty registered, node_idx=%u.\n", node->node_idx);
    return 0;

ERR_ROLLBACK:
    hc_rollback_register_paths(node, bdp_tjetty, k);
    pthread_rwlock_unlock(&node->lock);
    return -1;
}

static bondp_target_jetty_t *hc_find_tjetty_for_path(const bondp_hc_node_t *node, uint32_t local_idx,
                                                     uint32_t target_idx, struct ub_list *start)
{
    struct ub_list *entry = start;

    /* Search one full round, allowing a previously failed target to be retried. */
    do {
        if (entry != &node->tjetty_list) {
            bondp_target_jetty_t *tjetty = CONTAINER_OF_FIELD(entry, bondp_target_jetty_t, hc_entry);
            const bondp_p_target_jetty_t *p_tjetty = bondp_find_p_tjetty_const(tjetty, local_idx, target_idx);
            if (p_tjetty != NULL && p_tjetty->p_tjetty != NULL && p_tjetty->hc_va != 0) {
                return tjetty;
            }
        }
        entry = entry->next;
    } while (entry != start);
    return NULL;
}

/* Caller holds node->lock for writing. This helper does not change path health. */
static bool hc_switch_probe_target(bondp_hc_node_t *node, bondp_hc_path_t *path,
                                   bondp_context_t *bdp_ctx)
{
    uint32_t i = path->local_idx;
    uint32_t j = path->target_idx;
    /* ub_list_remove preserves next, so this also works during unregister. */
    struct ub_list *start = path->tjetty != NULL ? path->tjetty->hc_entry.next : node->tjetty_list.next;
    bondp_target_jetty_t *backup = hc_find_tjetty_for_path(node, i, j, start);
    path->tjetty = NULL;
    path->no_cqe_round = 0;
    if (path->tseg != NULL) {
        urma_status_t ret = urma_unimport_seg(path->tseg);
        if (ret != URMA_SUCCESS) {
            URMA_LOG_ERR("Failed to unimport health probe seg, local_idx=%u, target_idx=%u, ret=%d.\n", i, j, ret);
            return false;
        }
        path->tseg = NULL;
    }

    if (backup == NULL) {
        return true;
    }

    /* Re-import with the backup's physical identity, VA and token. */
    const bondp_p_target_jetty_t *backup_path = bondp_find_p_tjetty_const(backup, i, j);
    if (backup_path == NULL || backup_path->p_tjetty == NULL || bdp_ctx->p_ctxs[i] == NULL) {
        return false;
    }
    urma_import_seg_flag_t flag = {
        .bs.cacheable = URMA_NON_CACHEABLE,
        .bs.mapping = URMA_SEG_NOMAP,
        .bs.access = URMA_ACCESS_READ | URMA_ACCESS_WRITE,
    };
    urma_seg_t seg = {
        .ubva = {
            .eid = backup_path->p_tjetty->id.eid,
            .uasid = backup_path->p_tjetty->id.uasid,
            .va = backup_path->hc_va,
        },
        .len = HC_PROBE_SEG_LEN,
        .attr = {
            .bs = {
                .token_policy = URMA_TOKEN_NONE,
                .cacheable = URMA_NON_CACHEABLE,
                .access = URMA_ACCESS_WRITE | URMA_ACCESS_READ,
            },
        },
        .token_id = backup_path->hc_token_id,
    };
    path->tseg = urma_import_seg(bdp_ctx->p_ctxs[i], &seg, NULL, 0, flag);
    if (path->tseg == NULL) {
        URMA_LOG_ERR("Failed to re-import health probe seg, local_idx=%u, target_idx=%u.\n", i, j);
        return false;
    }
    path->tjetty = backup;
    return true;
}

static void hc_unregister_tjetty_path(bondp_hc_node_t *node, bondp_target_jetty_t *bdp_tjetty,
                                      bondp_context_t *bdp_ctx)
{
    for (uint32_t p = 0; p < node->path_cnt; ++p) {
        bondp_hc_path_t *path = &node->paths[p];
        if (path->tjetty != bdp_tjetty) {
            continue;
        }
        if (!hc_switch_probe_target(node, path, bdp_ctx)) {
            atomic_store(&path->valid, false);
        }
    }
}

void bondp_hc_unregister_tjetty(bondp_context_t *bdp_ctx, bondp_target_jetty_t *bdp_tjetty)
{
    if (bdp_ctx == NULL || bdp_ctx->hc_ctx == NULL ||
        bdp_tjetty == NULL || (bdp_tjetty->mask & BONDP_TJETTY_FLAG_HC_REGISTERED) == 0) {
        return;
    }

    bondp_hc_ctx_t *hc_ctx = bdp_ctx->hc_ctx;
    uint32_t node_idx = bdp_tjetty->hc_node_idx;
    if (node_idx >= hc_ctx->node_num) {
        URMA_LOG_WARN("Invalid health check node idx, skip tjetty unregister, node_idx=%u, node_num=%u.\n",
                      node_idx, hc_ctx->node_num);
        bdp_tjetty->mask &= ~BONDP_TJETTY_FLAG_HC_REGISTERED;
        bdp_tjetty->hc_node_idx = 0;
        return;
    }
    bondp_hc_node_t *node = &hc_ctx->nodes[node_idx];

    pthread_rwlock_wrlock(&node->lock);
    ub_list_remove(&bdp_tjetty->hc_entry);
    hc_unregister_tjetty_path(node, bdp_tjetty, bdp_ctx);
    bdp_tjetty->mask &= ~BONDP_TJETTY_FLAG_HC_REGISTERED;
    bdp_tjetty->hc_node_idx = 0;
    pthread_rwlock_unlock(&node->lock);
    URMA_LOG_DEBUG("Health check tjetty unregistered, node_idx=%u.\n", node->node_idx);
}

static void hc_sync_tjettys(const bondp_target_jetty_t *bdp_tjetty, uint32_t local_idx, uint32_t target_idx)
{
    if (bdp_tjetty == NULL || (bdp_tjetty->mask & BONDP_TJETTY_FLAG_HC_REGISTERED) == 0) {
        return;
    }

    bondp_context_t *bdp_ctx = CONTAINER_OF_FIELD(bdp_tjetty->v_tjetty.urma_ctx, bondp_context_t, v_ctx);
    bondp_hc_ctx_t *hc_ctx = bdp_ctx->hc_ctx;
    if (hc_ctx == NULL) {
        return;
    }

    uint32_t node_idx = bdp_tjetty->hc_node_idx;
    if (node_idx >= hc_ctx->node_num) {
        return;
    }

    bondp_hc_node_t *node = &hc_ctx->nodes[node_idx];
    bondp_target_jetty_t *cur = NULL;
    if (local_idx == UINT32_MAX) {
        pthread_rwlock_rdlock(&node->lock);
    } else {
        pthread_rwlock_wrlock(&node->lock);
        /* Only this path needs a new WR. The old CR still retires its SQ credit. */
        bondp_hc_path_t *failed = hc_find_path(node, local_idx, target_idx);
        if (failed != NULL) {
            failed->no_cqe_round = 0;
            failed->probe_checked = false;
        }
    }
    UB_LIST_FOR_EACH (cur, hc_entry, &node->tjetty_list) {
        for (uint32_t p = 0; p < node->path_cnt; ++p) {
            bondp_hc_path_t *path = &node->paths[p];
            if (path->tjetty == NULL) {
                continue;
            }
            bondp_p_target_jetty_t *p_tjetty = bondp_find_p_tjetty(cur, path->local_idx, path->target_idx);
            if (p_tjetty == NULL) {
                continue;
            }
            bool v = atomic_load(&path->valid);
            if (!v) {
                atomic_store(&p_tjetty->valid, v);
            }
        }
    }
    pthread_rwlock_unlock(&node->lock);
}

void bondp_hc_tjetty_sync_valid(const bondp_target_jetty_t *bdp_tjetty)
{
    hc_sync_tjettys(bdp_tjetty, UINT32_MAX, UINT32_MAX);
}

void bondp_hc_tjetty_fault(const bondp_target_jetty_t *bdp_tjetty, uint32_t local_idx, uint32_t target_idx)
{
    hc_sync_tjettys(bdp_tjetty, local_idx, target_idx);
}

void bondp_set_port_status_bad(bondp_context_t *bdp_ctx, uint32_t local_idx)
{
    if (bdp_ctx == NULL || local_idx >= URMA_UBAGG_DEV_MAX_NUM) {
        return;
    }
    /* Every fault invalidates earlier probes, even while already BAD. */
    pthread_spin_lock(&bdp_ctx->hc_state_lock);
    bdp_ctx->port_fault_seq[local_idx] = ++bdp_ctx->hc_seq;
    bool was_bad = atomic_exchange(&bdp_ctx->port_status_bad[local_idx], true);
    pthread_spin_unlock(&bdp_ctx->hc_state_lock);
    if (was_bad) {
        return;
    }
    bondp_port_id_t pid = bondp_active_index_to_port_id(local_idx);
    URMA_LOG_WARN_RL("Port status changed to bad, local_idx=%u, chip_id=%u, die_id=%u, port_idx=%u\n",
                     local_idx, pid.bs.chip_id, pid.bs.die_id, pid.bs.port_idx);
}
