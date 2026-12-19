/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 * Description: Bond provider types header file
 * Author: Ma Chuan
 * Create: 2025-02-05
 * Note:
 * History: 2025-02-05   Create File
 */

#ifndef BONDP_TYPES_H
#define BONDP_TYPES_H

#ifndef __cplusplus
#include <stdatomic.h>
#else
#include <atomic>
#endif
#include <stdbool.h>

#include "bondp_hash_table.h"
#include "bondp_topo_info.h"
#include "bondp_wr_buf.h"
#include "ub_list.h"
#include "urma_private.h"
#include "urma_types.h"
#include "urma_ubagg.h"

#define BONDP_MAX_NUM_JETTYS          (10240)
#define BONDP_MAX_NUM_RSEGS           (10240)
#define BONDP_MAX_WR_LIST_NUM         (256)
#define PRIMARY_EID_NUM               (2)
#define PORT_EID_MAX_NUM_PER_DEV      (9)
#define PORT_EID_MAX_NUM              (PORT_EID_MAX_NUM_PER_DEV * PRIMARY_EID_NUM)
#define BONDP_MAX_WELL_KNOWN_JETTY_ID (1024)
/* Use single die primary eid and port eid to create urma_context */
#define SINGLE_DIE_DEVNUM             (11)
#define SINGLE_DIE_IODIE_NUM          (1)
#define URMA_JETTY_ID_FMT             "(" EID_FMT ", uasid=%u, id=%u)"
#define URMA_JETTY_ID_UNPACK(...)     __VA_ARGS__
#define URMA_JETTY_ID_ARGS(jetty_id)  URMA_JETTY_ID_UNPACK(EID_ARGS((jetty_id)->eid), \
                                                           (jetty_id)->uasid, (jetty_id)->id)
typedef urma_user_info_ext_hdr_t bondp_seg_ext_priv_t;
typedef urma_user_info_ext_hdr_t bondp_rjetty_ext_priv_t;

typedef struct bondp_rnr_retry_task {
    uint64_t task_id;
    bool task_pending;
} bondp_rnr_retry_task_t;

static inline bool bondp_seg_has_user_info(const urma_seg_t *seg)
{
    return seg != NULL && seg->attr.bs.has_user_info != 0;
}

static inline void bondp_seg_set_user_info(urma_seg_t *seg, bool enable)
{
    if (seg == NULL) {
        return;
    }

    if (enable) {
        seg->attr.bs.has_user_info = 1;
    } else {
        seg->attr.bs.has_user_info = 0;
    }
}

static inline bondp_seg_ext_priv_t *bondp_seg_get_priv_ext(urma_seg_t *seg)
{
    return (bondp_seg_ext_priv_t *)((uintptr_t)seg + sizeof(*seg));
}

static inline const bondp_seg_ext_priv_t *bondp_seg_get_priv_ext_const(const urma_seg_t *seg)
{
    return (const bondp_seg_ext_priv_t *)((uintptr_t)seg + sizeof(*seg));
}

static inline bondp_rjetty_ext_priv_t *bondp_rjetty_get_priv_ext(urma_rjetty_t *rjetty)
{
    return (bondp_rjetty_ext_priv_t *)((uintptr_t)rjetty + sizeof(*rjetty));
}

static inline const bondp_rjetty_ext_priv_t *bondp_rjetty_get_priv_ext_const(const urma_rjetty_t *rjetty)
{
    return (const bondp_rjetty_ext_priv_t *)((uintptr_t)rjetty + sizeof(*rjetty));
}

static inline bool bondp_rjetty_has_user_info(const urma_rjetty_t *rjetty)
{
    return rjetty != NULL && rjetty->flag.bs.has_user_info != 0;
}

typedef struct bondp_hc_ctx bondp_hc_ctx_t;
typedef struct bondp_fb_ctx bondp_fb_ctx_t;

typedef struct bondp_device {
    urma_device_t v_dev;
    urma_device_t p_devs[URMA_UBAGG_DEV_MAX_NUM];
    int dev_num;
} bondp_device_t;

typedef struct bondp_port_cfg {
    uint32_t enabled_indices[URMA_UBAGG_DEV_MAX_NUM];
    uint32_t enabled_count;
    /* chip_id shall not be used for p-connection, only for chip_id check
       when creating jfc/jfs/jfr/jetty */
    uint8_t chip_id[URMA_UBAGG_DEV_MAX_NUM];
    uint32_t chip_id_count;
} bondp_port_cfg_t;

/**
 *  The first field is exposed to user.
 *  p_ctxs and p_devs stores neccesary parameters of slave devices.
 */
typedef struct bondp_context {
    urma_context_t v_ctx;
    urma_context_t *p_ctxs[URMA_UBAGG_DEV_MAX_NUM]; /* every unit is symmetrical. */

    bool enable_failover;
    bool enable_failback;
    bool enable_health_check;
    uint64_t health_check_interval_ms;
    uint32_t health_check_batch_node_num;
    bool enable_rnr_retry;
    uint64_t rnr_retry_sleep_ms;
    uint64_t rnr_retry_max;
    uint32_t rnr_retry_jitter_ratio;

    /* This variable represents the maximum number of times all available devices need to be traversed. */
    /* In general mode, dev_num is the same as the number of non-empty devices in the first few positions. */
    /* In matrix server mode, dev_num is always PRIMARY_EID_NUM + PROT_EID_MAX_NUM, */
    /* and valid devices are confirmed through the non-null p_ctxs[i]. */
    int dev_num;
    bondp_bonding_mode_t bonding_mode;
    bondp_bonding_level_t bonding_level;
    /* Record the mapping from the locally created jetty's pjetty.jetty_id.id to the vjetty.jetty_id.id, */
    /* used to restore the local_id in CR. */
    bondp_hash_table_t p_vjetty_id_table;
    int real_async_fd; /* vcontex async_fd */
    /* Atomic so uninit can atomically detach them (atomic_exchange): exactly
     * one uninit caller wins the exchange and owns the teardown, making
     * bondp_hc_uninit/bondp_fb_uninit idempotent even if invoked twice. */
#ifndef __cplusplus
    _Atomic(bondp_hc_ctx_t *) hc_ctx;
    _Atomic(bondp_fb_ctx_t *) fb_ctx;
#else
    std::atomic<bondp_hc_ctx_t *> hc_ctx;
    std::atomic<bondp_fb_ctx_t *> fb_ctx;
#endif
    pthread_rwlock_t seg_cache_lock;
    struct ub_hmap seg_cache_map;
    unsigned long seg_cache_insert_cnt;
    bool msn_enable;
    bool seg_cache_enable;
    uint32_t enabled_indices[URMA_UBAGG_DEV_MAX_NUM];
    /* Number of physical contexts present at the current bonding level. */
    uint32_t enabled_count;
    bool port_cfg_enable;
    bondp_port_cfg_t port_cfg;
    /* Innermost lock: only update health state here; never block or call providers. */
    pthread_spinlock_t hc_state_lock;
    /* Order probes and faults without invalidating unrelated ports or jettys. */
    uint64_t hc_seq;
    uint64_t port_fault_seq[URMA_UBAGG_DEV_MAX_NUM];
    /* Per-send_idx port health: true=BAD, false=GOOD. Atomic for poll_jfc / hc concurrency. */
#ifndef __cplusplus
    atomic_bool port_status_bad[URMA_UBAGG_DEV_MAX_NUM];
#else
    std::atomic_bool port_status_bad[URMA_UBAGG_DEV_MAX_NUM];
#endif
    /* Auto skip faulty ports in balance mode path selection, configured via
     * BONDP_USER_CTL_AUTO_SKIP_FAULTY. */
#ifndef __cplusplus
    atomic_bool auto_skip_faulty;
#else
    std::atomic_bool auto_skip_faulty;
#endif
    /* Jetty target imports (jfr excluded), for the AUTO_SKIP enable check.
     * Atomic: import/unimport are not serialized with the enable path. */
#ifndef __cplusplus
    atomic_uint imported_tjetty_cnt;
#else
    std::atomic_uint imported_tjetty_cnt;
#endif
    /* Local vjetty registry, independent of pjetty existence. Health and the
     * cold/hot manager enumerate this instead of the pjetty-id table so a
     * vjetty with zero pjettys (all faulty/cold) can still be found and told
     * to create/promote a pjetty. */
    struct ub_list vjetty_list;
    pthread_rwlock_t vjetty_list_lock;
#ifndef __cplusplus
    atomic_bool coldhot_canceling;
    atomic_bool coldhot_enable;
    /* Jetty creations that have entered the creation path but not finished cleanup. */
    atomic_uint creating_jetty_cnt;
#else
    std::atomic_bool coldhot_canceling;
    std::atomic_bool coldhot_enable;
    /* Jetty creations that have entered the creation path but not finished cleanup. */
    std::atomic_uint creating_jetty_cnt;
#endif
} bondp_context_t;

typedef struct bondp_jfc {
    urma_jfc_t v_jfc;
    urma_jfc_t *p_jfc[URMA_UBAGG_DEV_MAX_NUM];
    int dev_num;
#ifndef __cplusplus
    atomic_int lasted_polled_jfc_idx;
#else
    std::atomic_int lasted_polled_jfc_idx;
#endif
    uint32_t enabled_indices[URMA_UBAGG_DEV_MAX_NUM];
    uint32_t enabled_count;
    uint32_t active_indices[URMA_UBAGG_DEV_MAX_NUM];
    uint32_t active_count;
#ifndef __cplusplus
    atomic_uint fast_return_count;
#else
    std::atomic_uint fast_return_count;
#endif
    urma_ref_t use_cnt; /* Initialize to 0 */
} bondp_jfc_t;

typedef struct bondp_token_id {
    urma_token_id_t v_token_id;
    urma_token_id_t *p_token_id[URMA_UBAGG_DEV_MAX_NUM];
} bondp_token_id_t;

typedef struct bondp_tseg {
    urma_target_seg_t v_tseg;
    urma_target_seg_t *p_tseg[URMA_UBAGG_DEV_MAX_NUM];
    int dev_num;
    bondp_context_t *bondp_ctx;
    urma_ref_t use_cnt;
#ifndef __cplusplus
    atomic_bool deleting;
#else
    std::atomic_bool deleting;
#endif
    uint64_t p_orig_handle[URMA_UBAGG_DEV_MAX_NUM];
    uint64_t v_orig_handle;
} bondp_tseg_t;

typedef struct bondp_jfce {
    urma_jfce_t v_jfce;
    urma_jfce_t *p_jfce[URMA_UBAGG_DEV_MAX_NUM];
    int dev_num;
    bondp_context_t *bondp_ctx;
    urma_ref_t use_cnt; /* Initialize to 0 */
} bondp_jfce_t;

typedef enum bondp_comp_type {
    BONDP_COMP_JFS,
    BONDP_COMP_JFR,
    BONDP_COMP_JETTY,
    BONDP_COMP_TYPE_MAX
} bondp_comp_type_t;

typedef enum pjetty_error_done_type {
    PJETTY_SUSPEND_DONE = 1,
    PJETTY_FLUSH_ERROR_DONE = 2
} pjetty_error_done_type_t;

/* Cold/hot standby pjetty state (active_backup Jetty only).
 * HOT   : in service, p_jetty exists and valid[] is true.
 * COLD  : not in service, only a promotion candidate. A recovered/faulted slot
 *         has no p_jetty (created on demand when promoted); a slot demoted by
 *         a capacity swap keeps its idle p_jetty. Created only by the manager.
 * FAULTY: failed; p_jetty removed after flush/drain, excluded from candidates
 *         until a health probe reports the local path recovered. */
typedef enum bondp_pjetty_state {
    BONDP_PJETTY_HOT = 0,
    BONDP_PJETTY_COLD,
    BONDP_PJETTY_FAULTY,
} bondp_pjetty_state_t;

/** A struct to mimic Polymorphism in creating/deleting some components of urma.
 * This will introduce extra memory cost due to union size taking the largest size.
 */
typedef struct bondp_comp {
    union {
        void *base;
        urma_jfs_t v_jfs;
        urma_jfr_t v_jfr;
        urma_jetty_t v_jetty;
    };
    union {
        void *members[URMA_UBAGG_DEV_MAX_NUM];
        urma_jfs_t *p_jfs[URMA_UBAGG_DEV_MAX_NUM];
        urma_jfr_t *p_jfr[URMA_UBAGG_DEV_MAX_NUM];
        urma_jetty_t *p_jetty[URMA_UBAGG_DEV_MAX_NUM];
    };
    int dev_num;
    uint32_t enabled_indices[URMA_UBAGG_DEV_MAX_NUM];
    /*
     * Number of distinct local indices mapped from this component's port_ids.
     * Without extended port configuration, inherit the context's enabled_count.
     */
    uint32_t enabled_count;
    uint32_t active_indices[URMA_UBAGG_DEV_MAX_NUM];
    /* Number of local scheduling candidates. Currently equals enabled_count. */
    uint32_t active_count;
    bondp_context_t *bondp_ctx;
#ifndef __cplusplus
    atomic_uint pjettys_error_done[URMA_UBAGG_DEV_MAX_NUM];
#else
    std::atomic_uint pjettys_error_done[URMA_UBAGG_DEV_MAX_NUM];
#endif
    struct ub_list vjetty_node; /* link in bondp_context_t.vjetty_list */
    /* Cold/hot standby (active_backup Jetty only). hot_pjetty_cnt == 0 or
     * == enabled_count means full-hot legacy mode; greater values are
     * rejected during Jetty creation. has_rplc_jfc records
     * whether the vjetty was created with a replacement shared JFC, needed to
     * rebuild the physical pjetty cfg of a cold pjetty on demand. */
    uint8_t has_rplc_jfc;
#ifndef __cplusplus
    atomic_uint hot_pjetty_cnt;
#else
    std::atomic_uint hot_pjetty_cnt;
#endif
#ifndef __cplusplus
    atomic_int pjetty_state[URMA_UBAGG_DEV_MAX_NUM];
#else
    std::atomic_int pjetty_state[URMA_UBAGG_DEV_MAX_NUM];
#endif
    /* Set before a failed pjetty's in-flight WRs become visible on the
     * cold_pending queue, and cleared by the manager only after retirement.
     * While pending is non-zero, no pending WR may be replayed. The unsafe
     * mask keeps a failed retirement from being cleared by a duplicate FAULT. */
#ifndef __cplusplus
    atomic_uint fault_retire_pending_mask;
    atomic_uint fault_retire_unsafe_mask;
#else
    std::atomic_uint fault_retire_pending_mask;
    std::atomic_uint fault_retire_unsafe_mask;
#endif
    /* Cold/hot retirement ownership. retiring_pjetty is used only while the
     * manager is draining/deleting one slot. A failed delete moves the object
     * to quarantined_pjetty; cleanup_failed permanently excludes the slot.
     * These fields are written by the cold/hot manager thread only. */
    urma_jetty_t *retiring_pjetty[URMA_UBAGG_DEV_MAX_NUM];
    urma_jetty_t *quarantined_pjetty[URMA_UBAGG_DEV_MAX_NUM];
    bool cleanup_failed[URMA_UBAGG_DEV_MAX_NUM];
    bool create_in_progress[URMA_UBAGG_DEV_MAX_NUM];
    bondp_hash_table_t v_conn_table;
    bondp_comp_type_t comp_type;
    urma_ref_t use_cnt; /* Initialize to 0 */
#ifndef __cplusplus
    atomic_bool deleting;
#else
    std::atomic_bool deleting;
#endif
    // send
    bool modify_to_error;
    pthread_spinlock_t send_lock;
    uint32_t max_send_sge;
    uint32_t max_send_rsge;
    wr_buf_t send_wr_buf;
    bondp_rnr_retry_task_t rnr_retry_tasks[URMA_UBAGG_DEV_MAX_NUM]; /* protected by send_lock */
    /* Protected by hc_state_lock. */
    uint64_t fault_seq[URMA_UBAGG_DEV_MAX_NUM];
    uint64_t recovery_seq[URMA_UBAGG_DEV_MAX_NUM];
#ifndef __cplusplus
    atomic_bool valid[URMA_UBAGG_DEV_MAX_NUM];
    atomic_bool rebuild_done[URMA_UBAGG_DEV_MAX_NUM];
    atomic_bool hc_valid[URMA_UBAGG_DEV_MAX_NUM];
    atomic_uint msn;
#else
    std::atomic_bool valid[URMA_UBAGG_DEV_MAX_NUM];
    std::atomic_bool rebuild_done[URMA_UBAGG_DEV_MAX_NUM];
    std::atomic_bool hc_valid[URMA_UBAGG_DEV_MAX_NUM];
    std::atomic_uint msn;
#endif
#ifndef __cplusplus
    atomic_uint sqe_cnt[URMA_UBAGG_DEV_MAX_NUM][URMA_UBAGG_DEV_MAX_NUM];
#else
    std::atomic_uint sqe_cnt[URMA_UBAGG_DEV_MAX_NUM][URMA_UBAGG_DEV_MAX_NUM];
#endif
    // recv
    uint32_t max_recv_sge;
    wr_buf_t recv_wr_buf;
    uint32_t rqe_cnt[URMA_UBAGG_DEV_MAX_NUM];
} bondp_comp_t;

typedef struct bondp_p_target_jetty {
    urma_target_jetty_t *p_tjetty;
    uint64_t hc_va;
    uint32_t hc_token_id;
    uint8_t local_indice;
    uint8_t remote_indice;
#ifndef __cplusplus
    atomic_bool valid;
#else
    std::atomic_bool valid;
#endif
} bondp_p_target_jetty_t;

typedef enum bondp_tjetty_flag_mask {
    BONDP_TJETTY_FLAG_SKIP_IMPORT_VJETTY = 0x1,
    BONDP_TJETTY_FLAG_MSN_ENABLED = 0x1 << 1,
    BONDP_TJETTY_FLAG_HC_REGISTERED = 0x1 << 2
} bondp_tjetty_flag_mask_t;

typedef struct bondp_target_jetty {
    urma_target_jetty_t v_tjetty;
    urma_ref_t use_cnt;
    struct ub_list hc_entry;
    uint16_t p_tjetty_count; /* narrowed from uint32_t, <= URMA_UBAGG_DEV_MAX_NUM^2 */
    uint16_t hc_node_idx;    /* narrowed from uint32_t, < MAX_NODE_NUM */
    uint8_t active_count;    /* narrowed from uint32_t, <= URMA_UBAGG_DEV_MAX_NUM */
    uint8_t mask;            // mask value refer to bondp_tjetty_flag_mask_t
    bondp_p_target_jetty_t p_tjettys[];
} bondp_target_jetty_t;

typedef struct bondp_import_target_seg {
    urma_target_seg_t v_tseg;
    urma_target_seg_t *p_tseg[URMA_UBAGG_DEV_MAX_NUM][URMA_UBAGG_DEV_MAX_NUM];
    bool is_reused;
    bool skip_import_vseg;
    urma_ref_t use_cnt;
    uint64_t p_orig_handle[URMA_UBAGG_DEV_MAX_NUM][URMA_UBAGG_DEV_MAX_NUM];
    uint64_t v_orig_handle;
} bondp_import_tseg_t;

typedef struct urma_bond_seg_info_out {
    urma_seg_base_t slaves[URMA_UBAGG_DEV_MAX_NUM];
} urma_bond_seg_info_out_t;

typedef struct urma_bond_id_info_out {
    urma_jetty_id_t slave_id[URMA_UBAGG_DEV_MAX_NUM];
    bool is_msn_enabled;
    uint8_t enabled_indices[URMA_UBAGG_DEV_MAX_NUM];
    uint32_t enabled_count;
    bool is_health_check_enable;
    urma_bond_seg_info_out_t health_check_seg;
    bool connected[URMA_UBAGG_DEV_MAX_NUM][URMA_UBAGG_DEV_MAX_NUM];
} urma_bond_id_info_out_t;

static inline void bondp_seg_to_base(const urma_seg_t *seg, urma_seg_base_t *base)
{
    base->ubva = seg->ubva;
    base->len = seg->len;
    base->attr.value = seg->attr.value;
    base->token_id = seg->token_id;
}

static inline void bondp_seg_base_to_seg(const urma_seg_base_t *base, urma_seg_t *seg)
{
    seg->ubva = base->ubva;
    seg->len = base->len;
    seg->attr.value = base->attr.value;
    seg->token_id = base->token_id;
}

static inline bool is_single_dev_mode(bondp_context_t *ctx)
{
    return ctx->bonding_mode == BONDP_BONDING_MODE_STANDALONE;
}

/* AUTO_SKIP_FAULTY (BONDP_USER_CTL_AUTO_SKIP_FAULTY) active check. Balance mode
 * is compared first so that other bonding modes do not pay the atomic load. */
static inline bool bondp_auto_skip_active(const bondp_context_t *bdp_ctx)
{
    return bdp_ctx->bonding_mode == BONDP_BONDING_MODE_BALANCE &&
           atomic_load(&bdp_ctx->auto_skip_faulty);
}

/* Jetty-scoped AUTO_SKIP check: only RM Jetty send scheduling consumes the
 * context BAD port status. RC Jetty, JFS and receive paths must not use it. */
static inline bool bondp_jetty_auto_skip_active(const bondp_comp_t *bdp_comp)
{
    return bdp_comp->comp_type == BONDP_COMP_JETTY &&
           bdp_comp->v_jetty.jetty_cfg.jfs_cfg.trans_mode == URMA_TM_RM &&
           bondp_auto_skip_active(bdp_comp->bondp_ctx);
}

/* Unified port usability for send scheduling: non-JETTY comps only check
 * valid[]; a JETTY also rejects context BAD ports when auto_skip_active. */
static inline bool bondp_jetty_port_usable(const bondp_comp_t *bdp_comp, uint32_t local_idx,
                                           bool auto_skip_active)
{
    if (bdp_comp->comp_type != BONDP_COMP_JETTY) {
        return atomic_load(&bdp_comp->valid[local_idx]) != 0;
    }
    if (!atomic_load(&bdp_comp->valid[local_idx])) {
        return false;
    }
    if (auto_skip_active && atomic_load(&bdp_comp->bondp_ctx->port_status_bad[local_idx])) {
        return false;
    }
    return true;
}

/* Caller holds hc_state_lock through the decision and publication. */
static inline bool bondp_recovery_current(const bondp_comp_t *comp, uint32_t idx)
{
    return !atomic_load(&comp->bondp_ctx->port_status_bad[idx]) &&
           comp->recovery_seq[idx] >= comp->bondp_ctx->port_fault_seq[idx] &&
           comp->recovery_seq[idx] >= comp->fault_seq[idx];
}

/* Effective number of HOT pjettys: 0 (default) or enabled_count means every
 * enabled pjetty is HOT. Greater values are rejected before this is used. */
static inline uint32_t bondp_coldhot_effective_cnt(const bondp_comp_t *bdp_comp)
{
    uint32_t cnt = atomic_load(&bdp_comp->hot_pjetty_cnt);
    if (cnt == 0 || cnt >= bdp_comp->enabled_count) {
        return bdp_comp->enabled_count;
    }
    return cnt;
}

/* Cold/hot standby is only active for an active_backup bonding Jetty on a
 * context where the feature was enabled through user_ctl and the per-jetty HOT
 * count leaves at least one COLD pjetty. */
static inline bool bondp_coldhot_active(const bondp_comp_t *bdp_comp)
{
    uint32_t cnt = atomic_load(&bdp_comp->hot_pjetty_cnt);
    return bdp_comp->comp_type == BONDP_COMP_JETTY &&
           bdp_comp->bondp_ctx != NULL &&
           bdp_comp->bondp_ctx->bonding_mode == BONDP_BONDING_MODE_ACTIVE_BACKUP &&
           atomic_load(&bdp_comp->bondp_ctx->coldhot_enable) &&
           cnt != 0 && cnt < bdp_comp->enabled_count;
}

#endif // BONDP_TYPES_H
