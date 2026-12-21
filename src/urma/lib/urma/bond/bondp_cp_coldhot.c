/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 * Description: Bond provider cold/hot standby pjetty manager
 *
 * A single process-wide thread owns all transitions between HOT, COLD and
 * FAULTY pjettys of active_backup bonding jettys. Data path and health check
 * only post events; every p_jetty[] mutation and WR migration happens here,
 * serialized with the data path through comp->send_lock.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

#include "ub_hmap.h"
#include "ub_list.h"
#include "urma_api.h"
#include "urma_log.h"
#include "urma_private.h"
#include "urma_types.h"
#include "urma_ubagg.h"

#include "bondp_context_table.h"
#include "bondp_cp_jetty.h"
#include "bondp_datapath.h"
#include "bondp_hash_table.h"
#include "bondp_types.h"

#include "bondp_cp_coldhot.h"

#define BONDP_COLDHOT_THREAD_NAME "urma_bond_chmgr"

typedef enum bondp_coldhot_ev_type {
    BONDP_COLDHOT_EV_FAULT = 0,
    BONDP_COLDHOT_EV_FAILBACK,
    BONDP_COLDHOT_EV_RECONCILE,
} bondp_coldhot_ev_type_t;

typedef enum bondp_pjetty_retire_result {
    BONDP_PJETTY_RETIRED = 0,
    BONDP_PJETTY_CLEANUP_FAILED_SAFE,
    BONDP_PJETTY_CLEANUP_FAILED_UNSAFE,
} bondp_pjetty_retire_result_t;

typedef struct bondp_coldhot_event {
    struct ub_list node;
    bondp_coldhot_ev_type_t type;
    bondp_context_t *bdp_ctx;
    uint32_t vjetty_id;
    uint32_t pjetty_idx;
} bondp_coldhot_event_t;

static pthread_mutex_t g_coldhot_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_coldhot_cond = PTHREAD_COND_INITIALIZER;
/* Bounded wait for in-flight WRs to report their SUSPEND/FLUSH fake CRs
 * before a pjetty is deleted (flush/drain). */
#define BONDP_COLDHOT_DRAIN_TIMEOUT_MS 1000

static struct ub_list g_coldhot_events = UB_LIST_INITIALIZER(&g_coldhot_events);
static bool g_coldhot_list_inited = false;
static bool g_coldhot_running = false;
static bool g_coldhot_started = false;
static pthread_t g_coldhot_thread;
/* Signaled when the manager finishes the event it is currently processing. */
static pthread_cond_t g_coldhot_idle_cond = PTHREAD_COND_INITIALIZER;
/* Context of the event being processed now (protected by g_coldhot_lock). */
static bondp_context_t *g_coldhot_processing_ctx = NULL;

/* ------------------------------------------------------------------------- */
/* pjetty state helpers (all callers not holding send_lock use the atomic API) */

static inline int pjetty_state(const bondp_comp_t *comp, uint32_t idx)
{
    return atomic_load(&comp->pjetty_state[idx]);
}

static inline void pjetty_set_state(bondp_comp_t *comp, uint32_t idx, bondp_pjetty_state_t state)
{
    atomic_store(&comp->pjetty_state[idx], (int)state);
}

static inline uint32_t pjetty_fault_retire_bit(uint32_t idx)
{
    return 1U << idx;
}

void bondp_coldhot_mark_fault_retire(bondp_comp_t *bdp_comp, uint32_t pjetty_idx)
{
    if (bdp_comp == NULL || pjetty_idx >= URMA_UBAGG_DEV_MAX_NUM) {
        return;
    }
    (void)atomic_fetch_or(&bdp_comp->fault_retire_pending_mask, pjetty_fault_retire_bit(pjetty_idx));
}

bool bondp_coldhot_has_fault_retire(const bondp_comp_t *bdp_comp)
{
    return bdp_comp != NULL && atomic_load(&bdp_comp->fault_retire_pending_mask) != 0;
}

static bool pjetty_fault_retire_pending(const bondp_comp_t *bdp_comp, uint32_t pjetty_idx)
{
    return bdp_comp != NULL && pjetty_idx < URMA_UBAGG_DEV_MAX_NUM &&
           (atomic_load(&bdp_comp->fault_retire_pending_mask) & pjetty_fault_retire_bit(pjetty_idx)) != 0;
}

static bool pjetty_fault_retire_unsafe(const bondp_comp_t *bdp_comp, uint32_t pjetty_idx)
{
    return bdp_comp != NULL && pjetty_idx < URMA_UBAGG_DEV_MAX_NUM &&
           (atomic_load(&bdp_comp->fault_retire_unsafe_mask) & pjetty_fault_retire_bit(pjetty_idx)) != 0;
}

static bool pjetty_is_usable_hot(const bondp_comp_t *bdp_comp, uint32_t idx)
{
    return bdp_comp->p_jetty[idx] != NULL &&
           pjetty_state(bdp_comp, idx) == BONDP_PJETTY_HOT &&
           atomic_load(&bdp_comp->valid[idx]) &&
           !pjetty_fault_retire_pending(bdp_comp, idx) &&
           !atomic_load(&bdp_comp->bondp_ctx->port_status_bad[idx]);
}

static bool pjetty_is_cleanup_failed(const bondp_comp_t *bdp_comp, uint32_t idx)
{
    return bdp_comp->cleanup_failed[idx] ||
           bdp_comp->quarantined_pjetty[idx] != NULL;
}

bool bondp_coldhot_has_cold(const bondp_comp_t *bdp_comp)
{
    if (bdp_comp == NULL) {
        return false;
    }
    for (uint32_t n = 0; n < bdp_comp->enabled_count; ++n) {
        uint32_t idx = bdp_comp->enabled_indices[n];
        if (idx >= URMA_UBAGG_DEV_MAX_NUM) {
            continue;
        }
        if (pjetty_state(bdp_comp, idx) == BONDP_PJETTY_COLD &&
            !pjetty_fault_retire_pending(bdp_comp, idx) &&
            !atomic_load(&bdp_comp->bondp_ctx->port_status_bad[idx])) {
            return true;
        }
    }
    return false;
}

bool bondp_coldhot_has_recovery_path(const bondp_comp_t *bdp_comp, uint32_t failed_idx)
{
    if (bdp_comp == NULL || failed_idx >= URMA_UBAGG_DEV_MAX_NUM) {
        return false;
    }

    for (uint32_t n = 0; n < bdp_comp->enabled_count; ++n) {
        uint32_t idx = bdp_comp->enabled_indices[n];
        if (idx >= URMA_UBAGG_DEV_MAX_NUM || idx == failed_idx) {
            continue;
        }
        if (pjetty_is_usable_hot(bdp_comp, idx)) {
            return true;
        }
        if (pjetty_state(bdp_comp, idx) == BONDP_PJETTY_COLD &&
            !pjetty_fault_retire_pending(bdp_comp, idx) &&
            bdp_comp->retiring_pjetty[idx] == NULL &&
            bdp_comp->quarantined_pjetty[idx] == NULL &&
            !atomic_load(&bdp_comp->bondp_ctx->port_status_bad[idx])) {
            return true;
        }
    }
    return false;
}

static uint32_t pjetty_priority(const bondp_comp_t *bdp_comp, uint32_t idx)
{
    for (uint32_t n = 0; n < bdp_comp->enabled_count; ++n) {
        if (bdp_comp->enabled_indices[n] == idx) {
            return n;
        }
    }
    return UINT32_MAX;
}

static uint32_t count_hot(const bondp_comp_t *bdp_comp)
{
    uint32_t cnt = 0;
    for (uint32_t n = 0; n < bdp_comp->enabled_count; ++n) {
        uint32_t idx = bdp_comp->enabled_indices[n];
        if (idx < URMA_UBAGG_DEV_MAX_NUM && pjetty_state(bdp_comp, idx) == BONDP_PJETTY_HOT) {
            cnt++;
        }
    }
    return cnt;
}

static int first_cold(const bondp_comp_t *bdp_comp)
{
    for (uint32_t n = 0; n < bdp_comp->enabled_count; ++n) {
        uint32_t idx = bdp_comp->enabled_indices[n];
        if (idx < URMA_UBAGG_DEV_MAX_NUM && pjetty_state(bdp_comp, idx) == BONDP_PJETTY_COLD &&
            !pjetty_fault_retire_pending(bdp_comp, idx) &&
            bdp_comp->retiring_pjetty[idx] == NULL &&
            bdp_comp->quarantined_pjetty[idx] == NULL &&
            !atomic_load(&bdp_comp->bondp_ctx->port_status_bad[idx])) {
            return (int)idx;
        }
    }
    return -1;
}

static int lowest_hot(const bondp_comp_t *bdp_comp)
{
    int found = -1;
    for (uint32_t n = 0; n < bdp_comp->enabled_count; ++n) {
        uint32_t idx = bdp_comp->enabled_indices[n];
        if (idx < URMA_UBAGG_DEV_MAX_NUM && pjetty_state(bdp_comp, idx) == BONDP_PJETTY_HOT &&
            !pjetty_fault_retire_pending(bdp_comp, idx)) {
            found = (int)idx; /* keep scanning: later entries have lower priority */
        }
    }
    return found;
}

static uint32_t cleanup_failed_count(const bondp_comp_t *bdp_comp)
{
    uint32_t cnt = 0;

    for (uint32_t i = 0; i < URMA_UBAGG_DEV_MAX_NUM; ++i) {
        if (bdp_comp->cleanup_failed[i]) {
            cnt++;
        }
    }
    return cnt;
}

static uint32_t physical_pjetty_count(const bondp_comp_t *bdp_comp)
{
    uint32_t cnt = 0;

    for (uint32_t i = 0; i < URMA_UBAGG_DEV_MAX_NUM; ++i) {
        if (bdp_comp->p_jetty[i] != NULL ||
            bdp_comp->retiring_pjetty[i] != NULL ||
            bdp_comp->quarantined_pjetty[i] != NULL ||
            bdp_comp->create_in_progress[i]) {
            cnt++;
        }
    }
    return cnt;
}

static bool can_create_pjetty(const bondp_comp_t *bdp_comp)
{
    uint32_t limit = bondp_coldhot_effective_cnt(bdp_comp) + cleanup_failed_count(bdp_comp);

    return physical_pjetty_count(bdp_comp) < limit;
}

/* ------------------------------------------------------------------------- */
/* comp lookup / pjetty create & delete                                      */

/* Look the component up by vjetty id in the context-level vjetty registry (not
 * the pjetty-id table, which is empty once a vjetty loses all its pjettys) and
 * take a use_cnt reference under the registry lock. A concurrent delete takes
 * the same lock for write, so it cannot free the comp until we drop the ref.
 * Mirrors get_comp_by_cr(): the caller must call put_comp_ref() when done. */
static bondp_comp_t *get_comp_ref(bondp_context_t *bdp_ctx, uint32_t vjetty_id)
{
    if (bdp_ctx == NULL) {
        return NULL;
    }
    bondp_comp_t *found = NULL;
    bondp_comp_t *iter = NULL;
    pthread_rwlock_rdlock(&bdp_ctx->vjetty_list_lock);
    UB_LIST_FOR_EACH (iter, vjetty_node, &bdp_ctx->vjetty_list) {
        if (iter->v_jetty.jetty_id.id != vjetty_id) {
            continue;
        }
        found = iter;
        atomic_fetch_add(&found->use_cnt.atomic_cnt, 1);
        break;
    }
    pthread_rwlock_unlock(&bdp_ctx->vjetty_list_lock);

    if (found != NULL && atomic_load(&found->deleting)) {
        atomic_fetch_sub(&found->use_cnt.atomic_cnt, 1);
        return NULL;
    }
    return found;
}

static inline void put_comp_ref(bondp_comp_t *comp)
{
    if (comp != NULL) {
        atomic_fetch_sub(&comp->use_cnt.atomic_cnt, 1);
    }
}

static int build_pjetty_cfg(bondp_comp_t *comp, uint32_t idx, urma_jetty_cfg_t *p_cfg)
{
    bondp_context_t *bdp_ctx = comp->bondp_ctx;
    urma_jetty_cfg_t *v_cfg = &comp->v_jetty.jetty_cfg;

    if (v_cfg->jfs_cfg.jfc == NULL || v_cfg->shared.jfr == NULL) {
        return -1;
    }

    *p_cfg = *v_cfg;
    bondp_jfc_t *bdp_jfs_jfc = CONTAINER_OF_FIELD(v_cfg->jfs_cfg.jfc, bondp_jfc_t, v_jfc);
    bondp_comp_t *bdp_jfr = CONTAINER_OF_FIELD(v_cfg->shared.jfr, bondp_comp_t, base);
    p_cfg->jfs_cfg.jfc = bdp_jfs_jfc->p_jfc[idx];
    p_cfg->shared.jfr = bdp_jfr->p_jfr[idx];
    if (comp->has_rplc_jfc != 0 && v_cfg->shared.jfc != NULL) {
        bondp_jfc_t *bdp_rplc_jfc = CONTAINER_OF_FIELD(v_cfg->shared.jfc, bondp_jfc_t, v_jfc);
        p_cfg->shared.jfc = bdp_rplc_jfc->p_jfc[idx];
    } else {
        p_cfg->shared.jfc = NULL;
    }
    if (bdp_ctx->bonding_level == BONDP_BONDING_LEVEL_PORT) {
        p_cfg->id = 0;
    }
    return 0;
}

static int add_pjetty_mapping(bondp_comp_t *comp, urma_jetty_id_t id, bool *inserted)
{
    bondp_context_t *bdp_ctx = comp->bondp_ctx;

    pthread_rwlock_wrlock(&bdp_ctx->p_vjetty_id_table.lock);
    int ret = bdp_p_vjetty_id_table_add_without_lock(&bdp_ctx->p_vjetty_id_table, id, JETTY,
                                                     comp->v_jetty.jetty_id.id, comp);
    pthread_rwlock_unlock(&bdp_ctx->p_vjetty_id_table.lock);
    *inserted = ret == 0; /* A tolerated well-known ID collision owns no new mapping. */
    if (ret == BONDP_HASH_MAP_COLLIDE_ERROR &&
        comp->v_jetty.jetty_id.id > 0 && comp->v_jetty.jetty_id.id < BONDP_MAX_WELL_KNOWN_JETTY_ID) {
        return 0;
    }
    return ret == 0 ? 0 : -1;
}

static void del_pjetty_mapping(bondp_comp_t *comp, urma_jetty_id_t id)
{
    bondp_context_t *bdp_ctx = comp->bondp_ctx;

    pthread_rwlock_wrlock(&bdp_ctx->p_vjetty_id_table.lock);
    (void)bdp_p_vjetty_id_table_del_without_lock(&bdp_ctx->p_vjetty_id_table, id, JETTY);
    pthread_rwlock_unlock(&bdp_ctx->p_vjetty_id_table.lock);
}

static void mark_pjetty_cleanup_failed(bondp_comp_t *comp, uint32_t idx, urma_jetty_t *jetty)
{
    pthread_spin_lock(&comp->send_lock);
    comp->p_jetty[idx] = NULL;
    comp->retiring_pjetty[idx] = NULL;
    comp->quarantined_pjetty[idx] = jetty;
    comp->cleanup_failed[idx] = true;
    comp->create_in_progress[idx] = false;
    atomic_store(&comp->valid[idx], false);
    pjetty_set_state(comp, idx, BONDP_PJETTY_FAULTY);
    pthread_spin_unlock(&comp->send_lock);

    URMA_LOG_ERR("Cold/hot pjetty cleanup failed permanently, vjetty_id=%u, idx=%u.\n",
                 comp->v_jetty.jetty_id.id, idx);
}

/* A fault can arrive during demotion or creation. Commit HOT under the same
 * lock as fault publication, without holding it across provider calls. */
static int publish_hot(bondp_comp_t *comp, uint32_t idx, urma_jetty_t *new_jetty)
{
    pthread_spin_lock(&comp->send_lock);
    pthread_spin_lock(&comp->bondp_ctx->hc_state_lock);
    if (!bondp_recovery_current(comp, idx)) {
        /* HC only queues another failback for FAULTY slots. */
        pjetty_set_state(comp, idx, BONDP_PJETTY_FAULTY);
    }
    if (pjetty_state(comp, idx) != BONDP_PJETTY_COLD || pjetty_fault_retire_pending(comp, idx)) {
        pthread_spin_unlock(&comp->bondp_ctx->hc_state_lock);
        pthread_spin_unlock(&comp->send_lock);
        return -1;
    }
    if (new_jetty != NULL) {
        comp->p_jetty[idx] = new_jetty;
        comp->create_in_progress[idx] = false;
        atomic_store(&comp->pjettys_error_done[idx], 0);
        (void)atomic_fetch_and(&comp->fault_retire_unsafe_mask, ~pjetty_fault_retire_bit(idx));
    }
    atomic_store(&comp->valid[idx], true);
    pjetty_set_state(comp, idx, BONDP_PJETTY_HOT);
    pthread_spin_unlock(&comp->bondp_ctx->hc_state_lock);
    pthread_spin_unlock(&comp->send_lock);
    return 0;
}

/* Create the physical pjetty at idx and publish it as HOT. Caller must not hold
 * send_lock (urma_create_jetty may sleep). */
static int create_pjetty(bondp_comp_t *comp, uint32_t idx)
{
    bondp_context_t *bdp_ctx = comp->bondp_ctx;
    urma_jetty_cfg_t p_cfg;

    if (idx >= URMA_UBAGG_DEV_MAX_NUM || bdp_ctx->p_ctxs[idx] == NULL ||
        comp->cleanup_failed[idx] || comp->retiring_pjetty[idx] != NULL ||
        comp->quarantined_pjetty[idx] != NULL) {
        return -1;
    }
    if (build_pjetty_cfg(comp, idx, &p_cfg) != 0) {
        return -1;
    }
    if (!can_create_pjetty(comp)) {
        URMA_LOG_WARN("Skip cold/hot pjetty creation at physical limit, vjetty_id=%u, idx=%u.\n",
                      comp->v_jetty.jetty_id.id, idx);
        return -1;
    }

    comp->create_in_progress[idx] = true;
    urma_jetty_t *jetty = urma_create_jetty(bdp_ctx->p_ctxs[idx], &p_cfg);
    if (jetty == NULL) {
        comp->create_in_progress[idx] = false;
        URMA_LOG_ERR("Failed to create cold/hot pjetty, vjetty_id=%u, idx=%u.\n",
                     comp->v_jetty.jetty_id.id, idx);
        return -1;
    }
    jetty->jetty_cfg.user_ctx = (uint64_t)comp;

    bool inserted;
    if (add_pjetty_mapping(comp, jetty->jetty_id, &inserted) != 0 || publish_hot(comp, idx, jetty) != 0) {
        if (inserted) {
            del_pjetty_mapping(comp, jetty->jetty_id);
        }
        if (urma_delete_jetty(jetty) != URMA_SUCCESS) {
            mark_pjetty_cleanup_failed(comp, idx, jetty);
        } else {
            comp->create_in_progress[idx] = false;
        }
        return -1;
    }

    urma_jetty_id_t old_id = {0};
    bondp_sync_pjetty_mapping(comp, idx, &old_id);
    URMA_LOG_WARN("Cold/hot pjetty created, vjetty_id=%u, idx=%u, jetty_id=%u.\n",
                  comp->v_jetty.jetty_id.id, idx, jetty->jetty_id.id);
    return 0;
}

/* Retire the physical pjetty at idx. The pointer is cleared under send_lock
 * before drain so the data path never selects the retiring instance. A delete
 * failure is terminal for the slot and is never retried by the manager. */
static bondp_pjetty_retire_result_t retire_pjetty(bondp_comp_t *comp, uint32_t idx)
{
    const uint32_t need = PJETTY_SUSPEND_DONE | PJETTY_FLUSH_ERROR_DONE;
    urma_jetty_attr_t attr = {0};
    urma_jetty_t *old;
    int wait;

    if (idx >= URMA_UBAGG_DEV_MAX_NUM) {
        return BONDP_PJETTY_CLEANUP_FAILED_UNSAFE;
    }

    pthread_spin_lock(&comp->send_lock);
    old = comp->p_jetty[idx];
    comp->p_jetty[idx] = NULL;
    comp->retiring_pjetty[idx] = old;
    atomic_store(&comp->valid[idx], false);
    pthread_spin_unlock(&comp->send_lock);

    if (old == NULL) {
        return BONDP_PJETTY_RETIRED;
    }

    /* Flush and drain: trigger the hardware to report SUSPEND/FLUSH fake CRs
     * for every in-flight WR, and wait (bounded) for handle_fake_cr_with_store
     * to record them. Only then drop the id mapping and delete the jetty, so no
     * CR is left pointing at a removed local jetty.
     */
    attr.mask = JETTY_STATE;
    attr.state = URMA_JETTY_STATE_ERROR;
    (void)urma_modify_jetty(old, &attr);
    for (wait = 0; wait < BONDP_COLDHOT_DRAIN_TIMEOUT_MS; wait++) {
        if ((atomic_load(&comp->pjettys_error_done[idx]) & need) == need) {
            break;
        }
        (void)usleep(1000);
    }
    bool drained = wait < BONDP_COLDHOT_DRAIN_TIMEOUT_MS;
    if (!drained) {
        URMA_LOG_WARN("Cold/hot pjetty drain timeout, vjetty_id=%u, idx=%u, jetty_id=%u.\n",
                      comp->v_jetty.jetty_id.id, idx, old->jetty_id.id);
    }

    urma_jetty_id_t old_id = old->jetty_id;
    del_pjetty_mapping(comp, old_id);
    urma_status_t ret = urma_delete_jetty(old);
    bondp_sync_pjetty_mapping(comp, idx, &old_id);
    if (ret != URMA_SUCCESS) {
        URMA_LOG_WARN("Failed to delete cold/hot pjetty, vjetty_id=%u, idx=%u, jetty_id=%u.\n",
                      comp->v_jetty.jetty_id.id, idx, old_id.id);
        mark_pjetty_cleanup_failed(comp, idx, old);
        return drained ? BONDP_PJETTY_CLEANUP_FAILED_SAFE :
                         BONDP_PJETTY_CLEANUP_FAILED_UNSAFE;
    }
    pthread_spin_lock(&comp->send_lock);
    comp->retiring_pjetty[idx] = NULL;
    pthread_spin_unlock(&comp->send_lock);
    URMA_LOG_DEBUG("Cold/hot pjetty drained and deleted, vjetty_id=%u, idx=%u, jetty_id=%u.\n",
                   comp->v_jetty.jetty_id.id, idx, old_id.id);
    return BONDP_PJETTY_RETIRED;
}

int bondp_coldhot_activate_cold(bondp_comp_t *bdp_comp, uint32_t pjetty_idx)
{
    if (bdp_comp == NULL || pjetty_idx >= URMA_UBAGG_DEV_MAX_NUM) {
        return -1;
    }
    if (pjetty_state(bdp_comp, pjetty_idx) != BONDP_PJETTY_COLD ||
        pjetty_is_cleanup_failed(bdp_comp, pjetty_idx) ||
        bdp_comp->retiring_pjetty[pjetty_idx] != NULL) {
        return -1;
    }
    if (bdp_comp->p_jetty[pjetty_idx] == NULL) {
        return create_pjetty(bdp_comp, pjetty_idx);
    }
    return publish_hot(bdp_comp, pjetty_idx, NULL);
}

static bondp_pjetty_retire_result_t demote_hot(bondp_comp_t *comp, uint32_t idx)
{
    if (pjetty_state(comp, idx) != BONDP_PJETTY_HOT)
        return BONDP_PJETTY_RETIRED;

    /* Stop new sends, park the in-flight WRs so they can be replayed on the
     * remaining/new HOT, then flush/drain and delete the physical pjetty. A
     * COLD slot holds no jetty instance. */
    pthread_spin_lock(&comp->send_lock);
    atomic_store(&comp->valid[idx], false);
    pjetty_set_state(comp, idx, BONDP_PJETTY_COLD);
    pthread_spin_unlock(&comp->send_lock);
    bondp_coldhot_pending_idx(comp, idx);
    return retire_pjetty(comp, idx);
}

/* ------------------------------------------------------------------------- */
/* Event processing                                                          */

static bool has_usable_hot(const bondp_comp_t *comp)
{
    for (uint32_t n = 0; n < comp->enabled_count; ++n) {
        uint32_t idx = comp->enabled_indices[n];
        if (idx < URMA_UBAGG_DEV_MAX_NUM && pjetty_is_usable_hot(comp, idx)) {
            return true;
        }
    }
    return false;
}

static void replenish_hot(bondp_comp_t *comp)
{
    uint32_t target = bondp_coldhot_effective_cnt(comp);

    while (count_hot(comp) < target) {
        int cand = first_cold(comp);
        if (cand < 0) {
            break;
        }
        /* A fault during activation removes this candidate from first_cold(). */
        uint32_t idx = (uint32_t)cand;
        if (bondp_coldhot_activate_cold(comp, idx) != 0 &&
            (pjetty_state(comp, idx) != BONDP_PJETTY_FAULTY || pjetty_is_cleanup_failed(comp, idx))) {
            break;
        }
    }
}

static void process_fault(bondp_coldhot_event_t *ev)
{
    bondp_comp_t *comp = get_comp_ref(ev->bdp_ctx, ev->vjetty_id);
    if (comp == NULL) {
        return;
    }
    if (ev->pjetty_idx >= URMA_UBAGG_DEV_MAX_NUM) {
        goto OUT;
    }

    bool retire_needed = false;
    pthread_spin_lock(&comp->send_lock);
    if (pjetty_state(comp, ev->pjetty_idx) == BONDP_PJETTY_HOT) {
        /* Health and data path both set the barrier before posting FAULT. */
        bondp_coldhot_mark_fault_retire(comp, ev->pjetty_idx);
        atomic_store(&comp->valid[ev->pjetty_idx], false);
        pjetty_set_state(comp, ev->pjetty_idx, BONDP_PJETTY_FAULTY);
        retire_needed = true;
    } else if (!pjetty_fault_retire_pending(comp, ev->pjetty_idx) ||
               pjetty_fault_retire_unsafe(comp, ev->pjetty_idx)) {
        /* Ignore a duplicate after safe retirement with no late WRs, and keep
         * an unsafe retirement permanently blocked. */
        pthread_spin_unlock(&comp->send_lock);
        goto OUT;
    }
    pthread_spin_unlock(&comp->send_lock);

    if (retire_needed) {
        bondp_pjetty_retire_result_t retire_ret = retire_pjetty(comp, ev->pjetty_idx);
        if (retire_ret == BONDP_PJETTY_CLEANUP_FAILED_UNSAFE) {
            pthread_spin_lock(&comp->send_lock);
            (void)atomic_fetch_or(&comp->fault_retire_unsafe_mask,
                                  pjetty_fault_retire_bit(ev->pjetty_idx));
            pthread_spin_unlock(&comp->send_lock);
            goto OUT;
        }
    }

    pthread_spin_lock(&comp->send_lock);
    (void)atomic_fetch_and(&comp->fault_retire_unsafe_mask,
                           ~pjetty_fault_retire_bit(ev->pjetty_idx));
    (void)atomic_fetch_and(&comp->fault_retire_pending_mask,
                           ~pjetty_fault_retire_bit(ev->pjetty_idx));
    pthread_spin_unlock(&comp->send_lock);

    if (!bondp_coldhot_active(comp)) {
        goto OUT;
    }
    if (has_usable_hot(comp)) {
        bondp_coldhot_replay_pending(comp);
    }
    replenish_hot(comp);
    if (has_usable_hot(comp)) {
        bondp_coldhot_replay_pending(comp);
    }
OUT:
    put_comp_ref(comp);
}

static void process_failback(bondp_coldhot_event_t *ev)
{
    bondp_comp_t *comp = get_comp_ref(ev->bdp_ctx, ev->vjetty_id);
    if (comp == NULL || !bondp_coldhot_active(comp)) {
        put_comp_ref(comp);
        return;
    }
    uint32_t cand = ev->pjetty_idx;
    if (cand >= URMA_UBAGG_DEV_MAX_NUM) {
        goto OUT;
    }
    if (pjetty_is_cleanup_failed(comp, cand) || comp->retiring_pjetty[cand] != NULL) {
        goto OUT;
    }
    /* Never create a HOT pjetty for a port outside this vjetty's enabled set. */
    if (pjetty_priority(comp, cand) == UINT32_MAX) {
        goto OUT;
    }
    if (pjetty_state(comp, cand) == BONDP_PJETTY_HOT) {
        goto OUT;
    }
    /* A new fault may have arrived while failback was queued. */
    pthread_spin_lock(&ev->bdp_ctx->hc_state_lock);
    if (!bondp_recovery_current(comp, cand)) {
        pthread_spin_unlock(&ev->bdp_ctx->hc_state_lock);
        goto OUT;
    }
    if (pjetty_state(comp, cand) == BONDP_PJETTY_FAULTY) {
        pjetty_set_state(comp, cand, BONDP_PJETTY_COLD);
    }
    pthread_spin_unlock(&ev->bdp_ctx->hc_state_lock);
    if (pjetty_state(comp, cand) != BONDP_PJETTY_COLD) {
        goto OUT;
    }

    int low = -1;
    if (count_hot(comp) >= bondp_coldhot_effective_cnt(comp)) {
        int l = lowest_hot(comp);
        if (l < 0) {
            goto OUT;
        }
        /* Only swap when the recovered pjetty has strictly higher priority. */
        if (pjetty_priority(comp, cand) >= pjetty_priority(comp, (uint32_t)l)) {
            goto OUT;
        }
        low = l;
    }

    if (low >= 0) {
        bondp_pjetty_retire_result_t retire_ret = demote_hot(comp, (uint32_t)low);
        if (retire_ret == BONDP_PJETTY_CLEANUP_FAILED_UNSAFE) {
            goto OUT;
        }
    }
    if (has_usable_hot(comp)) {
        bondp_coldhot_replay_pending(comp);
    }
    if (bondp_coldhot_activate_cold(comp, cand) != 0) {
        /* The physical limit forced us to retire the old HOT first. */
        if (low < 0 || bondp_coldhot_activate_cold(comp, (uint32_t)low) != 0) {
            goto OUT;
        }
    }
    bondp_coldhot_replay_pending(comp);
OUT:
    put_comp_ref(comp);
}

static void process_reconcile(bondp_coldhot_event_t *ev)
{
    bondp_comp_t *comp = get_comp_ref(ev->bdp_ctx, ev->vjetty_id);
    /* The per-jetty HOT count only applies while cold/hot is enabled on the
     * context. Drop stale reconcile events otherwise. */
    if (comp == NULL || !bondp_coldhot_active(comp)) {
        put_comp_ref(comp);
        return;
    }

    uint32_t target = bondp_coldhot_effective_cnt(comp);
    uint32_t hot = count_hot(comp);
    while (hot > target) {
        int low = lowest_hot(comp);
        if (low < 0) {
            break;
        }
        if (demote_hot(comp, (uint32_t)low) == BONDP_PJETTY_CLEANUP_FAILED_UNSAFE) {
            goto OUT;
        }
        hot--;
    }
    if (has_usable_hot(comp)) {
        bondp_coldhot_replay_pending(comp);
    }
    replenish_hot(comp);
    bondp_coldhot_replay_pending(comp);
OUT:
    put_comp_ref(comp);
}

static void process_event(bondp_coldhot_event_t *ev)
{
    switch (ev->type) {
        case BONDP_COLDHOT_EV_FAULT:
            process_fault(ev);
            break;
        case BONDP_COLDHOT_EV_FAILBACK:
            process_failback(ev);
            break;
        case BONDP_COLDHOT_EV_RECONCILE:
            process_reconcile(ev);
            break;
        default:
            break;
    }
}

/* ------------------------------------------------------------------------- */
/* Thread + event queue                                                      */

static void *coldhot_thread_main(void *arg)
{
    int ret = pthread_setname_np(pthread_self(), BONDP_COLDHOT_THREAD_NAME);

    (void)arg;

    if (ret != 0) {
        URMA_LOG_WARN("Failed to set cold/hot manager thread name, ret: %d.\n", ret);
    }

    for (;;) {
        pthread_mutex_lock(&g_coldhot_lock);
        while (g_coldhot_running && ub_list_is_empty(&g_coldhot_events)) {
            (void)pthread_cond_wait(&g_coldhot_cond, &g_coldhot_lock);
        }
        if (!g_coldhot_running) {
            pthread_mutex_unlock(&g_coldhot_lock);
            break;
        }
        bondp_coldhot_event_t *ev = (bondp_coldhot_event_t *)ub_list_pop_front(&g_coldhot_events);
        /* Publish the in-flight context under the lock so cancel_ctx() can wait
         * for the manager to leave this context before tearing it down. */
        g_coldhot_processing_ctx = ev->bdp_ctx;
        pthread_mutex_unlock(&g_coldhot_lock);

        process_event(ev);

        pthread_mutex_lock(&g_coldhot_lock);
        g_coldhot_processing_ctx = NULL;
        (void)pthread_cond_broadcast(&g_coldhot_idle_cond);
        pthread_mutex_unlock(&g_coldhot_lock);
        free(ev);
    }
    return NULL;
}

int bondp_coldhot_start(void)
{
    int ret = 0;

    pthread_mutex_lock(&g_coldhot_lock);
    if (g_coldhot_running) {
        pthread_mutex_unlock(&g_coldhot_lock);
        return 0;
    }
    if (!g_coldhot_list_inited) {
        ub_list_init(&g_coldhot_events);
        g_coldhot_list_inited = true;
    }
    g_coldhot_running = true;
    ret = pthread_create(&g_coldhot_thread, NULL, coldhot_thread_main, NULL);
    if (ret != 0) {
        g_coldhot_running = false;
        pthread_mutex_unlock(&g_coldhot_lock);
        URMA_LOG_ERR("Failed to create cold/hot manager thread, ret=%d.\n", ret);
        return -ret;
    }
    g_coldhot_started = true;
    pthread_mutex_unlock(&g_coldhot_lock);
    return 0;
}

void bondp_coldhot_stop(void)
{
    pthread_mutex_lock(&g_coldhot_lock);
    if (!g_coldhot_started) {
        pthread_mutex_unlock(&g_coldhot_lock);
        return;
    }
    g_coldhot_running = false;
    (void)pthread_cond_broadcast(&g_coldhot_cond);
    pthread_mutex_unlock(&g_coldhot_lock);

    (void)pthread_join(g_coldhot_thread, NULL);

    pthread_mutex_lock(&g_coldhot_lock);
    bondp_coldhot_event_t *ev = NULL;
    bondp_coldhot_event_t *next = NULL;
    if (g_coldhot_list_inited) {
        UB_LIST_FOR_EACH_SAFE (ev, next, node, &g_coldhot_events) {
            ub_list_remove(&ev->node);
            free(ev);
        }
    }
    g_coldhot_started = false;
    pthread_mutex_unlock(&g_coldhot_lock);
}

static bondp_coldhot_event_t *alloc_event(bondp_coldhot_ev_type_t type,
                                          bondp_context_t *bdp_ctx,
                                          uint32_t vjetty_id, uint32_t pjetty_idx)
{
    /* Context teardown: drop late events instead of queueing them against a
     * context that is about to be freed. */
    if (bdp_ctx == NULL || atomic_load(&bdp_ctx->coldhot_canceling)) {
        return NULL;
    }
    if (bondp_coldhot_start() != 0) {
        return NULL;
    }

    bondp_coldhot_event_t *ev = (bondp_coldhot_event_t *)calloc(1, sizeof(*ev));
    if (ev == NULL) {
        return NULL;
    }
    ev->type = type;
    ev->bdp_ctx = bdp_ctx;
    ev->vjetty_id = vjetty_id;
    ev->pjetty_idx = pjetty_idx;
    return ev;
}

int bondp_coldhot_submit_event(struct bondp_coldhot_event *event)
{
    bondp_coldhot_event_t *ev = event;
    if (ev == NULL) {
        return -1;
    }
    pthread_mutex_lock(&g_coldhot_lock);
    if (!g_coldhot_running) {
        pthread_mutex_unlock(&g_coldhot_lock);
        free(ev);
        return -1;
    }
    ub_list_push_back(&g_coldhot_events, &ev->node);
    (void)pthread_cond_signal(&g_coldhot_cond);
    pthread_mutex_unlock(&g_coldhot_lock);
    return 0;
}

static int post_event(bondp_coldhot_ev_type_t type, bondp_context_t *bdp_ctx,
                      uint32_t vjetty_id, uint32_t pjetty_idx)
{
    bondp_coldhot_event_t *ev = alloc_event(type, bdp_ctx, vjetty_id, pjetty_idx);
    if (ev == NULL) {
        return -1;
    }
    return bondp_coldhot_submit_event(ev);
}

struct bondp_coldhot_event *bondp_coldhot_alloc_fault_event(
    bondp_context_t *bdp_ctx, uint32_t vjetty_id, uint32_t pjetty_idx)
{
    return alloc_event(BONDP_COLDHOT_EV_FAULT, bdp_ctx, vjetty_id, pjetty_idx);
}

int bondp_coldhot_post_fault(bondp_context_t *bdp_ctx, uint32_t vjetty_id, uint32_t pjetty_idx)
{
    return post_event(BONDP_COLDHOT_EV_FAULT, bdp_ctx, vjetty_id, pjetty_idx);
}

int bondp_coldhot_post_failback(bondp_context_t *bdp_ctx, uint32_t vjetty_id, uint32_t pjetty_idx)
{
    return post_event(BONDP_COLDHOT_EV_FAILBACK, bdp_ctx, vjetty_id, pjetty_idx);
}

int bondp_coldhot_post_reconcile(bondp_context_t *bdp_ctx, uint32_t vjetty_id)
{
    return post_event(BONDP_COLDHOT_EV_RECONCILE, bdp_ctx, vjetty_id, 0);
}

void bondp_coldhot_cancel_ctx(bondp_context_t *bdp_ctx)
{
    if (bdp_ctx == NULL) {
        return;
    }
    /* Reject any event posted from now on, then drop queued ones and wait for
     * the in-flight one (if any) before the caller frees bdp_ctx/p_ctxs. */
    atomic_store(&bdp_ctx->coldhot_canceling, true);
    pthread_mutex_lock(&g_coldhot_lock);
    /* Drop every queued event for this context and wait until an already
     * running event for it has left. The context teardown frees bdp_ctx and
     * its p_ctxs right after this returns, so the manager must not touch them.
     */
    for (;;) {
        if (g_coldhot_list_inited) {
            bondp_coldhot_event_t *ev = NULL;
            bondp_coldhot_event_t *next = NULL;
            UB_LIST_FOR_EACH_SAFE (ev, next, node, &g_coldhot_events) {
                if (ev->bdp_ctx != bdp_ctx) {
                    continue;
                }
                ub_list_remove(&ev->node);
                free(ev);
            }
        }
        if (g_coldhot_processing_ctx != bdp_ctx) {
            break;
        }
        (void)pthread_cond_wait(&g_coldhot_idle_cond, &g_coldhot_lock);
    }
    pthread_mutex_unlock(&g_coldhot_lock);
}
