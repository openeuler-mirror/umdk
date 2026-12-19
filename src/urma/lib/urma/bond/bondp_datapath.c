/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 * Description: Bond datapth ops implementation file
 * Author: Ma Chuan
 * Create: 2025-02-19
 * Note:
 * History: 2025-02-19   Create File
 */

#include <stdlib.h>
#include <threads.h>

#include "bondp_connection.h"
#include "bondp_context_table.h"
#include "bondp_cp_coldhot.h"
#include "bondp_cp_tjetty.h"
#include "bondp_datapath_convert.h"
#include "bondp_datapath_schedule.h"
#include "bondp_dp_failback.h"
#include "bondp_dp_health.h"
#include "bondp_dp_rnr_retry.h"
#include "bondp_provider_ops.h"
#include "bondp_types.h"
#include "ub_get_clock.h"
#include "urma_api.h"
#include "urma_log.h"
#include "urma_private.h"
#include "urma_provider.h"
#include "urma_ubagg.h"

#include "bondp_datapath.h"

#define BONDP_POST_SEND_MAX_RETRY   3
/* Max consecutive fast returns before forcing a full scan */
#define BONDP_FAST_RETURN_THRESHOLD 64

bool bondp_jetty_is_available(const urma_jetty_t *jetty)
{
    if (jetty == NULL || jetty->urma_ctx == NULL || jetty->urma_ctx->dev == NULL ||
        !urma_is_bonding_dev(jetty->urma_ctx->dev->name)) {
        return false;
    }

    const bondp_comp_t *comp = CONTAINER_OF_FIELD(jetty, bondp_comp_t, v_jetty);
    /* With AUTO_SKIP_FAULTY active (RM Jetty + balance + enabled), a context
     * BAD port does not make the jetty usable. */
    bool auto_skip_active = bondp_jetty_auto_skip_active(comp);
    bool coldhot_active = bondp_coldhot_active(comp);
    for (uint32_t i = 0; i < URMA_UBAGG_DEV_MAX_NUM; i++) {
        /*
         * hc_valid is set after a rebuilt path passes health checking.  The
         * next post will call try_failback() and promote it to valid, so the
         * virtual jetty is already usable before that first post.
         */
        if (comp->p_jetty[i] != NULL &&
            (atomic_load(&comp->valid[i]) || atomic_load(&comp->hc_valid[i])) &&
            !(auto_skip_active && atomic_load(&comp->bondp_ctx->port_status_bad[i])) &&
            (!coldhot_active || atomic_load(&comp->pjetty_state[i]) == BONDP_PJETTY_HOT)) {
            return true;
        }
    }
    /* A healthy COLD standby that can still be promoted means the jetty is
     * recoverable: the data path will park WRs and the manager will promote it.
     */
    if (coldhot_active && bondp_coldhot_has_cold(comp))
        return true;
    return false;
}

bondp_port_id_t bondp_get_cr_local_port_id(const urma_cr_t *cr)
{
    if (cr == NULL) {
        bondp_port_id_t invalid_id = {.value = UINT16_MAX};
        return invalid_id;
    }

    uint32_t port_idx = bondp_get_cr_port_idx(cr);
    if (port_idx == UINT32_MAX) {
        bondp_port_id_t invalid_id = {.value = UINT16_MAX};
        return invalid_id;
    }
    return bondp_active_index_to_port_id(port_idx);
}

static urma_jetty_id_t *get_comp_urma_jetty_id(bondp_comp_t *bdp_comp)
{
    switch (bdp_comp->comp_type) {
        case BONDP_COMP_JFS:
            return &bdp_comp->v_jfs.jfs_id;
        case BONDP_COMP_JETTY:
            return &bdp_comp->v_jetty.jetty_id;
        case BONDP_COMP_JFR:
            return &bdp_comp->v_jfr.jfr_id;
        default:
            URMA_LOG_ERR_RL("Failed to get_comp_urma_jetty, Invalid type=%d\n", bdp_comp->comp_type);
            return NULL;
    }
}

static wr_buf_t *get_recv_wr_buf(bondp_comp_t *bdp_comp)
{
    if (bdp_comp == NULL) {
        return NULL;
    }
    if (bdp_comp->comp_type == BONDP_COMP_JETTY) {
        urma_jfr_t *jfr = bdp_comp->v_jetty.jetty_cfg.shared.jfr;
        if (jfr == NULL) {
            URMA_LOG_ERR_RL("JETTY shared jfr is NULL\n");
            return NULL;
        }
        bondp_comp_t *bdp_jfr = CONTAINER_OF_FIELD(jfr, bondp_comp_t, v_jfr);
        return &bdp_jfr->recv_wr_buf;
    } else if (bdp_comp->comp_type == BONDP_COMP_JFR) {
        return &bdp_comp->recv_wr_buf;
    }
    return NULL;
}

static bondp_comp_t *get_recv_count_comp(bondp_comp_t *recv_comp)
{
    if (recv_comp == NULL) {
        return NULL;
    }
    if (recv_comp->comp_type == BONDP_COMP_JETTY && recv_comp->v_jetty.jetty_cfg.shared.jfr != NULL) {
        return CONTAINER_OF_FIELD(recv_comp->v_jetty.jetty_cfg.shared.jfr, bondp_comp_t, v_jfr);
    }
    return recv_comp;
}

static urma_status_t comp_post_send(bondp_comp_t *comp, uint32_t send_idx, uint32_t target_idx,
                                    urma_jfs_wr_t *send_wr, urma_jfs_wr_t **bad_wr, int wr_count)
{
    urma_status_t ret;
    if (comp->comp_type == BONDP_COMP_JETTY) {
        ret = urma_post_jetty_send_wr(comp->p_jetty[send_idx], send_wr, bad_wr);
    } else if (comp->comp_type == BONDP_COMP_JFS) {
        ret = urma_post_jfs_wr(comp->p_jfs[send_idx], send_wr, bad_wr);
    } else {
        URMA_LOG_ERR_RL("Invalid post jfs wr type=%d\n", comp->comp_type);
        ret = URMA_EINVAL;
    }
    if (ret == URMA_SUCCESS) {
        atomic_fetch_add(&comp->sqe_cnt[send_idx][target_idx], wr_count);
    } else {
        URMA_LOG_ERR_RL("Bondp post send failed, ret=%d\n", ret);
    }
    return ret;
}

static urma_status_t comp_post_recv(bondp_comp_t *comp, uint32_t recv_idx, urma_jfr_wr_t *recv_wr,
                                    urma_jfr_wr_t **bad_wr, int wr_count)
{
    if (bad_wr != NULL) {
        *bad_wr = NULL;
    }
    urma_status_t ret;

    if (comp->comp_type == BONDP_COMP_JETTY) {
        ret = urma_post_jetty_recv_wr(comp->p_jetty[recv_idx], recv_wr, bad_wr);
    } else if (comp->comp_type == BONDP_COMP_JFR) {
        ret = urma_post_jfr_wr(comp->p_jfr[recv_idx], recv_wr, bad_wr);
    } else {
        URMA_LOG_ERR_RL("Invalid post jfr wr type=%d\n", comp->comp_type);
        ret = URMA_EINVAL;
    }
    uint32_t *rqe_cnt = get_recv_count_comp(comp)->rqe_cnt;
    if (ret == URMA_SUCCESS) {
        rqe_cnt[recv_idx] += wr_count;
    }
    return ret;
}

static uint32_t bondp_get_max_recv_sge(const bondp_comp_t *bdp_comp)
{
    /* The shared-JFR contract is guaranteed by the caller/core; only the NULL
     * case is guarded here so the fallback below stays defined. */
    if (bdp_comp->comp_type == BONDP_COMP_JETTY && bdp_comp->v_jetty.jetty_cfg.shared.jfr != NULL) {
        bondp_comp_t *bdp_jfr = CONTAINER_OF_FIELD(bdp_comp->v_jetty.jetty_cfg.shared.jfr, bondp_comp_t, v_jfr);
        return bdp_jfr->max_recv_sge;
    }
    return bdp_comp->max_recv_sge;
}

static urma_status_t post_send_check_jfs_wr_valid(const bondp_comp_t *bdp_send_comp, const urma_jfs_wr_t *wr)
{
    uint32_t max_jfs_sge = bdp_send_comp->max_send_sge;
    uint32_t max_jfs_rsge = bdp_send_comp->max_send_rsge;

    switch (wr->opcode) {
        case URMA_OPC_SEND:
        case URMA_OPC_SEND_IMM:
        case URMA_OPC_SEND_INVALIDATE:
            /* No need to reject zero-SGE SEND; underlying hardware may support it. */
            if (wr->send.src.num_sge != 0 && wr->send.src.sge == NULL) {
                URMA_LOG_ERR_RL("when set send_wr, num_sge is nonzero but sge is NULL.\n");
                return URMA_EINVAL;
            }
            if (max_jfs_sge < wr->send.src.num_sge) {
                URMA_LOG_ERR_RL("The number of sge %u is greater than the maximum supported=%u by the device.\n",
                                wr->send.src.num_sge, max_jfs_sge);
                return URMA_EINVAL;
            }
            break;
        case URMA_OPC_WRITE:
        case URMA_OPC_WRITE_IMM:
        case URMA_OPC_WRITE_NOTIFY:
        case URMA_OPC_READ:
            /* It must be verified; otherwise, udma will cause a segmentation fault. */
            if (wr->rw.src.num_sge == 0 || wr->rw.dst.num_sge == 0 ||
                wr->rw.src.sge == NULL || wr->rw.dst.sge == NULL) {
                URMA_LOG_ERR_RL("when set write_wr, either of src/dst num_sge/sge has been set zero or NULL.\n");
                return URMA_EINVAL;
            }
            /* The limitation of rsge is the number of *remote sge* that can be accessed,
               whether for write or read operations. */
            if (wr->opcode == URMA_OPC_READ) {
                if (max_jfs_rsge < wr->rw.src.num_sge) {
                    URMA_LOG_ERR_RL("The number of remote sge %u is greater than the maximum supported=%u"
                                    " by the device.\n",
                                    wr->rw.src.num_sge, max_jfs_rsge);
                    return URMA_EINVAL;
                }
                if (max_jfs_sge < wr->rw.dst.num_sge) {
                    URMA_LOG_ERR_RL("The number of local sge %u is greater than the maximum supported=%u"
                                    " by the device.\n",
                                    wr->rw.dst.num_sge, max_jfs_sge);
                    return URMA_EINVAL;
                }
            } else {
                if (max_jfs_sge < wr->rw.src.num_sge) {
                    URMA_LOG_ERR_RL("The number of local sge %u is greater than the maximum supported=%u"
                                    " by the device.\n",
                                    wr->rw.src.num_sge, max_jfs_sge);
                    return URMA_EINVAL;
                }
                if (max_jfs_rsge < wr->rw.dst.num_sge) {
                    URMA_LOG_ERR_RL("The number of remote sge %u is greater than the maximum supported=%u"
                                    " by the device.\n",
                                    wr->rw.dst.num_sge, max_jfs_rsge);
                    return URMA_EINVAL;
                }
            }
            break;
        case URMA_OPC_CAS:
            /* It must be verified; otherwise, udma will cause a segmentation fault. */
            if (wr->cas.src == NULL || wr->cas.dst == NULL) {
                URMA_LOG_ERR_RL("when set cas_wr, either src or dst is NULL.\n");
                return URMA_EINVAL;
            }
            break;
        case URMA_OPC_FADD:
            /* It must be verified; otherwise, udma will cause a segmentation fault. */
            if (wr->faa.src == NULL || wr->faa.dst == NULL) {
                URMA_LOG_ERR_RL("when set faa_wr, either src or dst is NULL.\n");
                return URMA_EINVAL;
            }
            break;
        default:
            break;
    }
    return URMA_SUCCESS;
}

static urma_status_t check_tseg_not_deleting(const urma_sge_t *sge, uint32_t num_sge)
{
    for (uint32_t i = 0; i < num_sge; i++) {
        urma_target_seg_t *tseg = sge[i].tseg;
        if (tseg == NULL || tseg->token_id == NULL) {
            continue;
        }
        bondp_tseg_t *bdp_seg = CONTAINER_OF_FIELD(tseg, bondp_tseg_t, v_tseg);
        if (atomic_load(&bdp_seg->deleting)) {
            URMA_LOG_ERR_RL("seg is being unregistered, reject post. token_id=%u\n",
                            tseg->seg.token_id);
            return URMA_EAGAIN;
        }
    }
    return URMA_SUCCESS;
}

static urma_status_t check_wr_tseg_not_deleting(const urma_jfs_wr_t *wr)
{
    urma_status_t ret;
    switch (wr->opcode) {
        case URMA_OPC_SEND:
        case URMA_OPC_SEND_IMM:
        case URMA_OPC_SEND_INVALIDATE:
            if (wr->send.src.sge != NULL) {
                ret = check_tseg_not_deleting(wr->send.src.sge, wr->send.src.num_sge);
                if (ret != URMA_SUCCESS) {
                    return ret;
                }
            }
            return URMA_SUCCESS;
        case URMA_OPC_WRITE:
        case URMA_OPC_WRITE_IMM:
        case URMA_OPC_WRITE_NOTIFY:
        case URMA_OPC_READ:
            ret = check_tseg_not_deleting(wr->rw.src.sge, wr->rw.src.num_sge);
            if (ret != URMA_SUCCESS) {
                return ret;
            }
            return check_tseg_not_deleting(wr->rw.dst.sge, wr->rw.dst.num_sge);
        case URMA_OPC_CAS:
            if (wr->cas.src != NULL) {
                ret = check_tseg_not_deleting(wr->cas.src, 1);
                if (ret != URMA_SUCCESS) {
                    return ret;
                }
            }
            if (wr->cas.dst != NULL) {
                return check_tseg_not_deleting(wr->cas.dst, 1);
            }
            return URMA_SUCCESS;
        case URMA_OPC_FADD:
            if (wr->faa.src != NULL) {
                ret = check_tseg_not_deleting(wr->faa.src, 1);
                if (ret != URMA_SUCCESS) {
                    return ret;
                }
            }
            if (wr->faa.dst != NULL) {
                return check_tseg_not_deleting(wr->faa.dst, 1);
            }
            return URMA_SUCCESS;
        default:
            return URMA_SUCCESS;
    }
}

static urma_status_t post_send_check_valid(bondp_comp_t *bdp_send_comp, const urma_jfs_wr_t *wr)
{
    if (wr->tjetty == NULL) {
        URMA_LOG_ERR_RL("Invalid wr->tjetty: NULL\n");
        return URMA_EINVAL;
    }
    urma_status_t ret = post_send_check_jfs_wr_valid(bdp_send_comp, wr);
    if (ret != URMA_SUCCESS) {
        return ret;
    }
    if (wr->flag.bs.has_drv_ext) {
        bondp_jfs_wr_t *bwr = CONTAINER_OF_FIELD(wr, bondp_jfs_wr_t, base);
        if (bwr->src_chip_id < BONDP_CHIP_ID_MIN || bwr->src_chip_id > BONDP_CHIP_ID_MAX ||
            bwr->dst_chip_id < BONDP_CHIP_ID_MIN || bwr->dst_chip_id > BONDP_CHIP_ID_MAX) {
            URMA_LOG_ERR_RL("Invalid src_chip_id=%u or dst_chip_id=%u.\n", bwr->src_chip_id, bwr->dst_chip_id);
            return URMA_EINVAL;
        }
    }
    return URMA_SUCCESS;
}

static urma_status_t post_send_check_wr_list_valid(bondp_comp_t *bdp_send_comp, const urma_jfs_wr_t *wr,
                                                   urma_jfs_wr_t **bad_wr, int *wr_total)
{
    urma_status_t ret = URMA_SUCCESS;
    urma_jfs_wr_t *cur = (urma_jfs_wr_t *)wr;
    int count = 0;

    if (bdp_send_comp->comp_type != BONDP_COMP_JFS && bdp_send_comp->comp_type != BONDP_COMP_JETTY) {
        URMA_LOG_ERR_RL("Try to call post_send api by invalid comp_type=%d\n", bdp_send_comp->comp_type);
        *bad_wr = (urma_jfs_wr_t *)wr;
        return URMA_EINVAL;
    }

    while (cur != NULL) {
        ret = post_send_check_valid(bdp_send_comp, cur);
        if (ret != URMA_SUCCESS) {
            *bad_wr = cur;
            return ret;
        }
        cur = cur->next;
        count++;
    }

    *wr_total = count;
    return URMA_SUCCESS;
}

static urma_status_t schedule_send_wr(const urma_jfs_wr_t *wr, bondp_comp_t *bdp_comp,
                                      uint32_t *send_idx, uint32_t *target_idx, const bondp_wr_hint_t *hint)
{
    /* A hint with a full dst triple pins the remote port; only the local egress
     * is scheduled. Resolve the remote id by pure coordinate math: the local end
     * may have no port configured at the symmetric slot, reachability is checked
     * against the target jetty path table by schedule_send_fixed. */
    if (hint != NULL) {
        uint32_t fixed_target_idx = 0;
        if (convert_remote_bond_port_id_to_active_index(hint->remote_id, &fixed_target_idx) != 0) {
            URMA_LOG_ERR("Invalid dst_port_id: chip=%u die=%u port=%u\n",
                         hint->remote_id.bs.chip_id, hint->remote_id.bs.die_id, hint->remote_id.bs.port_idx);
            /* Static coordinate error: retrying cannot help. */
            return URMA_EINVAL;
        }
        *target_idx = fixed_target_idx;
        return schedule_send_fixed(wr->tjetty, bdp_comp, fixed_target_idx, send_idx);
    }
    if (!wr->flag.bs.has_drv_ext) {
        return schedule_send(wr->tjetty, bdp_comp, send_idx, target_idx, NULL);
    }
    bondp_jfs_wr_t *bwr = CONTAINER_OF_FIELD(wr, bondp_jfs_wr_t, base);
    bondp_chip_id_info_t info = {.src_chip_id = bwr->src_chip_id, .dst_chip_id = bwr->dst_chip_id};
    return schedule_send(wr->tjetty, bdp_comp, send_idx, target_idx, &info);
}

/*
 * Steady-state fast path (lock-free): hc_valid[] is published (false -> true)
 * only after health probes confirm a rebuilt pjetty path. On the vast majority
 * of posts no failback is ready, so probe the flags with plain loads and let
 * try_failback() skip send_lock entirely. A health-check recovery that becomes
 * visible right after this check is picked up by the next post.
 */
static void failback_resend_wr(bondp_comp_t *bdp_comp, jfs_wr_entry_t *resend_wr_entry,
                               uint32_t *moved_mask)
{
    if (resend_wr_entry->entry_type != WR_BUF_ENTRY_JFS ||
        resend_wr_entry->bdp_comp != bdp_comp ||
        resend_wr_entry->fixed_port) {
        return;
    }
    const uint64_t resend_wr_id = resend_wr_entry->wr_id;

    uint32_t old_send_idx = resend_wr_entry->send_idx;
    uint32_t old_target_idx = resend_wr_entry->target_idx;
    uint32_t target_vjetty_id = resend_wr_entry->target_vjetty->v_tjetty.id.id;
    uint32_t new_send_idx = BONDP_INVALID_IDX;
    uint32_t new_target_idx = BONDP_INVALID_IDX;

    if (schedule_send(&resend_wr_entry->target_vjetty->v_tjetty, bdp_comp,
                      &new_send_idx, &new_target_idx, NULL) != 0) {
        URMA_LOG_DEBUG_RL("Skip failback resend on post, no valid route for wr_id=%lu, "
                          "vjetty_id=%u, tjetty_id=%u, from=[%u, %u]\n",
                          resend_wr_id, bdp_comp->v_jetty.jetty_id.id,
                          target_vjetty_id, old_send_idx, old_target_idx);
        return;
    }

    if (old_send_idx == new_send_idx && old_target_idx == new_target_idx) {
        return;
    }

    atomic_fetch_sub(&bdp_comp->sqe_cnt[old_send_idx][old_target_idx], 1);
    if (bondp_resend_jfs_wr(bdp_comp, resend_wr_entry, new_send_idx, new_target_idx) != 0) {
        URMA_LOG_ERR_RL("Failed failback resend on post, wr_id=%lu, vjetty_id=%u, tjetty_id=%u, "
                        "from=[%u, %u], to=[%u, %u]\n",
                        resend_wr_id, bdp_comp->v_jetty.jetty_id.id,
                        target_vjetty_id, old_send_idx, old_target_idx, new_send_idx, new_target_idx);
        return;
    }
    /* Record the local port the WR migrated off: its pjetty still holds the
     * stale (non-retracted) copy of the WR. */
    *moved_mask |= 1U << old_send_idx;
}

/* release_on_error == false: see bondp_resend_jfs_wr_impl. */
static int bondp_resend_jfs_wr_impl(bondp_comp_t *bdp_comp, jfs_wr_entry_t *wr_entry,
                                    uint32_t send_idx, uint32_t target_idx, bool release_on_error);

/*
 * A pinned WR is exempt from the failback resend and may still be in flight
 * on a vacated egress although the target port it is pinned to is healthy;
 * the rebuild would flush it with an error CQE. Move each such WR to another
 * local exit that still reaches the pinned target (same as the failover
 * resend). A WR that cannot be moved (no reachable exit, or the resend itself
 * fails) stays on the vacated pjetty: its completion or the rebuild flush
 * then still reaches the caller through the normal completion handling.
 */
static void failback_move_pinned_wrs(bondp_comp_t *bdp_comp, uint32_t moved_mask)
{
    for (uint32_t i = 0; i < bdp_comp->send_wr_buf.max_wr_num; ++i) {
        jfs_wr_entry_t *wr_entry = (jfs_wr_entry_t *)__wr_buf_idx(&bdp_comp->send_wr_buf, i);
        /* An entry waiting for a software RNR retry has no copy in flight (the
         * hardware consumed it and the peer reported RNR); it already left the
         * old egress accounting and its retry worker picks the egress. Moving
         * it here would double-decrement and bypass the retry delay. */
        if (wr_entry->entry_type != WR_BUF_ENTRY_JFS ||
            wr_entry->bdp_comp != bdp_comp ||
            !wr_entry->fixed_port ||
            wr_entry->rnr_retry_pending ||
            (moved_mask & (1U << wr_entry->send_idx)) == 0) {
            continue;
        }
        const uint64_t wr_id = wr_entry->wr_id;
        const uint32_t old_send_idx = wr_entry->send_idx;
        const uint32_t old_target_idx = wr_entry->target_idx;
        const uint32_t target_vjetty_id = wr_entry->target_vjetty->v_tjetty.id.id;
        uint32_t new_send_idx = BONDP_INVALID_IDX;
        /* The vacated egress is invalid already, so a hit is another exit. */
        if (schedule_send_fixed(&wr_entry->target_vjetty->v_tjetty, bdp_comp,
                                old_target_idx, &new_send_idx) != 0) {
            URMA_LOG_DEBUG("No exit reaches the pinned target before vacated pjetty rebuild, "
                           "wr_id=%lu, vjetty_id=%u, tjetty_id=%u, path=[%u, %u]\n",
                           wr_id, bdp_comp->v_jetty.jetty_id.id, target_vjetty_id,
                           old_send_idx, old_target_idx);
            continue;
        }
        atomic_fetch_sub(&bdp_comp->sqe_cnt[old_send_idx][old_target_idx], 1);
        if (bondp_resend_jfs_wr_impl(bdp_comp, wr_entry, new_send_idx,
                                     old_target_idx, false) != 0) {
            /* Keep the entry (and its old path accounting) so the copy still
             * in flight on the vacated pjetty reports its completion or the
             * rebuild flush through the normal completion handling. */
            atomic_fetch_add(&bdp_comp->sqe_cnt[old_send_idx][old_target_idx], 1);
            URMA_LOG_ERR("Failed to move pinned wr off vacated pjetty, wr_id=%lu, "
                         "vjetty_id=%u, tjetty_id=%u, from=[%u, %u], to=[%u, %u]\n",
                         wr_id, bdp_comp->v_jetty.jetty_id.id, target_vjetty_id,
                         old_send_idx, old_target_idx, new_send_idx, old_target_idx);
            continue;
        }
        URMA_LOG_WARN("Moved pinned wr off vacated pjetty before rebuild, wr_id=%lu, "
                      "vjetty_id=%u, tjetty_id=%u, from=[%u, %u], to=[%u, %u]\n",
                      wr_id, bdp_comp->v_jetty.jetty_id.id, target_vjetty_id,
                      old_send_idx, old_target_idx, new_send_idx, old_target_idx);
    }
}

/*
 * active_backup only: a failback resend does not retract the original WR
 * already posted on the vacated backup pjetty, so its jfs still holds the
 * stale copies until they complete. If the restored primary fails again
 * before that, the failover resends would double the backup jfs occupancy
 * and overflow it. Invalidate the vacated backup and rebuild its pjetty on
 * the worker (delay 0: the device itself is healthy) to flush the stale
 * copies. The task is flagged backup_rebuild so the mark-done step silently
 * republishes a still-healthy backup without another probe. Balance mode
 * is unchanged. A pinned WR still in flight on a vacated
 * egress is moved out first (failback_move_pinned_wrs), so only an
 * unrescuable one sees the rebuild flush.
 */
static void failback_rebuild_vacated_pjetty(bondp_comp_t *bdp_comp, uint32_t moved_mask)
{
    for (uint32_t idx = 0; idx < URMA_UBAGG_DEV_MAX_NUM; ++idx) {
        if ((moved_mask & (1U << idx)) == 0) {
            continue;
        }
        atomic_store(&bdp_comp->valid[idx], false);
    }

    failback_move_pinned_wrs(bdp_comp, moved_mask);

    for (uint32_t idx = 0; idx < URMA_UBAGG_DEV_MAX_NUM; ++idx) {
        if ((moved_mask & (1U << idx)) == 0) {
            continue;
        }
        int ret = bondp_fb_add_task(bdp_comp->bondp_ctx, bdp_comp->v_jetty.jetty_id.id, idx, 0, true);
        if (ret != 0 && ret != -EEXIST) {
            /* Restore only if still healthy. -EEXIST leaves this to the existing task. */
            (void)bondp_fb_restore_path(bdp_comp, idx);
            URMA_LOG_WARN_RL("Failed to add backup rebuild task after failback, vjetty_id=%u, "
                             "pjetty_idx=%u, ret=%d\n",
                             bdp_comp->v_jetty.jetty_id.id, idx, ret);
            continue;
        }
        URMA_LOG_DEBUG_RL("Failback vacated backup path, schedule pjetty rebuild, vjetty_id=%u, "
                          "local_idx=%u\n",
                          bdp_comp->v_jetty.jetty_id.id, idx);
    }
}

static void try_failback(bondp_comp_t *bdp_comp)
{
    /* Cold/hot standby owns failback through the manager thread. */
    if (bondp_coldhot_active(bdp_comp)) {
        return;
    }
    if (!bondp_fb_need_switch_path(bdp_comp)) {
        return;
    }

    pthread_spin_lock(&bdp_comp->send_lock);

    if (bondp_fb_switch_path(bdp_comp) == 0) {
        pthread_spin_unlock(&bdp_comp->send_lock);
        return;
    }

    uint32_t moved_mask = 0;
    for (uint32_t i = 0; i < bdp_comp->send_wr_buf.max_wr_num; ++i) {
        jfs_wr_entry_t *wr_entry = (jfs_wr_entry_t *)__wr_buf_idx(&bdp_comp->send_wr_buf, i);
        if (wr_entry->entry_type != WR_BUF_ENTRY_JFS) {
            continue;
        }
        failback_resend_wr(bdp_comp, wr_entry, &moved_mask);
    }

    if (bdp_comp->bondp_ctx->bonding_mode == BONDP_BONDING_MODE_ACTIVE_BACKUP) {
        failback_rebuild_vacated_pjetty(bdp_comp, moved_mask);
    }
    pthread_spin_unlock(&bdp_comp->send_lock);
}

static int translate_send_bad_wr(const urma_jfs_wr_t *prealloc_wr_list, urma_jfs_wr_t *wr,
                                 const urma_jfs_wr_t *bad_pwr, urma_jfs_wr_t **bad_wr)
{
    if (bad_wr == NULL) {
        return 0;
    }

    int bad_idx = 0;
    const urma_jfs_wr_t *pwr = prealloc_wr_list;
    urma_jfs_wr_t *vwr = wr;
    while (pwr != NULL && pwr != bad_pwr) {
        bad_idx++;
        pwr = pwr->next;
        if (vwr != NULL) {
            vwr = vwr->next;
        }
    }
    if (pwr == NULL) {
        URMA_LOG_ERR_RL("Failed to locate send bad_wr in the physical WR list.\n");
        *bad_wr = wr;
        return 0;
    }

    *bad_wr = vwr;
    return bad_idx;
}

static int translate_recv_bad_wr(const urma_jfr_wr_t *prealloc_wr_list, urma_jfr_wr_t *wr,
                                 const urma_jfr_wr_t *bad_pwr, urma_jfr_wr_t **bad_wr)
{
    if (bad_wr == NULL) {
        return 0;
    }

    int bad_idx = 0;
    const urma_jfr_wr_t *pwr = prealloc_wr_list;
    urma_jfr_wr_t *vwr = wr;
    while (pwr != NULL && pwr != bad_pwr) {
        bad_idx++;
        pwr = pwr->next;
        if (vwr != NULL) {
            vwr = vwr->next;
        }
    }
    if (pwr == NULL) {
        URMA_LOG_ERR_RL("Failed to locate recv bad_wr in the physical WR list.\n");
        *bad_wr = wr;
        return 0;
    }

    *bad_wr = vwr;
    return bad_idx;
}

static urma_status_t bondp_post_send_wr_no_store(bondp_comp_t *bdp_comp,
                                                 urma_jfs_wr_t *wr, urma_jfs_wr_t **bad_wr,
                                                 int wr_total, const bondp_wr_hint_t *hint)
{
    urma_jfs_wr_t prealloc_wr_list[BONDP_MAX_WR_LIST_NUM];
    urma_sge_t prealloc_sge[BONDP_MAX_WR_LIST_NUM][BONDP_MAX_SGE_NUM + 1];

    bondp_target_jetty_t *bdp_tjetty = CONTAINER_OF_FIELD(wr->tjetty, bondp_target_jetty_t, v_tjetty);
    if (bdp_tjetty == NULL) {
        URMA_LOG_ERR_RL("Invalid wr->tjetty: NULL\n");
        if (bad_wr != NULL) {
            *bad_wr = wr;
        }
        return URMA_EINVAL;
    }
    /* Reject an overlong WR list before the MSN batch is consumed. */
    if (wr_total > BONDP_MAX_WR_LIST_NUM) {
        URMA_LOG_ERR("Bondp supports at most %d wr_list.\n", BONDP_MAX_WR_LIST_NUM);
        if (bad_wr != NULL) {
            *bad_wr = wr;
        }
        return URMA_EINVAL;
    }
    /*
     * Import-free (user_tseg) remote segs are only supported on multi-device
     * bonding (active_backup / balance), which takes the store path with
     * per-entry scratch slots. This no-store path has no per-WR slots and
     * would map every WR of the list onto the same bare user_tseg, so reject
     * a WR list that carries an import-free remote SGE upfront, before the
     * MSN counter is consumed.
     */
    for (const urma_jfs_wr_t *cur = wr; cur != NULL; cur = cur->next) {
        if (jfs_wr_count_remote_user_tseg(cur) > 0) {
            URMA_LOG_ERR_RL("Import-free seg (user_tseg) is not supported in single-device "
                            "mode; use multi-device bonding (active_backup/balance) or an "
                            "imported tseg.\n");
            if (bad_wr != NULL) {
                *bad_wr = (urma_jfs_wr_t *)cur;
            }
            return URMA_EINVAL;
        }
    }

    urma_status_t ret = URMA_FAIL;
    for (int retry = 0; retry < BONDP_POST_SEND_MAX_RETRY; retry++) {
        uint32_t send_idx = BONDP_INVALID_IDX;
        uint32_t target_idx = BONDP_INVALID_IDX;
        ret = schedule_send_wr(wr, bdp_comp, &send_idx, &target_idx, hint);
        if (ret != 0) {
            if (hint != NULL && bad_wr != NULL) {
                *bad_wr = wr;
            }
            if (hint != NULL && ret == URMA_EINVAL) {
                /* Static remote_id coordinate error: retrying cannot help. */
                return URMA_EINVAL;
            }
            return hint != NULL ? URMA_EAGAIN : URMA_FAIL;
        }
        int index = 0;
        urma_jfs_wr_t *vwr = wr;
        while (vwr != NULL) {
            if (index >= BONDP_MAX_WR_LIST_NUM) {
                URMA_LOG_ERR_RL("Bondp supports at most %d wr_list.\n", BONDP_MAX_WR_LIST_NUM);
                ret = URMA_EINVAL;
                if (bad_wr != NULL) {
                    *bad_wr = vwr;
                }
                goto OUT;
            }
            urma_jfs_wr_t *pwr = &prealloc_wr_list[index];
            urma_sge_t *src_sge = prealloc_sge[index];
            uint32_t src_num_sge = jfs_wr_src_num_sge(vwr);
            urma_sge_t *dst_sge = src_sge + src_num_sge;
            ret = copy_jfs_wr(vwr, pwr, src_sge, dst_sge,
                              BONDP_MAX_SGE_NUM, BONDP_MAX_SGE_NUM + 1 - src_num_sge);
            if (ret != 0) {
                if (bad_wr != NULL) {
                    *bad_wr = vwr; /* API contract: report the first failing WR */
                }
                goto OUT;
            }
            ret = check_jfs_wr_path(pwr, send_idx, target_idx);
            if (ret != URMA_SUCCESS) {
                if (bad_wr != NULL) {
                    *bad_wr = vwr;
                }
                goto OUT;
            }
            convert_jfs_vwr_to_pwr(pwr, send_idx, target_idx, NULL, NULL);
            if (vwr->next != NULL) {
                pwr->next = &prealloc_wr_list[index + 1];
            }
            vwr = vwr->next;
            index++;
        }
        if (!atomic_load(&bdp_comp->valid[send_idx])) {
            if (hint != NULL) {
                if (bad_wr != NULL) {
                    *bad_wr = wr;
                }
                /* The caller pinned this port; do not retry on another one. */
                return URMA_EAGAIN;
            }
            continue;
        }
        /* Every failure exit of this round is behind us: consume the MSN batch
         * only for WRs that are actually about to be submitted. Numbers
         * reserved for a post that returns early would never reach the
         * receiver and permanently stall its slide window. */
        bool msn_enable = (bdp_tjetty->mask & BONDP_TJETTY_FLAG_MSN_ENABLED) != 0;
        uint32_t base_msn = 0;
        if (msn_enable) {
            base_msn = atomic_fetch_add(&bdp_comp->msn, (uint32_t)wr_total) % BONDP_MAX_BITMAP_SIZE;
        }
        urma_jfs_wr_t *msn_pwr = prealloc_wr_list;
        for (int msn_idx = 0; msn_idx < wr_total; msn_idx++, msn_pwr = msn_pwr->next) {
            encode_jfs_wr_msn(msn_pwr, bdp_comp,
                              (base_msn + (uint32_t)msn_idx) % BONDP_MAX_BITMAP_SIZE, msn_enable);
        }
        urma_jfs_wr_t *bad_pwr = NULL;
        ret = comp_post_send(bdp_comp, send_idx, target_idx,
                             prealloc_wr_list, &bad_pwr, wr_total);
        if (ret != URMA_SUCCESS) {
            int posted_node = translate_send_bad_wr(prealloc_wr_list, wr, bad_pwr, bad_wr);
            atomic_fetch_add(&bdp_comp->sqe_cnt[send_idx][target_idx], posted_node);
        }
        goto OUT;
    }
    URMA_LOG_WARN_RL("Post send failed after %d retries due to path invalidation\n", BONDP_POST_SEND_MAX_RETRY);
    ret = URMA_FAIL;

OUT:
    return ret;
}

/*
 * No HOT path is currently usable but at least one COLD pjetty exists: accept
 * the WRs by parking them in the send_wr_buf deferred queue. The entries keep
 * their depth slot (no sqe_cnt accounting) until the manager promotes a COLD
 * pjetty and replays them.
 */
static urma_status_t bondp_post_send_wr_pending(bondp_comp_t *bdp_comp, urma_jfs_wr_t *wr,
                                                urma_jfs_wr_t **bad_wr, int wr_total,
                                                bondp_target_jetty_t *bdp_tjetty)
{
    if (wr_total <= 0 || wr_total > BONDP_BATCH_POST_MAX_NUM) {
        if (bad_wr != NULL) {
            *bad_wr = wr;
        }
        return URMA_EINVAL;
    }
    const uint32_t wr_num = (uint32_t)wr_total;
    jfs_wr_entry_t *wr_entries[BONDP_BATCH_POST_MAX_NUM];

    uint32_t allocated = jfs_wr_buf_alloc_batch(&bdp_comp->send_wr_buf, wr_entries, wr_num);
    if (allocated != wr_num) {
        jfs_wr_buf_release_batch(&bdp_comp->send_wr_buf, wr_entries, allocated);
        if (bad_wr != NULL) {
            *bad_wr = wr;
        }
        /* Mirror the udma SQ-overflow error code for a full defer queue. */
        return URMA_ENOMEM;
    }

    bool msn_enable = (bdp_tjetty->mask & BONDP_TJETTY_FLAG_MSN_ENABLED) != 0;
    uint32_t base_msn = 0;
    if (msn_enable) {
        base_msn = atomic_fetch_add(&bdp_comp->msn, wr_num) % BONDP_MAX_BITMAP_SIZE;
    }

    urma_jfs_wr_t *cur = wr;
    uint32_t wr_count = 0;
    urma_status_t ret = URMA_SUCCESS;
    for (uint32_t i = 0; i < wr_num; i++) {
        jfs_wr_entry_t *wr_entry = wr_entries[i];
        wr_entry->user_ctx = cur->user_ctx;
        wr_entry->target_vjetty = bdp_tjetty;
        wr_entry->bdp_comp = bdp_comp;
        wr_entry->rnr_retry_pending = false;
        wr_entry->rnr_retry_cnt = 0;
        wr_entry->cold_pending = true;
        wr_entry->fixed_port = false;
        wr_entry->send_idx = BONDP_INVALID_IDX;
        /* Only a previously posted WR has an old target when replay starts. */
        wr_entry->target_idx = BONDP_INVALID_IDX;
        if (cur->flag.bs.has_drv_ext != 0) {
            bondp_jfs_wr_t *bwr = CONTAINER_OF_FIELD(cur, bondp_jfs_wr_t, base);
            wr_entry->info.src_chip_id = bwr->src_chip_id;
            wr_entry->info.dst_chip_id = bwr->dst_chip_id;
        }
        urma_jfs_wr_t *pwr = &wr_entry->wr;
        ret = copy_jfs_wr(cur, pwr, jfs_wr_entry_src_sge(wr_entry),
                          jfs_wr_entry_dst_sge(wr_entry, bdp_comp->max_send_sge),
                          bdp_comp->max_send_sge, bdp_comp->max_send_rsge);
        if (ret != 0) {
            if (bad_wr != NULL) {
                *bad_wr = cur;
            }
            goto CLEANUP;
        }
        uint32_t ut_slot_idx = 0;
        ret = bondp_clone_wr_user_tseg(pwr,
                                       jfs_wr_entry_ut_ext_copy(wr_entry, bdp_comp->max_send_sge,
                                                                bdp_comp->max_send_rsge),
                                       BONDP_USER_TSEG_SLOT_STRIDE, &ut_slot_idx,
                                       bdp_comp->max_send_sge + bdp_comp->max_send_rsge);
        if (ret != URMA_SUCCESS) {
            if (bad_wr != NULL) {
                *bad_wr = cur;
            }
            goto CLEANUP;
        }
        encode_jfs_wr_msn(pwr, bdp_comp, (base_msn + i) % BONDP_MAX_BITMAP_SIZE, msn_enable);
        jfs_wr_get_refs(pwr);
        ret = check_wr_tseg_not_deleting(pwr);
        if (ret != URMA_SUCCESS) {
            jfs_wr_put_refs(pwr);
            if (bad_wr != NULL) {
                *bad_wr = cur;
            }
            goto CLEANUP;
        }
        pwr->user_ctx = wr_entry->wr_id;
        if (i > 0) {
            wr_entries[i - 1]->wr.next = pwr;
        }
        pwr->next = NULL;
        wr_count++;
        cur = cur->next;
    }

    pthread_spin_lock(&bdp_comp->send_lock);
    for (uint32_t i = 0; i < wr_num; i++) {
        wr_buf_entry_hdr_t *hdr = (wr_buf_entry_hdr_t *)wr_entries[i];
        hdr->entry_type = WR_BUF_ENTRY_JFS;
    }
    pthread_spin_unlock(&bdp_comp->send_lock);
    /* Wake the manager so a COLD pjetty gets promoted and these WRs replayed. */
    (void)bondp_coldhot_post_reconcile(bdp_comp->bondp_ctx, bdp_comp->v_jetty.jetty_id.id);
    return URMA_SUCCESS;

CLEANUP:
    for (uint32_t j = 0; j < wr_count; j++) {
        jfs_wr_put_refs(&wr_entries[j]->wr);
    }
    jfs_wr_buf_release_batch(&bdp_comp->send_wr_buf, wr_entries, allocated);
    return ret;
}

/**
 * This function assumes all WRs in the list share the same tjetty and scheduling result.
 * It processes each WR under a single lock acquisition, allocates entries, copies and
 * converts the WRs, then submits them as a batch to comp_post_send.
 */
static urma_status_t bondp_post_send_wr_list_and_store(bondp_comp_t *bdp_comp,
                                                       urma_jfs_wr_t *wr, urma_jfs_wr_t **bad_wr,
                                                       int wr_total, const bondp_wr_hint_t *hint)
{
    if (bdp_comp->comp_type != BONDP_COMP_JFS && bdp_comp->comp_type != BONDP_COMP_JETTY) {
        URMA_LOG_ERR_RL("Try to call post_send api by invalid comp_type=%d\n", bdp_comp->comp_type);
        return URMA_EINVAL;
    }
    bondp_target_jetty_t *bdp_tjetty = NULL;
    bdp_tjetty = CONTAINER_OF_FIELD(wr->tjetty, bondp_target_jetty_t, v_tjetty);
    if (bdp_tjetty == NULL) {
        URMA_LOG_ERR_RL("Invalid wr->tjetty: NULL\n");
        if (bad_wr != NULL) {
            *bad_wr = wr;
        }
        return URMA_EINVAL;
    }
    try_failback(bdp_comp);
    if (wr_total > BONDP_BATCH_POST_MAX_NUM) {
        URMA_LOG_ERR_RL("Bondp supports at most %d wr_list.\n", BONDP_BATCH_POST_MAX_NUM);
        if (bad_wr != NULL) {
            *bad_wr = wr;
        }
        return URMA_EINVAL;
    }
    /* Computed once per post: only RM Jetty + balance + enabled context sets
     * it to true (JFS / RC Jetty re-check keeps the legacy valid[]-only form). */
    bool auto_skip_active = bondp_jetty_auto_skip_active(bdp_comp);
    for (int retry = 0; retry < BONDP_POST_SEND_MAX_RETRY; retry++) {
        urma_status_t ret = URMA_SUCCESS;
        int wr_count = 0;
        uint32_t send_idx = BONDP_INVALID_IDX;
        uint32_t target_idx = BONDP_INVALID_IDX;
        jfs_wr_entry_t *wr_entries[BONDP_BATCH_POST_MAX_NUM];
        ret = schedule_send_wr(wr, bdp_comp, &send_idx, &target_idx, hint);
        if (ret != 0) {
            if (hint != NULL) {
                if (bad_wr != NULL) {
                    *bad_wr = wr;
                }
                if (ret == URMA_EINVAL) {
                    /* Static remote_id coordinate error: retrying cannot help. */
                    return URMA_EINVAL;
                }
                return URMA_EAGAIN;
            }
            /* No HOT path usable: defer onto the COLD standby queue if one is
             * still available, else surface the failure. A permanent scheduling
             * error (URMA_EINVAL: target jetty has no usable port / unsupported
             * mode) must not be parked, it is not recoverable by promotion. */
            if (ret != URMA_EINVAL && bondp_coldhot_active(bdp_comp) &&
                bondp_coldhot_has_cold(bdp_comp)) {
                return bondp_post_send_wr_pending(bdp_comp, wr, bad_wr, wr_total, bdp_tjetty);
            }
            return URMA_FAIL;
        }
        uint32_t allocated = jfs_wr_buf_alloc_batch(&bdp_comp->send_wr_buf, wr_entries, wr_total);
        if (allocated != (uint32_t)wr_total) {
            jfs_wr_buf_release_batch(&bdp_comp->send_wr_buf, wr_entries, allocated);
            if (atomic_load(&bdp_comp->valid[send_idx])) {
                if (bad_wr != NULL) {
                    *bad_wr = wr;
                }
                return URMA_ENOMEM;
            }
            if (hint != NULL) {
                if (bad_wr != NULL) {
                    *bad_wr = wr;
                }
                return URMA_EAGAIN;
            }
            continue; /* Path invalidated, retry */
        }
        /* Copy + encode MSN + link.
         * NOTE: send_idx/target_idx/entry_type are NOT set here
         * path binding/check/convert run before send_lock, the entries are
         * committed and submitted inside send_lock below */
        urma_jfs_wr_t *cur = wr;
        for (int i = 0; i < wr_total; i++) {
            jfs_wr_entry_t *wr_entry = wr_entries[i];
            wr_entry->user_ctx = cur->user_ctx;
            wr_entry->target_vjetty = bdp_tjetty;
            wr_entry->bdp_comp = bdp_comp;
            wr_entry->rnr_retry_pending = false;
            wr_entry->rnr_retry_cnt = 0;
            if (cur->flag.bs.has_drv_ext) {
                bondp_jfs_wr_t *bwr = CONTAINER_OF_FIELD(cur, bondp_jfs_wr_t, base);
                wr_entry->info.src_chip_id = bwr->src_chip_id;
                wr_entry->info.dst_chip_id = bwr->dst_chip_id;
            }
            urma_jfs_wr_t *pwr = &wr_entry->wr;
            ret = copy_jfs_wr(cur, pwr, jfs_wr_entry_src_sge(wr_entry),
                              jfs_wr_entry_dst_sge(wr_entry, bdp_comp->max_send_sge),
                              bdp_comp->max_send_sge, bdp_comp->max_send_rsge);
            if (ret != 0) {
                URMA_LOG_ERR_RL("Failed to copy jfs wr at index %d\n", i);
                if (bad_wr != NULL) {
                    *bad_wr = cur; /* API contract: report the first failing WR */
                }
                goto CLEANUP;
            }
            /* Deep-copy import-free remote user_tseg into the entry (fixed-size
             * slots) before any caller-owned pointer can be retained; the WR
             * stays in send_wr_buf until completion / failover / RNR retry. */
            uint32_t ut_slot_idx = 0;
            ret = bondp_clone_wr_user_tseg(pwr,
                                           jfs_wr_entry_ut_ext_copy(wr_entry, bdp_comp->max_send_sge,
                                                                    bdp_comp->max_send_rsge),
                                           BONDP_USER_TSEG_SLOT_STRIDE, &ut_slot_idx,
                                           bdp_comp->max_send_sge + bdp_comp->max_send_rsge);
            if (ret != URMA_SUCCESS) {
                URMA_LOG_ERR_RL("Failed to clone user_tseg at index %d\n", i);
                if (bad_wr != NULL) {
                    *bad_wr = cur;
                }
                goto CLEANUP;
            }
            jfs_wr_get_refs(pwr);
            ret = check_wr_tseg_not_deleting(pwr);
            if (ret != URMA_SUCCESS) {
                jfs_wr_put_refs(pwr);
                if (bad_wr != NULL) {
                    *bad_wr = cur;
                }
                goto CLEANUP;
            }
            pwr->user_ctx = wr_entry->wr_id;
            /* Link WRs into a chain */
            if (i > 0) {
                wr_entries[i - 1]->wr.next = pwr;
            }
            pwr->next = NULL;
            wr_count++;
            cur = cur->next;
        }
        int success_node = 0;
        /* Validate the path (incl. import-free user_tseg ext) while the WRs
         * are still in virtual form, before committing the entries. Walk the
         * user WR chain in parallel so a failure can report the caller's WR
         * (wr_entries[] hold copies) via bad_wr. Runs outside send_lock: the
         * entries are not yet visible to the CR/failover thread (entry_type
         * is cleared on release), tseg lifetimes are pinned by
         * jfs_wr_get_refs, and a path invalidated in between is still caught
         * by the valid[] re-check inside the lock. */
        urma_jfs_wr_t *user_wr = wr;
        for (int i = 0; i < wr_total; i++) {
            ret = check_jfs_wr_path(&wr_entries[i]->wr, send_idx, target_idx);
            if (ret != URMA_SUCCESS) {
                URMA_LOG_ERR_RL("Failed to bind WR to path, send_idx=%u, target_idx=%u.\n",
                                send_idx, target_idx);
                if (bad_wr != NULL) {
                    *bad_wr = user_wr;
                }
                goto CLEANUP;
            }
            user_wr = user_wr->next;
        }
        /* Convert to the physical form for [send_idx, target_idx] outside the
         * lock as well: only this thread can touch the entries before their
         * entry_type is committed below. */
        for (int i = 0; i < wr_total; i++) {
            convert_jfs_vwr_to_pwr(&wr_entries[i]->wr, send_idx, target_idx,
                                   jfs_wr_entry_bare_ut_scratch(wr_entries[i],
                                                                bdp_comp->max_send_sge,
                                                                bdp_comp->max_send_rsge),
                                   jfs_wr_entry_ut_ext_ptr_save(wr_entries[i],
                                                                bdp_comp->max_send_sge,
                                                                bdp_comp->max_send_rsge));
        }
        /*
         * Critical section: commit entry_type + send_idx/target_idx, re-check
         * valid, submit, restore the virtual form. send_lock ensures mutual
         * exclusion with failover/RNR CR handling (valid[] clear + entry
         * resend/release) in handle_send_cr_with_store.
         */
        pthread_spin_lock(&bdp_comp->send_lock);
        for (int i = 0; i < wr_total; i++) {
            wr_buf_entry_hdr_t *hdr = (wr_buf_entry_hdr_t *)wr_entries[i];
            hdr->entry_type = WR_BUF_ENTRY_JFS;
            wr_entries[i]->send_idx = send_idx;
            wr_entries[i]->target_idx = target_idx;
            wr_entries[i]->fixed_port = (hint != NULL);
            wr_entries[i]->cold_pending = false;
        }
        /* A hint-pinned WR ignores AUTO_SKIP BAD marks: the user explicitly
         * chose the remote port and takes the egress risk. */
        if (!bondp_jetty_port_usable(bdp_comp, send_idx,
                                     auto_skip_active && hint == NULL)) {
            for (int i = 0; i < wr_total; i++) {
                wr_buf_entry_hdr_t *hdr = (wr_buf_entry_hdr_t *)wr_entries[i];
                hdr->entry_type = 0;
                wr_entries[i]->send_idx = 0;
                wr_entries[i]->target_idx = 0;
                wr_entries[i]->fixed_port = false;
                convert_jfs_pwr_to_vwr(&wr_entries[i]->wr, &wr_entries[i]->target_vjetty->v_tjetty,
                                       jfs_wr_entry_ut_ext_ptr_save(wr_entries[i],
                                                                    bdp_comp->max_send_sge,
                                                                    bdp_comp->max_send_rsge));
            }
            pthread_spin_unlock(&bdp_comp->send_lock);
            for (int j = 0; j < wr_count; j++) {
                jfs_wr_put_refs(&wr_entries[j]->wr);
            }
            jfs_wr_buf_release_batch(&bdp_comp->send_wr_buf, wr_entries, allocated);
            if (hint != NULL) {
                if (bad_wr != NULL) {
                    *bad_wr = wr;
                }
                /* The caller pinned this port; do not retry on another one. */
                return URMA_EAGAIN;
            }
            continue;
        }
        /* Every failure exit of this round is behind us (the re-validated path
         * inside the lock is the last one): consume the MSN batch only for WRs
         * that are actually about to be submitted. Numbers reserved for a post
         * that returns early would never reach the receiver and permanently
         * stall its slide window. */
        bool msn_enable = (bdp_tjetty->mask & BONDP_TJETTY_FLAG_MSN_ENABLED) != 0;
        uint32_t base_msn = 0;
        if (msn_enable) {
            base_msn = atomic_fetch_add(&bdp_comp->msn, (uint32_t)wr_count) % BONDP_MAX_BITMAP_SIZE;
        }
        for (int i = 0; i < wr_count; i++) {
            encode_jfs_wr_msn(&wr_entries[i]->wr, bdp_comp,
                              (base_msn + (uint32_t)i) % BONDP_MAX_BITMAP_SIZE, msn_enable);
        }
        urma_jfs_wr_t *bad_pwr = NULL;
        ret = comp_post_send(bdp_comp, send_idx, target_idx, &wr_entries[0]->wr,
                             &bad_pwr, wr_count);
        if (ret != URMA_SUCCESS) {
            success_node = translate_send_bad_wr(&wr_entries[0]->wr, wr, bad_pwr, bad_wr);
            atomic_fetch_add(&bdp_comp->sqe_cnt[send_idx][target_idx], success_node);
            for (int j = success_node; j < wr_total; j++) {
                wr_buf_entry_hdr_t *hdr = (wr_buf_entry_hdr_t *)wr_entries[j];
                hdr->entry_type = 0;
                wr_entries[j]->send_idx = 0;
                wr_entries[j]->target_idx = 0;
                wr_entries[j]->fixed_port = false;
            }
        }
        for (int j = 0; j < wr_count; j++) {
            convert_jfs_pwr_to_vwr(&wr_entries[j]->wr, &wr_entries[j]->target_vjetty->v_tjetty,
                                   jfs_wr_entry_ut_ext_ptr_save(wr_entries[j],
                                                                bdp_comp->max_send_sge,
                                                                bdp_comp->max_send_rsge));
        }
        pthread_spin_unlock(&bdp_comp->send_lock);
        if (ret != URMA_SUCCESS) {
            URMA_LOG_ERR_RL("Failed to post send wr batch, ret: %d.\n", ret);
            goto ROLLBACK;
        }
        return URMA_SUCCESS;
    ROLLBACK:
        for (int j = success_node; j < wr_count; j++) {
            jfs_wr_put_refs(&wr_entries[j]->wr);
        }
        jfs_wr_buf_release_batch(&bdp_comp->send_wr_buf, &wr_entries[success_node],
                                 allocated - success_node);
        return ret;
    CLEANUP:
        for (int j = 0; j < wr_count; j++) {
            jfs_wr_put_refs(&wr_entries[j]->wr);
        }
        jfs_wr_buf_release_batch(&bdp_comp->send_wr_buf, wr_entries, allocated);
        if (hint != NULL || ret != URMA_FAIL || atomic_load(&bdp_comp->valid[send_idx])) {
            return ret;
        }
    }
    URMA_LOG_WARN_RL("Post send failed after %d retries due to path invalidation\n", BONDP_POST_SEND_MAX_RETRY);
    return URMA_FAIL;
}

/* hint == NULL: post WRs following the bond scheduler;
 * hint != NULL: post all WRs consuming RQEs on the pinned target port only. */
static urma_status_t bondp_post_send_wr(bondp_comp_t *bdp_comp, urma_jfs_wr_t *wr,
                                        urma_jfs_wr_t **bad_wr, const bondp_wr_hint_t *hint)
{
    urma_status_t ret;
    int wr_total = 0;

    atomic_fetch_add(&bdp_comp->use_cnt.atomic_cnt, 1);
    if (atomic_load(&bdp_comp->deleting)) {
        atomic_fetch_sub(&bdp_comp->use_cnt.atomic_cnt, 1);
        if (hint != NULL && bad_wr != NULL) {
            *bad_wr = wr;
        }
        return URMA_EAGAIN;
    }
    ret = post_send_check_wr_list_valid(bdp_comp, wr, bad_wr, &wr_total);
    if (ret != URMA_SUCCESS) {
        atomic_fetch_sub(&bdp_comp->use_cnt.atomic_cnt, 1);
        return ret;
    }

    if (is_single_dev_mode(bdp_comp->bondp_ctx)) {
        ret = bondp_post_send_wr_no_store(bdp_comp, wr, bad_wr, wr_total, hint);
    } else {
        ret = bondp_post_send_wr_list_and_store(bdp_comp, wr, bad_wr, wr_total, hint);
    }
    atomic_fetch_sub(&bdp_comp->use_cnt.atomic_cnt, 1);
    return ret;
}

urma_status_t bondp_post_jetty_send_wr_sched(urma_jetty_t *jetty, urma_jfs_wr_t *wr, urma_jfs_wr_t **bad_wr)
{
    bondp_comp_t *bdp_jetty = CONTAINER_OF_FIELD(jetty, bondp_comp_t, v_jetty);

    PERF_PROFILING_START(BOND_JETTY_POST_SEND);
    urma_status_t ret = bondp_post_send_wr(bdp_jetty, wr, bad_wr, NULL);
    PERF_PROFILING_END(BOND_JETTY_POST_SEND);
    return ret;
}

urma_status_t bondp_post_jfs_wr_sched(urma_jfs_t *jfs, urma_jfs_wr_t *wr, urma_jfs_wr_t **bad_wr)
{
    bondp_comp_t *bdp_jfs = CONTAINER_OF_FIELD(jfs, bondp_comp_t, v_jfs);

    PERF_PROFILING_START(BOND_JFS_POST_SEND);
    urma_status_t ret = bondp_post_send_wr(bdp_jfs, wr, bad_wr, NULL);
    PERF_PROFILING_END(BOND_JFS_POST_SEND);
    return ret;
}

/* Validate the caller-provided fields of a wr hint. mask == 0 means no port is
 * pinned and the bond scheduler picks the path; a non-zero mask must name one
 * side (dst for send, src for recv) with all three sub-fields set. The
 * reserved words are intentionally not validated. Pure validation: no context
 * needed, exported for unit tests. */
urma_status_t bondp_check_wr_hint(const bondp_wr_hint_t *hint, bool is_send)
{
    if (hint == NULL) {
        return URMA_EINVAL;
    }
    if (hint->version != BONDP_WR_HINT_VERSION_V0 || hint->size != sizeof(bondp_wr_hint_t)) {
        return URMA_EINVAL;
    }
    if ((hint->mask & ~(uint64_t)BONDP_WR_HINT_MASK_ALL) != 0) {
        return URMA_EINVAL;
    }
    const uint64_t side_mask = is_send ? BONDP_WR_HINT_MASK_DST_ALL : BONDP_WR_HINT_MASK_SRC_ALL;
    if (hint->mask != 0 && hint->mask != side_mask) {
        return URMA_EINVAL;
    }
    return URMA_SUCCESS;
}

/* The hint pins the remote bond member port whose RQEs are consumed by the
 * posted WRs; the local egress is picked by the scheduler. */
static urma_status_t bondp_post_send_wr_by_hint(bondp_comp_t *bdp_comp, urma_jfs_wr_t *wr,
                                                const bondp_wr_hint_t *hint, urma_jfs_wr_t **bad_wr)
{
    if (wr->tjetty == NULL) {
        URMA_LOG_ERR_RL("Invalid wr->tjetty: NULL\n");
        if (bad_wr != NULL) {
            *bad_wr = wr;
        }
        return URMA_EINVAL;
    }
    const bondp_wr_hint_t *pin = (hint != NULL && hint->mask != 0) ? hint : NULL;
    return bondp_post_send_wr(bdp_comp, wr, bad_wr, pin);
}

urma_status_t bondp_post_jfs_wr(urma_jfs_t *jfs, bondp_wr_hint_t *hint,
                                urma_jfs_wr_t *wr, urma_jfs_wr_t **bad_wr)
{
    if (wr == NULL || bad_wr == NULL) {
        return URMA_EINVAL;
    }
    /* Every rejection below names the WR that could not be posted: callers resume
     * from bad_wr, and a NULL object or a malformed hint must not leave it unset. */
    if (jfs == NULL || jfs->urma_ctx == NULL || hint == NULL) {
        *bad_wr = wr;
        return URMA_EINVAL;
    }
    /* Must verify the object belongs to bond before CONTAINER_OF_FIELD. */
    if (!bondp_is_bond_ctx(jfs->urma_ctx)) {
        URMA_LOG_ERR("bondp_post_jfs_wr is only supported on bond JFS.\n");
        *bad_wr = wr;
        return URMA_EINVAL;
    }
    bondp_comp_t *bdp_jfs = CONTAINER_OF_FIELD(jfs, bondp_comp_t, v_jfs);
    if (bdp_jfs->comp_type != BONDP_COMP_JFS) {
        URMA_LOG_ERR_RL("Invalid comp_type=%d for bondp_post_jfs_wr.\n", bdp_jfs->comp_type);
        *bad_wr = wr;
        return URMA_EINVAL;
    }
    urma_status_t ret = bondp_check_wr_hint(hint, true);
    if (ret != URMA_SUCCESS) {
        URMA_LOG_ERR("Invalid send wr hint: version=%u, size=%u, mask=0x%llx\n",
                     hint->version, hint->size, (unsigned long long)hint->mask);
        *bad_wr = wr;
        return ret;
    }
    return bondp_post_send_wr_by_hint(bdp_jfs, wr, hint, bad_wr);
}

urma_status_t bondp_post_jetty_send_wr(urma_jetty_t *jetty, bondp_wr_hint_t *hint,
                                       urma_jfs_wr_t *wr, urma_jfs_wr_t **bad_wr)
{
    if (wr == NULL || bad_wr == NULL) {
        return URMA_EINVAL;
    }
    if (jetty == NULL || jetty->urma_ctx == NULL || hint == NULL) {
        *bad_wr = wr;
        return URMA_EINVAL;
    }
    if (!bondp_is_bond_ctx(jetty->urma_ctx)) {
        URMA_LOG_ERR("bondp_post_jetty_send_wr is only supported on bond JETTY.\n");
        *bad_wr = wr;
        return URMA_EINVAL;
    }
    bondp_comp_t *bdp_jetty = CONTAINER_OF_FIELD(jetty, bondp_comp_t, v_jetty);
    if (bdp_jetty->comp_type != BONDP_COMP_JETTY) {
        URMA_LOG_ERR_RL("Invalid comp_type=%d for bondp_post_jetty_send_wr.\n", bdp_jetty->comp_type);
        *bad_wr = wr;
        return URMA_EINVAL;
    }
    urma_status_t ret = bondp_check_wr_hint(hint, true);
    if (ret != URMA_SUCCESS) {
        URMA_LOG_ERR("Invalid send wr hint: version=%u, size=%u, mask=0x%llx\n",
                     hint->version, hint->size, (unsigned long long)hint->mask);
        *bad_wr = wr;
        return ret;
    }
    return bondp_post_send_wr_by_hint(bdp_jetty, wr, hint, bad_wr);
}

urma_status_t urma_write_affinity(urma_jfs_t *jfs, urma_target_jetty_t *target_jfr,         //
                                  urma_target_seg_t *dst_tseg, urma_target_seg_t *src_tseg, //
                                  uint64_t dst, uint64_t src, uint32_t len,                 //
                                  urma_jfs_wr_flag_t flag, uint64_t user_ctx,               //
                                  uint32_t src_chip_id, uint32_t dst_chip_id)
{
    /* check parameter */
    if (jfs == NULL || jfs->urma_ctx == NULL || jfs->jfs_cfg.jfc == NULL) {
        return URMA_EINVAL;
    }
    urma_ops_t *dp_ops = jfs->urma_ctx->ops;
    /* src_tseg could be NULL as src data could be inline data */
    if (dp_ops == NULL || dp_ops->post_jfs_wr == NULL || target_jfr == NULL || dst_tseg == NULL) {
        URMA_LOG_ERR("Invalid parameter.\n");
        return URMA_EINVAL;
    }

    urma_sge_t src_sge = {.addr = src, .len = len, .tseg = (urma_target_seg_t *)src_tseg};
    urma_sge_t dst_sge = {.addr = dst, .len = len, .tseg = (urma_target_seg_t *)dst_tseg};
    bondp_jfs_wr_t wr;
    urma_jfs_wr_t *base = &wr.base;
    urma_jfs_wr_t *bad_wr;
    base->opcode = URMA_OPC_WRITE;
    base->flag = flag;
    base->flag.bs.has_drv_ext = 1;
    base->user_ctx = user_ctx;
    base->rw.src.num_sge = 1;
    base->rw.src.sge = &src_sge;
    base->rw.dst.num_sge = 1;
    base->rw.dst.sge = &dst_sge;
    base->tjetty = (urma_target_jetty_t *)target_jfr;
    base->next = NULL;
    wr.src_chip_id = src_chip_id;
    wr.dst_chip_id = dst_chip_id;
    return dp_ops->post_jfs_wr(jfs, base, &bad_wr);
}

static urma_status_t bondp_post_recv_wr_no_store(bondp_comp_t *bdp_comp,
                                                 urma_jfr_wr_t *wr, urma_jfr_wr_t **bad_wr,
                                                 uint32_t fixed_recv_idx)
{
    urma_jfr_wr_t prealloc_wr_list[BONDP_MAX_WR_LIST_NUM];
    urma_sge_t prealloc_src_sge[BONDP_MAX_WR_LIST_NUM][BONDP_MAX_SGE_NUM + 1];

    urma_status_t ret = 0;
    uint32_t recv_idx = fixed_recv_idx;
    if (recv_idx >= URMA_UBAGG_DEV_MAX_NUM) {
        ret = schedule_recv(bdp_comp, &recv_idx);
        if (ret != 0) {
            return URMA_FAIL;
        }
    }

    int index = 0;
    urma_jfr_wr_t *vwr = wr;
    while (vwr != NULL) {
        if (index >= BONDP_MAX_WR_LIST_NUM) {
            URMA_LOG_ERR_RL("Bondp supports at most %d wr_list.\n", BONDP_MAX_WR_LIST_NUM);
            if (bad_wr != NULL) {
                *bad_wr = wr;
            }
            return URMA_EINVAL;
        }
        urma_jfr_wr_t *pwr = &prealloc_wr_list[index];
        ret = copy_jfr_wr(vwr, pwr, prealloc_src_sge[index], BONDP_MAX_SGE_NUM);
        if (ret != 0) {
            if (bad_wr != NULL) {
                *bad_wr = vwr;
            }
            return ret;
        }
        convert_jfr_vwr_to_pwr(pwr, recv_idx);
        if (vwr->next != NULL) {
            pwr->next = &prealloc_wr_list[index + 1];
        }

        vwr = vwr->next;
        index++;
    }

    urma_jfr_wr_t *bad_pwr = NULL;
    ret = comp_post_recv(bdp_comp, recv_idx, prealloc_wr_list, &bad_pwr, 1);
    if (ret != URMA_SUCCESS) {
        (void)translate_recv_bad_wr(prealloc_wr_list, wr, bad_pwr, bad_wr);
    }
    return ret;
}

static urma_status_t bondp_post_recv_wr_list_without_backup(bondp_comp_t *bdp_comp, urma_jfr_wr_t *wr,
                                                            urma_jfr_wr_t **bad_wr, uint32_t fixed_recv_idx)
{
    urma_jfr_wr_t prealloc_wr_list[BONDP_MAX_WR_LIST_NUM];
    urma_sge_t prealloc_src_sge[BONDP_MAX_WR_LIST_NUM][BONDP_MAX_SGE_NUM + 1];

    if (bdp_comp == NULL) {
        URMA_LOG_ERR_RL("Invalid bdp_comp: NULL in recv post without backup.\n");
        return URMA_EINVAL;
    }
    urma_jfr_wr_t *cur = wr;
    urma_status_t ret = URMA_SUCCESS;
    uint32_t recv_wr_cnt[URMA_UBAGG_DEV_MAX_NUM] = {0};
    uint32_t fixed_indices[1] = {fixed_recv_idx};
    const uint32_t *post_indices = bdp_comp->active_indices;
    uint32_t post_index_count = bdp_comp->active_count;
    int wr_count = 0;

    while (cur != NULL && wr_count < BONDP_BATCH_POST_MAX_NUM) {
        wr_count++;
        cur = cur->next;
    }
    if (cur != NULL) {
        URMA_LOG_ERR_RL("Bondp supports at most %d wr_list.\n", BONDP_BATCH_POST_MAX_NUM);
        if (bad_wr != NULL) {
            *bad_wr = wr;
        }
        return URMA_EINVAL;
    }

    if (fixed_recv_idx < URMA_UBAGG_DEV_MAX_NUM) {
        recv_wr_cnt[fixed_recv_idx] = (uint32_t)wr_count;
        post_indices = fixed_indices;
        post_index_count = 1;
    } else {
        ret = schedule_recv_n(bdp_comp, (uint32_t)wr_count, recv_wr_cnt);
        if (ret != 0) {
            return URMA_FAIL;
        }
    }

    int index = 0;
    cur = wr;
    for (uint32_t i = 0; i < post_index_count; i++) {
        uint32_t recv_idx = post_indices[i];
        if (recv_idx >= URMA_UBAGG_DEV_MAX_NUM) {
            URMA_LOG_ERR_RL("Invalid recv_idx=%u when post recv wr.\n", recv_idx);
            if (bad_wr != NULL) {
                *bad_wr = cur;
            }
            return URMA_EINVAL;
        }
        uint32_t recv_cnt = recv_wr_cnt[recv_idx];

        if (recv_cnt == 0) {
            continue;
        }

        urma_jfr_wr_t *post_vwr_head = cur;
        urma_jfr_wr_t *post_wr_head = &prealloc_wr_list[index];
        urma_jfr_wr_t *post_wr_tail = NULL;
        for (uint32_t j = 0; j < recv_cnt; j++) {
            if (cur == NULL) {
                URMA_LOG_ERR_RL("Unexpected WR list end, recv_idx=%u, recv_cnt=%u, cur_j=%u\n",
                                recv_idx, recv_cnt, j);
                return URMA_EINVAL;
            }
            urma_jfr_wr_t *pwr = &prealloc_wr_list[index];
            ret = copy_jfr_wr(cur, pwr, prealloc_src_sge[index], BONDP_MAX_SGE_NUM);
            if (ret != 0) {
                if (bad_wr != NULL) {
                    *bad_wr = cur;
                }
                return ret;
            }
            convert_jfr_vwr_to_pwr(pwr, recv_idx);
            if (post_wr_tail != NULL) {
                post_wr_tail->next = pwr;
            }
            post_wr_tail = pwr;
            cur = cur->next;
            index++;
        }

        if (post_wr_tail == NULL) {
            URMA_LOG_ERR_RL("Invalid empty recv wr segment, recv_idx=%u, recv_cnt=%u\n", recv_idx, recv_cnt);
            return URMA_EINVAL;
        }
        post_wr_tail->next = NULL;
        urma_jfr_wr_t *bad_pwr = NULL;
        ret = comp_post_recv(bdp_comp, recv_idx, post_wr_head, &bad_pwr, (int)recv_cnt);
        if (ret != URMA_SUCCESS) {
            URMA_LOG_ERR_RL("Failed to post recv wr without backup, recv_idx=%u, recv_cnt=%u, ret:%d\n",
                            recv_idx, recv_cnt, ret);
            int posted_node = translate_recv_bad_wr(post_wr_head, post_vwr_head, bad_pwr, bad_wr);
            bdp_comp->rqe_cnt[recv_idx] += (uint32_t)posted_node;
            return ret;
        }
    }
    return URMA_SUCCESS;
}

/**
 * Batch post recv WRs: allocate all entries in one lock, copy+convert,
 * link into a single WR chain, then submit with one comp_post_recv.
 */
static urma_status_t bondp_post_recv_wr_list_and_store(bondp_comp_t *bdp_comp, urma_jfr_wr_t *wr,
                                                       urma_jfr_wr_t **bad_wr, uint32_t fixed_recv_idx)
{
    urma_jfr_wr_t *cur = wr;
    urma_status_t ret = URMA_SUCCESS;
    jfr_wr_entry_t *wr_entries[BONDP_BATCH_POST_MAX_NUM];
    uint32_t recv_wr_cnt[URMA_UBAGG_DEV_MAX_NUM] = {0};
    uint32_t fixed_indices[1] = {fixed_recv_idx};
    const uint32_t *post_indices = bdp_comp->active_indices;
    uint32_t post_index_count = bdp_comp->active_count;
    int wr_count = 0;
    int process_node = 0;
    int success_node = 0;

    wr_buf_t *recv_wr_buf = get_recv_wr_buf(bdp_comp);
    if (recv_wr_buf == NULL) {
        URMA_LOG_ERR_RL("Failed to get recv_wr_buf, comp_type:%d\n", bdp_comp->comp_type);
        if (bad_wr != NULL) {
            *bad_wr = wr;
        }
        return URMA_EINVAL;
    }
    while (cur != NULL && wr_count < BONDP_BATCH_POST_MAX_NUM) {
        wr_count++;
        cur = cur->next;
    }
    if (cur != NULL) {
        URMA_LOG_ERR_RL("Bondp supports at most %d wr_list.\n", BONDP_BATCH_POST_MAX_NUM);
        if (bad_wr != NULL) {
            *bad_wr = wr;
        }
        return URMA_EINVAL;
    }
    uint32_t allocated = jfr_wr_buf_alloc_batch(recv_wr_buf, wr_entries, (uint32_t)wr_count);
    if (allocated != (uint32_t)wr_count) {
        URMA_LOG_ERR_RL("Bondp WR buffer is not enough, reqeusted %u, available %u.\n",
                        wr_count, allocated);
        jfr_wr_buf_release_batch(recv_wr_buf, wr_entries, allocated);
        if (bad_wr != NULL) {
            *bad_wr = wr;
        }
        return URMA_ENOMEM;
    }
    if (fixed_recv_idx < URMA_UBAGG_DEV_MAX_NUM) {
        recv_wr_cnt[fixed_recv_idx] = (uint32_t)wr_count;
        post_indices = fixed_indices;
        post_index_count = 1;
    } else {
        ret = schedule_recv_n(bdp_comp, (uint32_t)wr_count, recv_wr_cnt);
        if (ret != 0) {
            URMA_LOG_ERR_RL("Bondp schedule recv failed, ret = %d.\n", ret);
            ret = URMA_FAIL;
            goto CLEANUP;
        }
    }
    cur = wr;
    for (uint32_t i = 0; i < post_index_count; i++) {
        uint32_t recv_idx = post_indices[i];
        uint32_t recv_cnt = recv_wr_cnt[recv_idx];
        for (uint32_t j = 0; j < recv_cnt; j++, cur = cur->next) {
            jfr_wr_entry_t *wr_entry = wr_entries[process_node];
            urma_jfr_wr_t *pwr = &wr_entry->wr;
            wr_entry->recv_idx = recv_idx;
            wr_entry->user_ctx = cur->user_ctx;
            wr_entry->bdp_comp = bdp_comp;
            ret = copy_jfr_wr(cur, pwr, jfr_wr_entry_src_sge(wr_entry),
                              bondp_get_max_recv_sge(bdp_comp));
            if (ret != 0) {
                URMA_LOG_ERR_RL("Failed to copy jfr wr at index %u\n", process_node);
                if (bad_wr != NULL) {
                    *bad_wr = cur;
                }
                goto CLEANUP;
            }
            convert_jfr_vwr_to_pwr(pwr, recv_idx);
            pwr->user_ctx = wr_entry->wr_id;
            if (j > 0) {
                wr_entries[process_node - 1]->wr.next = pwr;
            }
            pwr->next = NULL;
            process_node++;
        }
    }
    for (uint32_t i = 0; i < post_index_count; i++) {
        uint32_t recv_idx = post_indices[i];
        uint32_t recv_cnt = recv_wr_cnt[recv_idx];
        if (recv_cnt == 0) {
            continue;
        }
        for (int k = success_node; k < success_node + (int)recv_cnt; k++) {
            wr_buf_entry_hdr_t *hdr = (wr_buf_entry_hdr_t *)wr_entries[k];
            hdr->entry_type = WR_BUF_ENTRY_JFR;
        }
        urma_jfr_wr_t *bad_pwr = NULL;
        ret = comp_post_recv(bdp_comp, recv_idx, &wr_entries[success_node]->wr,
                             &bad_pwr, (int)recv_cnt);
        if (ret == URMA_SUCCESS) {
            success_node += (int)recv_cnt;
            continue;
        }
        URMA_LOG_ERR_RL("Failed to post recv wr, ret:%d\n", ret);
        urma_jfr_wr_t *user_seg_head = wr;
        for (int k = 0; k < success_node && user_seg_head != NULL; k++) {
            user_seg_head = user_seg_head->next;
        }
        int posted_node = translate_recv_bad_wr(&wr_entries[success_node]->wr, user_seg_head,
                                                bad_pwr, bad_wr);
        bdp_comp->rqe_cnt[recv_idx] += (uint32_t)posted_node;
        for (int k = success_node + posted_node; k < success_node + (int)recv_cnt; k++) {
            wr_buf_entry_hdr_t *hdr = (wr_buf_entry_hdr_t *)wr_entries[k];
            hdr->entry_type = 0;
        }
        success_node += posted_node;
        goto CLEANUP;
    }
    return URMA_SUCCESS;
CLEANUP:
    jfr_wr_buf_release_batch(recv_wr_buf, &wr_entries[success_node], allocated - success_node);
    return ret;
}

static urma_status_t post_recv_check_jfr_wr_valid(const bondp_comp_t *bdp_comp, const urma_jfr_wr_t *wr)
{
    uint32_t max_jfr_sge = bondp_get_max_recv_sge(bdp_comp);

    /* No need to reject zero-SGE RECV; certain hardware supports this usage. */
    if (wr->src.num_sge != 0 && wr->src.sge == NULL) {
        URMA_LOG_ERR_RL("when set recv_wr, num_sge is nonzero but sge is NULL.\n");
        return URMA_EINVAL;
    }
    if (max_jfr_sge < wr->src.num_sge) {
        URMA_LOG_ERR_RL("The number of sge %u the src segment is greater than the maximum supported=%u"
                        " by the device.\n",
                        wr->src.num_sge, max_jfr_sge);
        return URMA_EINVAL;
    }
    /* A RECV SGE must carry a locally registered segment: the post path rewrites
     * sge->tseg to the physical segment of the target member, and a NULL tseg
     * would reach the provider unchanged. */
    for (uint32_t i = 0; i < wr->src.num_sge; i++) {
        if (wr->src.sge[i].tseg == NULL) {
            URMA_LOG_ERR_RL("when set recv_wr, sge[%u].tseg is NULL.\n", i);
            return URMA_EINVAL;
        }
    }
    return URMA_SUCCESS;
}

static urma_status_t post_recv_check_wr_list_valid(bondp_comp_t *bdp_recv_comp, const urma_jfr_wr_t *wr,
                                                   urma_jfr_wr_t **bad_wr)
{
    if (bdp_recv_comp->comp_type != BONDP_COMP_JETTY && bdp_recv_comp->comp_type != BONDP_COMP_JFR) {
        URMA_LOG_ERR_RL("Invalid bdp_recv_comp type=%d\n", bdp_recv_comp->comp_type);
        *bad_wr = (urma_jfr_wr_t *)wr;
        return URMA_EINVAL;
    }
    urma_status_t ret = URMA_SUCCESS;
    urma_jfr_wr_t *cur = (urma_jfr_wr_t *)wr;
    while (cur != NULL) {
        ret = post_recv_check_jfr_wr_valid(bdp_recv_comp, cur);
        if (ret != URMA_SUCCESS) {
            *bad_wr = cur;
            return ret;
        }
        cur = cur->next;
    }

    return URMA_SUCCESS;
}

/* BONDP_INVALID_IDX follows the bond scheduler; a valid fixed_recv_idx posts
 * all WRs to the given bond member only. */
static urma_status_t bondp_post_recv_wr(bondp_comp_t *bdp_comp, urma_jfr_wr_t *wr,
                                        urma_jfr_wr_t **bad_wr, uint32_t fixed_recv_idx)
{
    urma_status_t ret;

    if (fixed_recv_idx != BONDP_INVALID_IDX && fixed_recv_idx >= URMA_UBAGG_DEV_MAX_NUM) {
        if (bad_wr != NULL) {
            *bad_wr = wr;
        }
        return URMA_EINVAL;
    }

    atomic_fetch_add(&bdp_comp->use_cnt.atomic_cnt, 1);
    if (atomic_load(&bdp_comp->deleting)) {
        atomic_fetch_sub(&bdp_comp->use_cnt.atomic_cnt, 1);
        if (fixed_recv_idx < URMA_UBAGG_DEV_MAX_NUM && bad_wr != NULL) {
            *bad_wr = wr;
        }
        return URMA_EAGAIN;
    }
    ret = post_recv_check_wr_list_valid(bdp_comp, wr, bad_wr);
    if (ret != URMA_SUCCESS) {
        atomic_fetch_sub(&bdp_comp->use_cnt.atomic_cnt, 1);
        return ret;
    }

    if (is_single_dev_mode(bdp_comp->bondp_ctx)) {
        ret = bondp_post_recv_wr_no_store(bdp_comp, wr, bad_wr, fixed_recv_idx);
    } else {
        ret = (bdp_comp->bondp_ctx->msn_enable)
                  ? bondp_post_recv_wr_list_and_store(bdp_comp, wr, bad_wr, fixed_recv_idx)
                  : bondp_post_recv_wr_list_without_backup(bdp_comp, wr, bad_wr, fixed_recv_idx);
    }
    atomic_fetch_sub(&bdp_comp->use_cnt.atomic_cnt, 1);
    return ret;
}

urma_status_t bondp_post_jetty_recv_wr_sched(urma_jetty_t *jetty, urma_jfr_wr_t *wr, urma_jfr_wr_t **bad_wr)
{
    bondp_comp_t *bdp_jetty = CONTAINER_OF_FIELD(jetty, bondp_comp_t, v_jetty);

    PERF_PROFILING_START(BOND_JETTY_POST_RECV);
    urma_status_t ret = bondp_post_recv_wr(bdp_jetty, wr, bad_wr, BONDP_INVALID_IDX);
    PERF_PROFILING_END(BOND_JETTY_POST_RECV);
    return ret;
}

urma_status_t bondp_post_jfr_wr_sched(urma_jfr_t *jfr, urma_jfr_wr_t *wr, urma_jfr_wr_t **bad_wr)
{
    bondp_comp_t *bdp_jfr = CONTAINER_OF_FIELD(jfr, bondp_comp_t, v_jfr);

    PERF_PROFILING_START(BOND_POST_JFR_RECV);
    urma_status_t ret = bondp_post_recv_wr(bdp_jfr, wr, bad_wr, BONDP_INVALID_IDX);
    PERF_PROFILING_END(BOND_POST_JFR_RECV);
    return ret;
}

/* The hint pins the local bond member port on which the posted WRs receive data. */
static urma_status_t bondp_post_recv_wr_by_port(bondp_comp_t *bdp_comp, urma_jfr_wr_t *wr,
                                                const bondp_wr_hint_t *hint, urma_jfr_wr_t **bad_wr)
{
    if (hint->mask == 0) {
        return bondp_post_recv_wr(bdp_comp, wr, bad_wr, BONDP_INVALID_IDX);
    }
    bondp_port_id_t port_id = hint->local_id;
    uint32_t recv_idx = 0;

    if (convert_bond_port_id_to_active_index(bdp_comp->bondp_ctx, port_id, &recv_idx) != 0) {
        URMA_LOG_ERR("Invalid port_id: chip=%u die=%u port=%u\n",
                     port_id.bs.chip_id, port_id.bs.die_id, port_id.bs.port_idx);
        if (bad_wr != NULL) {
            *bad_wr = wr;
        }
        return URMA_EINVAL;
    }
    if (recv_idx >= URMA_UBAGG_DEV_MAX_NUM || bdp_comp->members[recv_idx] == NULL) {
        URMA_LOG_ERR("Port is not a member of this comp, recv_idx=%u\n", recv_idx);
        if (bad_wr != NULL) {
            *bad_wr = wr;
        }
        return URMA_EINVAL;
    }
    /* Accept a rebuilt path that already passed health checking (hc_valid):
     * the recv hint path has no try_failback() call to promote it to valid,
     * a receive-only workload would otherwise never use this port. */
    if (!atomic_load(&bdp_comp->valid[recv_idx]) &&
        !atomic_load(&bdp_comp->hc_valid[recv_idx])) {
        URMA_LOG_WARN("Port path is invalid, recv_idx=%u\n", recv_idx);
        if (bad_wr != NULL) {
            *bad_wr = wr;
        }
        return URMA_EAGAIN;
    }
    return bondp_post_recv_wr(bdp_comp, wr, bad_wr, recv_idx);
}

urma_status_t bondp_post_jfr_wr(urma_jfr_t *jfr, bondp_wr_hint_t *hint,
                                urma_jfr_wr_t *wr, urma_jfr_wr_t **bad_wr)
{
    if (wr == NULL || bad_wr == NULL) {
        return URMA_EINVAL;
    }
    /* Every rejection below names the WR that could not be posted: callers resume
     * from bad_wr, and a NULL object or a malformed hint must not leave it unset. */
    if (jfr == NULL || jfr->urma_ctx == NULL || hint == NULL) {
        *bad_wr = wr;
        return URMA_EINVAL;
    }
    /* Must verify the object belongs to bond before CONTAINER_OF_FIELD. */
    if (!bondp_is_bond_ctx(jfr->urma_ctx)) {
        URMA_LOG_ERR("bondp_post_jfr_wr is only supported on bond JFR.\n");
        *bad_wr = wr;
        return URMA_EINVAL;
    }
    bondp_comp_t *bdp_jfr = CONTAINER_OF_FIELD(jfr, bondp_comp_t, v_jfr);
    if (bdp_jfr->comp_type != BONDP_COMP_JFR) {
        URMA_LOG_ERR_RL("Invalid comp_type=%d for bondp_post_jfr_wr.\n", bdp_jfr->comp_type);
        *bad_wr = wr;
        return URMA_EINVAL;
    }
    urma_status_t ret = bondp_check_wr_hint(hint, false);
    if (ret != URMA_SUCCESS) {
        URMA_LOG_ERR("Invalid recv wr hint: version=%u, size=%u, mask=0x%llx\n",
                     hint->version, hint->size, (unsigned long long)hint->mask);
        *bad_wr = wr;
        return ret;
    }
    return bondp_post_recv_wr_by_port(bdp_jfr, wr, hint, bad_wr);
}

urma_status_t bondp_post_jetty_recv_wr(urma_jetty_t *jetty, bondp_wr_hint_t *hint,
                                       urma_jfr_wr_t *wr, urma_jfr_wr_t **bad_wr)
{
    if (wr == NULL || bad_wr == NULL) {
        return URMA_EINVAL;
    }
    if (jetty == NULL || jetty->urma_ctx == NULL || hint == NULL) {
        *bad_wr = wr;
        return URMA_EINVAL;
    }
    if (!bondp_is_bond_ctx(jetty->urma_ctx)) {
        URMA_LOG_ERR("bondp_post_jetty_recv_wr is only supported on bond JETTY.\n");
        *bad_wr = wr;
        return URMA_EINVAL;
    }
    bondp_comp_t *bdp_jetty = CONTAINER_OF_FIELD(jetty, bondp_comp_t, v_jetty);
    if (bdp_jetty->comp_type != BONDP_COMP_JETTY) {
        URMA_LOG_ERR_RL("Invalid comp_type=%d for bondp_post_jetty_recv_wr.\n", bdp_jetty->comp_type);
        *bad_wr = wr;
        return URMA_EINVAL;
    }
    urma_status_t ret = bondp_check_wr_hint(hint, false);
    if (ret != URMA_SUCCESS) {
        URMA_LOG_ERR("Invalid recv wr hint: version=%u, size=%u, mask=0x%llx\n",
                     hint->version, hint->size, (unsigned long long)hint->mask);
        *bad_wr = wr;
        return ret;
    }
    return bondp_post_recv_wr_by_port(bdp_jetty, wr, hint, bad_wr);
}

typedef enum cr_convert_ret {
    // CR conversion failed and the caller should abort the polling flow.
    CONVERT_FAIL = -1,
    // CR is converted successfully and should be returned to the caller, regardless of cr's own status.
    CONVERT_SUCCESS = 0,
    // CR is consumed internally and should not be returned to the caller.
    CONVERT_SKIP = 1,
} cr_convert_ret_t;

/* release_on_error == false keeps the entry on its original path when the
 * resend fails: the old copy may still be in flight on the old egress and its
 * completion (or the pjetty rebuild flush) must still match this entry. */
static int bondp_resend_jfs_wr_impl(bondp_comp_t *bdp_comp, jfs_wr_entry_t *wr_entry,
                                    uint32_t send_idx, uint32_t target_idx, bool release_on_error)
{
    int ret;
    uint32_t old_send_idx = wr_entry->send_idx;
    uint32_t old_target_idx = wr_entry->target_idx;
    urma_jfs_wr_t *wr = &wr_entry->wr;

    if (send_idx >= URMA_UBAGG_DEV_MAX_NUM || target_idx >= URMA_UBAGG_DEV_MAX_NUM) {
        ret = URMA_EINVAL;
        goto release_wr_entry;
    }
    wr_entry->send_idx = send_idx;
    wr_entry->target_idx = target_idx;
    urma_target_jetty_t *vtjetty = &wr_entry->target_vjetty->v_tjetty;

    ret = check_jfs_wr_path(wr, send_idx, target_idx);
    if (ret != URMA_SUCCESS) {
        goto release_wr_entry;
    }
    /* Import-free remote SGEs keep pointing at the deep copy inside this entry
     * (restored by the previous post), so no re-clone from outside is needed;
     * convert just re-resolves the peer token for the new target_idx. */
    convert_jfs_vwr_to_pwr(wr, send_idx, target_idx,
                           jfs_wr_entry_bare_ut_scratch(wr_entry, bdp_comp->max_send_sge,
                                                        bdp_comp->max_send_rsge),
                           jfs_wr_entry_ut_ext_ptr_save(wr_entry, bdp_comp->max_send_sge,
                                                        bdp_comp->max_send_rsge));

    urma_jfs_wr_t *bad_wr = NULL;
    wr->next = NULL;
    ret = comp_post_send(wr_entry->bdp_comp, send_idx, target_idx, wr, &bad_wr, 1);
    convert_jfs_pwr_to_vwr(wr, vtjetty,
                           jfs_wr_entry_ut_ext_ptr_save(wr_entry, bdp_comp->max_send_sge,
                                                        bdp_comp->max_send_rsge));
    if (ret != URMA_SUCCESS) {
        goto release_wr_entry;
    }
    wr_entry->rnr_retry_pending = false;

    return ret;

release_wr_entry:
    if (release_on_error) {
        jfs_wr_put_refs(wr);
        jfs_wr_buf_release(&bdp_comp->send_wr_buf, wr_entry);
    } else {
        wr_entry->send_idx = old_send_idx;
        wr_entry->target_idx = old_target_idx;
    }
    return ret;
}

int bondp_resend_jfs_wr(bondp_comp_t *bdp_comp, jfs_wr_entry_t *wr_entry,
                        uint32_t send_idx, uint32_t target_idx)
{
    return bondp_resend_jfs_wr_impl(bdp_comp, wr_entry, send_idx, target_idx, true);
}

static void resend_matched_jfs_wrs(bondp_comp_t *bdp_comp, uint64_t base_wr_id,
                                   uint32_t old_send_idx, uint32_t old_target_idx,
                                   uint32_t new_send_idx, uint32_t new_target_idx, const char *reason)
{
    /*
     * Scan rotationally starting from the failover-triggering WR's slot: the CQE
     * that triggers failover is flushed first, so its WR is the oldest in-flight
     * one on this path and must be resent first. Slot order beyond that is only
     * a best-effort approximation of submission order (LIFO free list reuse).
     */
    uint32_t max_wr_num = bdp_comp->send_wr_buf.max_wr_num;
    uint32_t base_idx = __wr_id_to_idx(base_wr_id, max_wr_num);
    for (uint32_t i = 0; i < max_wr_num; i++) {
        uint32_t idx = (base_idx + i) % max_wr_num;
        jfs_wr_entry_t *resend_wr_entry = (jfs_wr_entry_t *)__wr_buf_idx(&bdp_comp->send_wr_buf, idx);
        if (resend_wr_entry->entry_type != WR_BUF_ENTRY_JFS ||
            resend_wr_entry->bdp_comp != bdp_comp ||
            resend_wr_entry->send_idx != old_send_idx ||
            resend_wr_entry->target_idx != old_target_idx) {
            continue;
        }

        const uint64_t resend_wr_id = resend_wr_entry->wr_id;
        uint32_t resend_send_idx = new_send_idx;
        uint32_t resend_target_idx = new_target_idx;
        if (resend_wr_entry->fixed_port) {
            /* A pinned WR keeps its fixed target port and only switches the
             * local exit. The old egress is already invalid at this point, so
             * a miss here means no exit reaches the pinned target; the WR
             * stays put and its own CQE reports the error to the caller. */
            resend_target_idx = old_target_idx;
            if (schedule_send_fixed(&resend_wr_entry->target_vjetty->v_tjetty, bdp_comp,
                                    resend_target_idx, &resend_send_idx) != 0) {
                continue;
            }
        }
        atomic_fetch_sub(&bdp_comp->sqe_cnt[old_send_idx][old_target_idx], 1);
        if (bondp_resend_jfs_wr(bdp_comp, resend_wr_entry,
                                resend_send_idx, resend_target_idx) != 0) {
            URMA_LOG_ERR_RL("Failed to resend %s jfs wr, wr_id=%lu\n", reason, resend_wr_id);
        }
    }
}

#define COLDHOT_PATH_FMT "wr_id=%lu, vjetty_id=%u, vtjetty_id=%u, from=[%u, %u]"
#define COLDHOT_PATH_ARGS(entry, src, dst) \
    (unsigned long)(entry)->wr_id, (entry)->bdp_comp->v_jetty.jetty_id.id, \
    (entry)->target_vjetty->v_tjetty.id.id, (uint32_t)(src), (dst)
#define COLDHOT_ENDPOINT_FMT "fixed_port=%d, local_eid=" EID_FMT ", remote_eid=" EID_FMT
#define COLDHOT_ENDPOINT_ARGS(entry) \
    (entry)->fixed_port, EID_ARGS((entry)->bdp_comp->v_jetty.jetty_id.eid), \
    EID_ARGS((entry)->target_vjetty->v_tjetty.id.eid)

static void coldhot_park_wr(jfs_wr_entry_t *entry, urma_cr_status_t status)
{
    _Static_assert(URMA_UBAGG_DEV_MAX_NUM - 1 <= UINT8_MAX, "cold_from_idx must fit every local port index");
    entry->cold_from_idx = (uint8_t)entry->send_idx;
    entry->cold_fault_status = status;
    entry->cold_pending = true;
    entry->rnr_retry_pending = false;
    entry->send_idx = BONDP_INVALID_IDX;
}

/* COLD standby: move every in-flight WR of the failed path into the deferred
 * (cold_pending) queue, excluding the triggering entry which the caller parks
 * itself. Called with send_lock held. */
static void bondp_coldhot_pending_matched(bondp_comp_t *bdp_comp, uint64_t trig_wr_id,
                                          uint32_t old_send_idx, uint32_t old_target_idx,
                                          urma_cr_status_t status)
{
    for (uint32_t i = 0; i < bdp_comp->send_wr_buf.max_wr_num; i++) {
        jfs_wr_entry_t *wr_entry = (jfs_wr_entry_t *)__wr_buf_idx(&bdp_comp->send_wr_buf, i);
        if (wr_entry->wr_id == trig_wr_id ||
            wr_entry->entry_type != WR_BUF_ENTRY_JFS ||
            wr_entry->bdp_comp != bdp_comp ||
            wr_entry->cold_pending ||
            wr_entry->send_idx != old_send_idx ||
            wr_entry->target_idx != old_target_idx) {
            continue;
        }
        /* An RNR-pending entry was already removed from sqe_cnt when its RNR
         * CR was handled. Detach it from the retry task (which targets this
         * soon-to-be-deleted egress) and park it so replay picks a new path. */
        if (!wr_entry->rnr_retry_pending) {
            atomic_fetch_sub(&bdp_comp->sqe_cnt[old_send_idx][old_target_idx], 1);
        }
        coldhot_park_wr(wr_entry, status);
    }
}

/* Park every in-flight WR sent on send_idx so it can be replayed on another
 * HOT path before this pjetty is flushed and deleted. */
void bondp_coldhot_pending_idx(bondp_comp_t *bdp_comp, uint32_t send_idx)
{
    if (bdp_comp == NULL || bdp_comp->send_wr_buf.entries == NULL) {
        return;
    }

    pthread_spin_lock(&bdp_comp->send_lock);
    for (uint32_t i = 0; i < bdp_comp->send_wr_buf.max_wr_num; i++) {
        jfs_wr_entry_t *wr_entry = (jfs_wr_entry_t *)__wr_buf_idx(&bdp_comp->send_wr_buf, i);
        if (wr_entry->entry_type != WR_BUF_ENTRY_JFS ||
            wr_entry->bdp_comp != bdp_comp ||
            wr_entry->cold_pending ||
            wr_entry->send_idx != send_idx) {
            continue;
        }
        if (!wr_entry->rnr_retry_pending) {
            atomic_fetch_sub(&bdp_comp->sqe_cnt[send_idx][wr_entry->target_idx], 1);
        }
        coldhot_park_wr(wr_entry, URMA_CR_SUCCESS);
    }
    pthread_spin_unlock(&bdp_comp->send_lock);
}

static void coldhot_log_replay(const jfs_wr_entry_t *entry, uint32_t old_target_idx)
{
    if (entry->cold_fault_status == URMA_CR_SUCCESS) {
        URMA_LOG_WARN_RL("Path switched, resend=yes, coldhot, " COLDHOT_PATH_FMT
                         ", to=[%u, %u], reason=demote, " COLDHOT_ENDPOINT_FMT "\n",
                         COLDHOT_PATH_ARGS(entry, entry->cold_from_idx, old_target_idx),
                         entry->send_idx, entry->target_idx, COLDHOT_ENDPOINT_ARGS(entry));
        return;
    }
    URMA_LOG_WARN_RL("Path switched, resend=yes, coldhot, " COLDHOT_PATH_FMT
                     ", to=[%u, %u], cr_status=%d, " COLDHOT_ENDPOINT_FMT "\n",
                     COLDHOT_PATH_ARGS(entry, entry->cold_from_idx, old_target_idx),
                     entry->send_idx, entry->target_idx, entry->cold_fault_status, COLDHOT_ENDPOINT_ARGS(entry));
}

void bondp_coldhot_replay_pending(bondp_comp_t *bdp_comp)
{
    if (bdp_comp == NULL || bdp_comp->send_wr_buf.entries == NULL) {
        return;
    }

    pthread_spin_lock(&bdp_comp->send_lock);
    if (bondp_coldhot_has_fault_retire(bdp_comp)) {
        pthread_spin_unlock(&bdp_comp->send_lock);
        return;
    }
    /* Log each destination path once per replay batch. */
    bool logged[URMA_UBAGG_DEV_MAX_NUM][URMA_UBAGG_DEV_MAX_NUM] = {0};
    for (uint32_t i = 0; i < bdp_comp->send_wr_buf.max_wr_num; i++) {
        jfs_wr_entry_t *wr_entry = (jfs_wr_entry_t *)__wr_buf_idx(&bdp_comp->send_wr_buf, i);
        if (wr_entry->entry_type != WR_BUF_ENTRY_JFS ||
            wr_entry->bdp_comp != bdp_comp ||
            !wr_entry->cold_pending) {
            continue;
        }
        uint32_t new_send_idx = BONDP_INVALID_IDX;
        uint32_t new_target_idx = BONDP_INVALID_IDX;
        int schedule_ret;
        if (wr_entry->fixed_port) {
            new_target_idx = wr_entry->target_idx;
            schedule_ret = schedule_send_fixed(&wr_entry->target_vjetty->v_tjetty, bdp_comp,
                                               new_target_idx, &new_send_idx);
        } else {
            schedule_ret = schedule_send(&wr_entry->target_vjetty->v_tjetty, bdp_comp,
                                         &new_send_idx, &new_target_idx,
                                         wr_entry->wr.flag.bs.has_drv_ext != 0 ? &wr_entry->info : NULL);
        }
        uint32_t old_target_idx = wr_entry->target_idx;
        bool resend = old_target_idx != BONDP_INVALID_IDX;
        if (schedule_ret != 0) {
            if (resend) {
                URMA_LOG_DEBUG_RL("Skip coldhot replay, schedule_ret=%d, " COLDHOT_PATH_FMT "\n",
                                  schedule_ret, COLDHOT_PATH_ARGS(wr_entry, wr_entry->cold_from_idx, old_target_idx));
            }
            continue;
        }
        wr_entry->cold_pending = false;
        int ret = bondp_resend_jfs_wr_impl(bdp_comp, wr_entry, new_send_idx, new_target_idx, false);
        if (ret != 0) {
            wr_entry->cold_pending = true;
            if (resend) {
                URMA_LOG_ERR_RL("Path switch failed, coldhot, resend_ret=%d, " COLDHOT_PATH_FMT
                                ", to=[%u, %u], " COLDHOT_ENDPOINT_FMT "\n",
                                ret, COLDHOT_PATH_ARGS(wr_entry, wr_entry->cold_from_idx, old_target_idx),
                                new_send_idx, new_target_idx, COLDHOT_ENDPOINT_ARGS(wr_entry));
            }
        } else if (resend && !logged[new_send_idx][new_target_idx]) {
            logged[new_send_idx][new_target_idx] = true;
            coldhot_log_replay(wr_entry, old_target_idx);
        }
    }
    pthread_spin_unlock(&bdp_comp->send_lock);
}

/*
 * Failover disabled: reclaim send wr entries stranded on the invalidated path
 * before the rebuild deletes the old pjetty and drops their unpolled CQEs.
 * No synthetic CR. RNR-pending entries are excluded: they have no in-flight
 * copy for the rebuild to drop, and their deferred retry task resubmits them
 * later. @exclude_wr (the triggering entry) is released by the caller via its
 * own CR. Called with send_lock held.
 */
static uint32_t reclaim_stranded_jfs_wrs(bondp_comp_t *bdp_comp, uint32_t send_idx,
                                         const jfs_wr_entry_t *exclude_wr)
{
    uint32_t reclaimed = 0;
    for (uint32_t i = 0; i < bdp_comp->send_wr_buf.max_wr_num; i++) {
        jfs_wr_entry_t *stale_wr = (jfs_wr_entry_t *)__wr_buf_idx(&bdp_comp->send_wr_buf, i);
        if (stale_wr == exclude_wr ||
            stale_wr->entry_type != WR_BUF_ENTRY_JFS ||
            stale_wr->bdp_comp != bdp_comp ||
            stale_wr->send_idx != send_idx ||
            stale_wr->rnr_retry_pending) {
            continue;
        }
        atomic_fetch_sub(&bdp_comp->sqe_cnt[send_idx][stale_wr->target_idx], 1);
        jfs_wr_put_refs(&stale_wr->wr);
        jfs_wr_buf_release(&bdp_comp->send_wr_buf, stale_wr);
        reclaimed++;
    }
    return reclaimed;
}

/*
 * Thread-local 16-slot cache for get_comp_by_cr.
 */
#define TL_COMP_CACHE_SLOTS 16

static bondp_comp_t *get_comp_by_cr(bondp_context_t *bdp_ctx, int dev_idx, urma_cr_t *cr)
{
    static thread_local bondp_context_t *tl_ctx;
    static thread_local uint32_t tl_gen;
    static thread_local int tl_fill_pos;
    static thread_local int tl_evict_pos;
    static thread_local struct {
        int dev_idx;
        uint32_t local_id;
        uint8_t type;
        bondp_comp_t *comp;
    } tl_slots[TL_COMP_CACHE_SLOTS];

    bdp_p_vjetty_type_t p_vjetty_type;
    if (cr->flag.bs.jetty != 0) {
        p_vjetty_type = JETTY;
    } else if (cr->flag.bs.s_r == 0) {
        p_vjetty_type = JFS;
    } else {
        p_vjetty_type = JFR;
    }
    /* Invalidate whole cache only if ctx or gen changed */
    bool cache_valid = true;
    uint32_t cur_gen = atomic_load(&bdp_ctx->p_vjetty_id_table.gen);
    if (tl_ctx != bdp_ctx || tl_gen != cur_gen) {
        for (int i = 0; i < TL_COMP_CACHE_SLOTS; i++) {
            tl_slots[i].comp = NULL;
        }
        tl_ctx = bdp_ctx;
        tl_gen = cur_gen;
        tl_fill_pos = 0;
        tl_evict_pos = 0;
        cache_valid = false;
    }

    /* Fast path */
    if (cache_valid) {
        for (int i = 0; i < TL_COMP_CACHE_SLOTS; i++) {
            if (tl_slots[i].comp == NULL) {
                break;
            }
            if (tl_slots[i].dev_idx == dev_idx &&
                tl_slots[i].local_id == cr->local_id &&
                tl_slots[i].type == (uint8_t)p_vjetty_type) {
                bondp_comp_t *comp = tl_slots[i].comp;
                if (atomic_load(&bdp_ctx->p_vjetty_id_table.gen) != tl_gen) {
                    break;
                }
                atomic_fetch_add(&comp->use_cnt.atomic_cnt, 1);
                if (atomic_load(&bdp_ctx->p_vjetty_id_table.gen) != tl_gen) {
                    atomic_fetch_sub(&comp->use_cnt.atomic_cnt, 1);
                    for (int j = 0; j < TL_COMP_CACHE_SLOTS; j++) {
                        tl_slots[j].comp = NULL;
                    }
                    tl_fill_pos = 0;
                    tl_evict_pos = 0;
                    break;
                }
                return comp;
            }
        }
    }
    /* Slow path: cache miss ->rwlock + hash-table lookup. */
    urma_jetty_id_t pjetty_id = {
        .eid = bdp_ctx->p_ctxs[dev_idx]->eid,
        .id = cr->local_id,
    };
    pthread_rwlock_rdlock(&bdp_ctx->p_vjetty_id_table.lock);
    bondp_comp_t *comp = bdp_p_vjetty_id_table_lookup_comp_without_lock(
        &bdp_ctx->p_vjetty_id_table, pjetty_id, p_vjetty_type);
    if (comp == NULL) {
        pthread_rwlock_unlock(&bdp_ctx->p_vjetty_id_table.lock);
        return NULL;
    }
    atomic_fetch_add(&comp->use_cnt.atomic_cnt, 1);
    cur_gen = atomic_load(&bdp_ctx->p_vjetty_id_table.gen);
    pthread_rwlock_unlock(&bdp_ctx->p_vjetty_id_table.lock);

    tl_gen = cur_gen;
    int slot;
    if (tl_fill_pos < TL_COMP_CACHE_SLOTS) {
        slot = tl_fill_pos++;
    } else {
        slot = tl_evict_pos;
        tl_evict_pos = (tl_evict_pos + 1) & (TL_COMP_CACHE_SLOTS - 1);
    }
    tl_slots[slot].dev_idx = dev_idx;
    tl_slots[slot].local_id = cr->local_id;
    tl_slots[slot].type = (uint8_t)p_vjetty_type;
    tl_slots[slot].comp = comp;

    return comp;
}

static inline void put_comp(bondp_comp_t *bdp_comp)
{
    if (bdp_comp == NULL) {
        return;
    }
    atomic_fetch_sub(&bdp_comp->use_cnt.atomic_cnt, 1);
}

static cr_convert_ret_t handle_recv_cr_without_backup(bondp_context_t *bdp_ctx, int idx, urma_cr_t *cr)
{
    bondp_comp_t *recv_comp = get_comp_by_cr(bdp_ctx, idx, cr);
    if (recv_comp == NULL) {
        URMA_LOG_WARN_RL("Local jetty not found, skip recv cr, idx=%d, local_id=%u\n", idx, cr->local_id);
        return CONVERT_SKIP;
    }
    bondp_comp_t *count_comp = get_recv_count_comp(recv_comp);
    if (count_comp == NULL) {
        URMA_LOG_ERR_RL("Failed to get count comp in recv cr without backup, idx=%d, local_id=%u\n", idx, cr->local_id);
        put_comp(recv_comp);
        return CONVERT_FAIL;
    }
    if (idx < 0 || idx >= URMA_UBAGG_DEV_MAX_NUM) {
        URMA_LOG_ERR_RL("Invalid idx=%d in recv cr without backup.\n", idx);
        put_comp(recv_comp);
        return CONVERT_FAIL;
    }
    if (count_comp->rqe_cnt[idx] == 0) {
        URMA_LOG_WARN_RL("recv cr without backup rqe_cnt underflow risk, idx=%d, local_id=%u\n", idx, cr->local_id);
    } else {
        count_comp->rqe_cnt[idx] -= 1;
    }
    uint32_t msn = 0;
    convert_pcr_to_vcr(cr, bdp_ctx, &msn);
    urma_jetty_id_t *comp_id = get_comp_urma_jetty_id(recv_comp);
    if (comp_id == NULL) {
        URMA_LOG_ERR_RL("Failed to get comp local_id in recv cr without backup.\n");
        put_comp(recv_comp);
        return CONVERT_FAIL;
    }
    cr->local_id = comp_id->id;
    put_comp(recv_comp);
    return CONVERT_SUCCESS;
}

static cr_convert_ret_t handle_fake_cr_with_store(bondp_context_t *bdp_ctx, int idx, urma_cr_t *cr)
{
    bondp_comp_t *comp = get_comp_by_cr(bdp_ctx, idx, cr);
    if (comp == NULL) {
        URMA_LOG_WARN_RL("Local jetty not found, skip fake cr, idx=%d, local_id=%u\n", idx, cr->local_id);
        return CONVERT_SKIP;
    }

    uint32_t target_state_bit = 0;
    if (cr->status == URMA_CR_WR_SUSPEND_DONE) {
        target_state_bit = PJETTY_SUSPEND_DONE;
    } else if (cr->status == URMA_CR_WR_FLUSH_ERR_DONE) {
        target_state_bit = PJETTY_FLUSH_ERROR_DONE;
    } else {
        URMA_LOG_ERR_RL("Invalid cr error status=%d\n", cr->status);
        put_comp(comp);
        return CONVERT_FAIL;
    }
    atomic_fetch_or(&comp->pjettys_error_done[idx], target_state_bit);
    bool all_reported = true;
    // pjetty_idx
    for (int idx = 0; idx < URMA_UBAGG_DEV_MAX_NUM; idx++) {
        if (comp->members[idx] == NULL) {
            continue;
        }
        if ((atomic_load(&comp->pjettys_error_done[idx]) & target_state_bit) == 0) {
            all_reported = false;
            break;
        }
    }
    if (all_reported && comp->modify_to_error) {
        cr->local_id = get_comp_urma_jetty_id(comp)->id;
        /* Caller should copy this CR to output array. */
        put_comp(comp);
        return CONVERT_SUCCESS;
    }
    put_comp(comp);
    return CONVERT_SKIP;
}

/* Locked re-validation of a WR entry snapshot taken before send_lock. The
 * wr_id comparison (per-slot generation) additionally rejects an entry that
 * was released and re-allocated to a new WR on the same path while we were
 * waiting for the lock; resends reuse the entry, so a live entry's wr_id
 * never changes. */
static inline bool is_send_wr_entry_matched(const jfs_wr_entry_t *wr_entry,
                                            const bondp_comp_t *bdp_comp, uint64_t wr_id,
                                            uint32_t send_idx, uint32_t target_idx)
{
    return wr_entry->wr_id == wr_id &&
           wr_entry->entry_type == WR_BUF_ENTRY_JFS &&
           wr_entry->bdp_comp == bdp_comp &&
           wr_entry->send_idx == send_idx &&
           wr_entry->target_idx == target_idx;
}

static cr_convert_ret_t handle_send_cr_with_store(bondp_context_t *bdp_ctx, int idx, urma_cr_t *cr)
{
    const uint64_t wr_id = cr->user_ctx;
    bondp_comp_t *bdp_comp = get_comp_by_cr(bdp_ctx, idx, cr);
    if (bdp_comp == NULL) {
        URMA_LOG_WARN_RL("Local jetty not found, skip send cr, idx=%d, local_id=%u\n", idx, cr->local_id);
        return CONVERT_SKIP;
    }

    /* AUTO_SKIP_FAULTY: mark status 4 before the WR entry lookup, because a
     * failover-resent WR's entry may already be released by its backup-path
     * completion while this CR still reports a real fault of the pjetty now
     * installed at idx. Validate the instance under send_lock so late CRs from
     * a rebuilt pjetty are dropped. Valid for both Jetty and JFS (same-layout
     * union slot). */
    if (bondp_auto_skip_active(bdp_comp->bondp_ctx) &&
        cr->status == URMA_CR_LOC_ACCESS_ERR &&
        idx >= 0 && (uint32_t)idx < URMA_UBAGG_DEV_MAX_NUM) {
        bool current_pjetty_cr = false;
        (void)pthread_spin_lock(&bdp_comp->send_lock);
        urma_jetty_t *cur_pjetty = bdp_comp->p_jetty[idx];
        if (cur_pjetty != NULL && cr->local_id == cur_pjetty->jetty_id.id) {
            current_pjetty_cr = true;
            bondp_set_port_status_bad(bdp_comp->bondp_ctx, (uint32_t)idx);
        }
        (void)pthread_spin_unlock(&bdp_comp->send_lock);
        if (!current_pjetty_cr) {
            URMA_LOG_WARN_RL("Ignore stale status 4 from old pjetty, idx=%d, cr_local_id=%u\n",
                             idx, cr->local_id);
        }
    }

    jfs_wr_entry_t *wr_entry = jfs_wr_buf_get(&bdp_comp->send_wr_buf, wr_id);
    if ((wr_entry == NULL) || (wr_entry->entry_type != WR_BUF_ENTRY_JFS)) {
        /*
         * For backup path retransmission: the CR for the retransmitted WR may complete
         * before the error-reporting CR from the original path, causing premature WR
         * entry release and NULL retrieval. The current fix is to skip these CRs,
         * but this is risky because subsequent WRs may reuse the same memory,
         * resulting in WR/CR mismatch.
         */
        put_comp(bdp_comp);
        return CONVERT_SKIP;
    }
    uint32_t send_idx = wr_entry->send_idx;
    uint32_t target_idx = wr_entry->target_idx;

    /* Validate stored indices before array access and conversion to scheduler ints. */
    if (idx < 0 || (uint32_t)idx != send_idx ||
        send_idx >= URMA_UBAGG_DEV_MAX_NUM || target_idx >= URMA_UBAGG_DEV_MAX_NUM) {
        put_comp(bdp_comp);
        return CONVERT_SKIP;
    }
    if (atomic_load(&bdp_comp->valid[idx]) == false) {
        /*
         * Path was invalidated by a previous failover CR, but this WR was not
         * resent to a backup path (idx == send_idx). Return this CR to the
         * user and release the WR entry instead of silently dropping it.
         */
        goto CONVERT_CR;
    }

    const bondp_context_t *comp_ctx = bdp_comp->bondp_ctx;
    if (comp_ctx->enable_rnr_retry && is_rnr_retry_cr(cr) && !bdp_comp->modify_to_error) {
        (void)pthread_spin_lock(&bdp_comp->send_lock);
        if (!is_send_wr_entry_matched(wr_entry, bdp_comp, wr_id, send_idx, target_idx)) {
            (void)pthread_spin_unlock(&bdp_comp->send_lock);
            put_comp(bdp_comp);
            return CONVERT_SKIP;
        }

        uint64_t user_ctx = wr_entry->user_ctx;
        uint32_t retry_cnt = wr_entry->rnr_retry_cnt;
        atomic_fetch_sub(&bdp_comp->sqe_cnt[send_idx][target_idx], 1);
        wr_entry->rnr_retry_pending = true;
        if (retry_cnt == 0) {
            wr_entry->rnr_retry_cnt++;
            if (bondp_resend_jfs_wr(bdp_comp, wr_entry, send_idx, target_idx) != 0) {
                URMA_LOG_ERR_RL("Failed to resend first rnr retry jfs wr, wr_id=%lu\n", wr_id);
            } else {
                cr->status = BOND_CR_FLOW_CONTROL_NOTIFY;
            }
        } else if (retry_cnt >= comp_ctx->rnr_retry_max) {
            URMA_LOG_ERR_RL("RNR retry exceeded, wr_id=%lu retry_cnt=%u retry_max=%lu\n",
                            wr_id, retry_cnt, comp_ctx->rnr_retry_max);
            wr_entry->rnr_retry_pending = false;
            jfs_wr_put_refs(&wr_entry->wr);
            jfs_wr_buf_release(&bdp_comp->send_wr_buf, wr_entry);
        } else {
            bool new_task = false;
            int schedule_ret = bondp_rnr_retry_schedule(bdp_comp, send_idx, retry_cnt, &new_task);
            if (schedule_ret != 0) {
                URMA_LOG_ERR_RL("Failed to schedule rnr retry jfs wr, wr_id=%lu retry_cnt=%u retry_max=%lu\n",
                                wr_id, retry_cnt, comp_ctx->rnr_retry_max);
                wr_entry->rnr_retry_pending = false;
                jfs_wr_put_refs(&wr_entry->wr);
                jfs_wr_buf_release(&bdp_comp->send_wr_buf, wr_entry);
            } else {
                wr_entry->rnr_retry_cnt++;
                cr->status = BOND_CR_FLOW_CONTROL_NOTIFY;
                if (new_task) {
                    URMA_LOG_INFO_RL("Schedule RNR retry resend, path=[%u, %u], "
                                     "retry_cnt=%u, local_id=%u, tjetty_id=%u\n",
                                     send_idx, target_idx, retry_cnt,
                                     get_comp_urma_jetty_id(bdp_comp)->id,
                                     wr_entry->target_vjetty->v_tjetty.id.id);
                }
            }
        }
        uint32_t msn = 0;
        convert_pcr_to_vcr(cr, bdp_comp->bondp_ctx, &msn);
        cr->local_id = get_comp_urma_jetty_id(bdp_comp)->id;
        cr->user_ctx = user_ctx;
        (void)pthread_spin_unlock(&bdp_comp->send_lock);
        put_comp(bdp_comp);
        return CONVERT_SUCCESS;
    }

    if (is_failover_cr(cr) && !bdp_comp->modify_to_error) {
        struct bondp_coldhot_event *fault_event = NULL;
        if (bondp_coldhot_active(bdp_comp)) {
            fault_event = bondp_coldhot_alloc_fault_event(
                bdp_comp->bondp_ctx, bdp_comp->v_jetty.jetty_id.id, send_idx);
        }
        (void)pthread_spin_lock(&bdp_comp->send_lock);
        if (!is_send_wr_entry_matched(wr_entry, bdp_comp, wr_id, send_idx, target_idx)) {
            /* Another thread (cold/hot manager or concurrent poller) already
             * parked, resent or recycled this WR while we were waiting for
             * the lock; this CR is stale and the completion comes from the
             * new path. The fault event is still submitted: the path fault
             * is real, and a duplicate FAULT is a no-op while the slot is
             * still demoted or retiring (events carry no pjetty instance
             * identity, so this guarantee lapses once the slot is rebuilt). */
            (void)pthread_spin_unlock(&bdp_comp->send_lock);
            if (fault_event != NULL) {
                (void)bondp_coldhot_submit_event(fault_event);
            }
            URMA_LOG_WARN_RL("Ignore stale failover cr, wr_id=%lu, idx=%d, "
                             "send_idx=%u, target_idx=%u\n",
                             wr_id, idx, send_idx, target_idx);
            put_comp(bdp_comp);
            return CONVERT_SKIP;
        }
        if (cr->status == URMA_CR_LOC_ACCESS_ERR &&
            send_idx < URMA_UBAGG_DEV_MAX_NUM) {
            bondp_set_port_status_bad(bdp_comp->bondp_ctx, send_idx);
        }
        pthread_spin_lock(&bdp_ctx->hc_state_lock);
        bdp_comp->fault_seq[send_idx] = ++bdp_ctx->hc_seq;
        atomic_store(&bdp_comp->hc_valid[send_idx], false);
        atomic_store(&bdp_comp->valid[send_idx], false);
        pthread_spin_unlock(&bdp_ctx->hc_state_lock);
        bondp_target_jetty_t *bdp_tjetty = wr_entry->target_vjetty;
        if (cr->status == URMA_CR_LOC_ACCESS_ERR) {
            bondp_hc_tjetty_sync_valid(bdp_tjetty);
        } else {
            bondp_hc_tjetty_fault(bdp_tjetty, send_idx, target_idx);
        }
        bondp_p_target_jetty_t *skip_p_tjetty = bondp_find_p_tjetty(bdp_tjetty, send_idx, target_idx);
        if (skip_p_tjetty != NULL) {
            atomic_store(&skip_p_tjetty->valid, false);
        }

        if (bondp_coldhot_active(bdp_comp)) {
            uint32_t old_send_idx = send_idx;
            uint32_t old_target_idx = target_idx;
            if (fault_event == NULL) {
                URMA_LOG_WARN_RL("Path switch failed, coldhot, reason=fault_event_alloc, cr_status=%d, "
                                 COLDHOT_PATH_FMT ", " COLDHOT_ENDPOINT_FMT "\n", cr->status,
                                 COLDHOT_PATH_ARGS(wr_entry, send_idx, target_idx), COLDHOT_ENDPOINT_ARGS(wr_entry));
                /* Keep the old error path when no manager event can be queued. */
                (void)reclaim_stranded_jfs_wrs(bdp_comp, old_send_idx, wr_entry);
                (void)pthread_spin_unlock(&bdp_comp->send_lock);
                goto CONVERT_CR;
            }
            bondp_coldhot_mark_fault_retire(bdp_comp, old_send_idx);
            if (bondp_coldhot_has_recovery_path(bdp_comp, old_send_idx)) {
                URMA_LOG_WARN_RL("Path switching, coldhot, reason=fault, cr_status=%d, "
                                 COLDHOT_PATH_FMT ", " COLDHOT_ENDPOINT_FMT "\n", cr->status,
                                 COLDHOT_PATH_ARGS(wr_entry, send_idx, target_idx), COLDHOT_ENDPOINT_ARGS(wr_entry));
                /* Park this path while another HOT can serve replay or a COLD
                 * candidate can be promoted. The manager replays after the
                 * faulty pjetty has been safely retired. */
                atomic_fetch_sub(&bdp_comp->sqe_cnt[old_send_idx][old_target_idx], 1);
                coldhot_park_wr(wr_entry, cr->status);
                bondp_coldhot_pending_matched(bdp_comp, wr_id, old_send_idx, old_target_idx, cr->status);
                (void)pthread_spin_unlock(&bdp_comp->send_lock);
                if (bondp_coldhot_submit_event(fault_event) != 0) {
                    URMA_LOG_ERR_RL("Failed to queue cold/hot FAULT, vjetty_id=%u, pjetty_idx=%u\n",
                                    bdp_comp->v_jetty.jetty_id.id, old_send_idx);
                }
                put_comp(bdp_comp);
                return CONVERT_SKIP;
            }
            URMA_LOG_ERR_RL("Path switch failed, coldhot, reason=no_recovery_path, cr_status=%d, "
                            COLDHOT_PATH_FMT ", " COLDHOT_ENDPOINT_FMT "\n", cr->status,
                            COLDHOT_PATH_ARGS(wr_entry, send_idx, target_idx), COLDHOT_ENDPOINT_ARGS(wr_entry));
            /* No usable HOT or activatable COLD is left: reclaim the other
             * stranded WRs and return this one through its error CR below. */
            (void)reclaim_stranded_jfs_wrs(bdp_comp, old_send_idx, wr_entry);
            (void)pthread_spin_unlock(&bdp_comp->send_lock);
            if (bondp_coldhot_submit_event(fault_event) != 0) {
                URMA_LOG_ERR_RL("Failed to queue cold/hot FAULT, vjetty_id=%u, pjetty_idx=%u\n",
                                bdp_comp->v_jetty.jetty_id.id, old_send_idx);
            }
            goto CONVERT_CR;
        }

        /*
         * Failover disabled: reclaim the WRs stranded on the invalidated path
         * before the rebuild is scheduled; the triggering WR is excluded and
         * released with its own CR at CONVERT_CR. Gated on enable_failback:
         * without a rebuild the pjetty is never deleted, no CQE is dropped,
         * and the stranded WRs are released naturally with their own error
         * CRs by the valid==false path below.
         */
        if (!comp_ctx->enable_failover && comp_ctx->enable_failback) {
            uint32_t reclaimed_cnt = reclaim_stranded_jfs_wrs(bdp_comp, send_idx, wr_entry);
            if (reclaimed_cnt != 0) {
                URMA_LOG_DEBUG("Reclaimed stranded send wrs before pjetty rebuild, "
                               "vjetty_id=%u, pjetty_idx=%u, cnt=%u\n",
                               bdp_comp->v_jetty.jetty_id.id, send_idx, reclaimed_cnt);
            }
        }
        if (is_need_rebuild_jetty(cr) && comp_ctx->enable_failback) {
            int ret = bondp_fb_add_task(bdp_comp->bondp_ctx, bdp_comp->v_jetty.jetty_id.id, send_idx,
                                        BONDP_FB_REBUILD_DELAY_MS, false);
            if (ret != 0 && ret != -EEXIST) {
                URMA_LOG_WARN_RL("Failed to add failback task, vjetty_id=%u, pjetty_idx=%u, ret=%d\n",
                                 bdp_comp->v_jetty.jetty_id.id, send_idx, ret);
            }
        } else {
            atomic_store(&bdp_comp->rebuild_done[send_idx], true);
        }

        if (!comp_ctx->enable_failover) {
            URMA_LOG_WARN("Path switched, resend=no, wr_id=%lu, "
                          "vjetty_id=%u, vtjetty_id=%u, from=[%u, %u], cr_status=%d, "
                          "local_eid=" EID_FMT ", remote_eid=" EID_FMT "\n",
                          wr_id, bdp_comp->v_jetty.jetty_id.id,
                          wr_entry->target_vjetty->v_tjetty.id.id,
                          send_idx, target_idx, cr->status,
                          EID_ARGS(bdp_comp->v_jetty.jetty_id.eid),
                          EID_ARGS(wr_entry->target_vjetty->v_tjetty.id.eid));
            (void)pthread_spin_unlock(&bdp_comp->send_lock);
            goto CONVERT_CR;
        }

        /* A pinned WR keeps its fixed target port and only switches the local exit; if no
         * local exit can reach the target, the error CQE is returned to the user. */
        bool fixed_port = wr_entry->fixed_port;
        /* choose the failover route(0 or 1) through send_idx and target_idx */
        uint32_t new_send_idx = send_idx;
        uint32_t new_target_idx = target_idx;
        int schedule_ret;
        if (fixed_port) {
            schedule_ret = schedule_send_fixed(&wr_entry->target_vjetty->v_tjetty, bdp_comp,
                                               new_target_idx, &new_send_idx);
        } else {
            schedule_ret = schedule_send(&wr_entry->target_vjetty->v_tjetty, bdp_comp,
                                         &new_send_idx, &new_target_idx,
                                         wr_entry->wr.flag.bs.has_drv_ext != 0 ? &wr_entry->info : NULL);
        }
        if (schedule_ret != 0) {
            /*
             * When all ports are invalid and no port is available to resend the wr,
             * this error CQE is returned directly to the upper layer.
             */
            URMA_LOG_ERR_RL("Path switched failed, no valid path, wr_id=%lu, "
                            "vjetty_id=%u, vtjetty_id=%u, from=[%u, %u], cr_status=%d, "
                            "local_eid=" EID_FMT ", remote_eid=" EID_FMT "\n",
                            wr_id, bdp_comp->v_jetty.jetty_id.id,
                            wr_entry->target_vjetty->v_tjetty.id.id,
                            send_idx, target_idx, cr->status,
                            EID_ARGS(bdp_comp->v_jetty.jetty_id.eid),
                            EID_ARGS(wr_entry->target_vjetty->v_tjetty.id.eid));
            (void)pthread_spin_unlock(&bdp_comp->send_lock);
            goto CONVERT_CR;
        }

        URMA_LOG_WARN("Path switched, resend=yes, wr_id=%lu, "
                      "vjetty_id=%u, vtjetty_id=%u, "
                      "from=[%u, %u], to=[%u, %u], cr_status=%d, fixed_port=%d, "
                      "local_eid=" EID_FMT ", remote_eid=" EID_FMT "\n",
                      wr_id, bdp_comp->v_jetty.jetty_id.id, wr_entry->target_vjetty->v_tjetty.id.id,
                      send_idx, target_idx, new_send_idx, new_target_idx, cr->status, fixed_port,
                      EID_ARGS(bdp_comp->v_jetty.jetty_id.eid),
                      EID_ARGS(wr_entry->target_vjetty->v_tjetty.id.eid));
        urma_ubagg_switch_inc();

        /*
         * NOTE: aggregation-device failover does NOT guarantee strict WR
         * ordering. Only the failover-triggering WR is resent first; the
         * other in-flight WRs are resent in slot order, which does not
         * track submission order (LIFO free-list slot reuse). The peer may
         * therefore execute SEND/WRITE/atomic operations out of submission
         * order after a path switch.
         */
        resend_matched_jfs_wrs(bdp_comp, wr_entry->wr_id, send_idx, target_idx,
                               new_send_idx, new_target_idx, "failover");
        (void)pthread_spin_unlock(&bdp_comp->send_lock);
        put_comp(bdp_comp);
        return CONVERT_SKIP;
    }

CONVERT_CR:
    pthread_spin_lock(&bdp_comp->send_lock);
    if (!is_send_wr_entry_matched(wr_entry, bdp_comp, wr_id, send_idx, target_idx)) {
        /*
         * Another polling thread may have already resent this WR to a backup
         * path (updating send_idx/target_idx) while holding send_lock.
         * This CQE is stale; skip it to avoid double-decrement of sqe_cnt
         * and premature release of a still-in-flight resent WR entry.
         */
        pthread_spin_unlock(&bdp_comp->send_lock);
        put_comp(bdp_comp);
        return CONVERT_SKIP;
    }
    atomic_fetch_sub(&bdp_comp->sqe_cnt[send_idx][target_idx], 1);

    uint32_t msn = 0;
    convert_pcr_to_vcr(cr, bdp_comp->bondp_ctx, &msn);
    cr->local_id = get_comp_urma_jetty_id(bdp_comp)->id;
    cr->user_ctx = wr_entry->user_ctx;
    jfs_wr_put_refs(&wr_entry->wr);
    jfs_wr_buf_release(&bdp_comp->send_wr_buf, wr_entry);
    pthread_spin_unlock(&bdp_comp->send_lock);
    put_comp(bdp_comp);
    return CONVERT_SUCCESS;
}

static cr_convert_ret_t handle_recv_cr_with_store(bondp_context_t *bdp_ctx, int idx, urma_cr_t *cr)
{
    bondp_comp_t *recv_comp = get_comp_by_cr(bdp_ctx, idx, cr);
    if (recv_comp == NULL) {
        URMA_LOG_WARN_RL("Local jetty not found, skip recv cr, idx=%d, local_id=%u\n", idx, cr->local_id);
        return CONVERT_SKIP;
    }

    const uint64_t wr_id = cr->user_ctx;
    wr_buf_t *recv_wr_buf = get_recv_wr_buf(recv_comp);
    if (recv_wr_buf == NULL) {
        URMA_LOG_ERR_RL("Failed to get recv_wr_buf, comp_type:%d\n", recv_comp->comp_type);
        put_comp(recv_comp);
        return CONVERT_FAIL;
    }

    jfr_wr_entry_t *wr_entry = jfr_wr_buf_get(recv_wr_buf, wr_id);
    if (wr_entry == NULL || wr_entry->entry_type != WR_BUF_ENTRY_JFR) {
        // entry_type must be JFR, otherwise it is a stale/reused entry
        put_comp(recv_comp);
        return CONVERT_FAIL;
    }

    bondp_comp_t *post_comp = wr_entry->bdp_comp;
    bondp_comp_t *jfr = get_recv_count_comp(post_comp);
    uint32_t recv_idx = wr_entry->recv_idx;
    uint32_t msn = 0;
    convert_pcr_to_vcr(cr, bdp_ctx, &msn);
    cr->local_id = recv_comp->v_jetty.jetty_id.id;
    cr->user_ctx = wr_entry->user_ctx;

    if (jfr->rqe_cnt[recv_idx] == 0) {
        URMA_LOG_WARN_RL("recv cr with store rqe_cnt underflow risk, idx=%u, local_id=%u\n",
                         recv_idx, cr->local_id);
    } else {
        jfr->rqe_cnt[recv_idx] -= 1;
    }

    bool msn_enable = bdp_ctx->msn_enable;
    if (!msn_enable) {
        goto CONVERT_SUCCESS_OUT;
    }

    /* Do de-duplicating */
    int ret = 0;
    urma_jetty_id_t target_jetty_id = cr->remote_id;
    bondp_conn_t *v_conn = NULL;
    ret = bondp_conn_table_get_or_create(&recv_comp->v_conn_table, &target_jetty_id, &v_conn);
    if (ret != 0) {
        jfr_wr_buf_release(recv_wr_buf, wr_entry);
        put_comp(recv_comp);
        return CONVERT_FAIL;
    }
    if (!bdp_slide_wnd_seq_in_window(&v_conn->recv_wnd, msn) || bdp_slide_wnd_has(&v_conn->recv_wnd, msn)) {
        URMA_LOG_DEBUG_RL("Rearm recv WR due to: outside of window=%d or duplicate %d\n",
                          !bdp_slide_wnd_seq_in_window(&v_conn->recv_wnd, msn),
                          bdp_slide_wnd_has(&v_conn->recv_wnd, msn));
        urma_jfr_wr_t *bad_wr = NULL;
        ret = comp_post_recv(post_comp, recv_idx, &wr_entry->wr, &bad_wr, 1);
        put_comp(recv_comp);
        return CONVERT_SKIP;
    }

    (void)bdp_slide_wnd_add(&v_conn->recv_wnd, msn);

CONVERT_SUCCESS_OUT:
    jfr_wr_buf_release(recv_wr_buf, wr_entry);
    put_comp(recv_comp);
    return CONVERT_SUCCESS;
}

/**
 * @param dev_idx: The index of pjfc used when polling jfc.
 * In fact, what we need is the index of pjetty relative to vjetty, but we cannot obtain it when calling this function.
 * Considering that the binding relationship between pjfc and pjetty keeps their indices consistent,
 * we use the index of pjfc as the index for pjetty.
 */
static cr_convert_ret_t bondp_handle_cr_no_store(bondp_context_t *bdp_ctx, int idx, urma_cr_t *cr)
{
    bondp_comp_t *comp = get_comp_by_cr(bdp_ctx, idx, cr);
    if (comp == NULL) {
        URMA_LOG_WARN_RL("Local jetty not found, skip cr, idx=%d, local_id=%u\n", idx, cr->local_id);
        return CONVERT_SKIP;
    }

    // Special handling is applied to the CRs constructed by the hardware of SUSPEND_DONE and FLUSH_ERROR_DONE.
    if (is_fake_cr(cr)) {
        cr->local_id = comp->v_jetty.jetty_id.id;
        put_comp(comp);
        return CONVERT_SUCCESS;
    }

    if (is_recv_cr(cr)) {
        comp->rqe_cnt[idx] -= 1;
    } else {
        atomic_fetch_sub(&comp->sqe_cnt[idx][0], 1);
    }

    uint32_t msn = 0;
    convert_pcr_to_vcr(cr, bdp_ctx, &msn);
    cr->local_id = comp->v_jetty.jetty_id.id;

    /* Caller should copy this CR to output array. */
    put_comp(comp);
    return CONVERT_SUCCESS;
}

static cr_convert_ret_t bondp_handle_cr_with_store(bondp_context_t *bdp_ctx, int idx, urma_cr_t *cr)
{
    if (is_fake_cr(cr)) {
        return handle_fake_cr_with_store(bdp_ctx, idx, cr);
    } else if (is_recv_cr(cr)) {
        return (bdp_ctx->msn_enable) ? handle_recv_cr_with_store(bdp_ctx, idx, cr)
                                     : handle_recv_cr_without_backup(bdp_ctx, idx, cr);
    } else {
        return handle_send_cr_with_store(bdp_ctx, idx, cr);
    }
}

int bondp_poll_jfc(urma_jfc_t *jfc, int cr_cnt, urma_cr_t *cr)
{
    PERF_PROFILING_START(BOND_POLL_JFC);
    static thread_local urma_cr_t pcr_buf[URMA_UBAGG_MAX_CR_CNT_PER_DEV];
    bondp_context_t *bdp_ctx = CONTAINER_OF_FIELD(jfc->urma_ctx, bondp_context_t, v_ctx);
    bondp_jfc_t *bdp_jfc = CONTAINER_OF_FIELD(jfc, bondp_jfc_t, v_jfc);
    int cr_cnt_remaining = cr_cnt;
    bool single_dev = is_single_dev_mode(bdp_ctx);
    uint32_t enabled_count = bdp_jfc->enabled_count;

    int hot_idx = atomic_load(&bdp_jfc->lasted_polled_jfc_idx);
    bool need_full_scan = false;
    bool hot_polled = false;
    /* Hot path is active-backup only */
    if (bdp_ctx->bonding_mode != BONDP_BONDING_MODE_BALANCE &&
        hot_idx >= 0 && bdp_jfc->p_jfc[hot_idx] != NULL) {
        int pcr_cnt_max = cr_cnt_remaining > URMA_UBAGG_MAX_CR_CNT_PER_DEV
                              ? URMA_UBAGG_MAX_CR_CNT_PER_DEV
                              : cr_cnt_remaining;
        int pcr_cnt = urma_poll_jfc(bdp_jfc->p_jfc[hot_idx], pcr_cnt_max, pcr_buf);
        if (pcr_cnt < 0) {
            PERF_PROFILING_END(BOND_POLL_JFC);
            return pcr_cnt;
        }
        if (pcr_cnt > 0) {
            hot_polled = true;
            for (int cr_id = 0; cr_id < pcr_cnt; cr_id++) {
                urma_cr_t *pcr = &pcr_buf[cr_id];
                if (!need_full_scan && (is_failover_cr(pcr) || is_fake_cr(pcr))) {
                    need_full_scan = true;
                }
                cr_convert_ret_t conv_ret = single_dev
                                                ? bondp_handle_cr_no_store(bdp_ctx, hot_idx, pcr)
                                                : bondp_handle_cr_with_store(bdp_ctx, hot_idx, pcr);
                if (conv_ret == CONVERT_FAIL) {
                    PERF_PROFILING_END(BOND_POLL_JFC);
                    return -1;
                }
                if (conv_ret == CONVERT_SUCCESS) {
                    bondp_set_cr_port_idx(pcr, (uint32_t)hot_idx);
                    cr[cr_cnt - cr_cnt_remaining] = *pcr;
                    cr_cnt_remaining--;
                }
            }
            if (!need_full_scan &&
                cr_cnt_remaining < cr_cnt &&
                atomic_load(&bdp_jfc->fast_return_count) < BONDP_FAST_RETURN_THRESHOLD) {
                atomic_fetch_add(&bdp_jfc->fast_return_count, 1);
                atomic_store(&bdp_jfc->lasted_polled_jfc_idx, hot_idx);
                PERF_PROFILING_END(BOND_POLL_JFC);
                return cr_cnt - cr_cnt_remaining;
            }
        }
    }
    /* Full scan: hot_idx returned 0 or balance mode needs all paths. */
    atomic_store(&bdp_jfc->fast_return_count, 0);
    uint32_t start_n = 0;
    for (uint32_t n = 0; n < enabled_count; n++) {
        if ((int)bdp_jfc->enabled_indices[n] == hot_idx) {
            start_n = (n + 1) % enabled_count;
            break;
        }
    }
    for (uint32_t i = 0; i < enabled_count && cr_cnt_remaining > 0; i++) {
        uint32_t n = (start_n + i) % enabled_count;
        int idx = (int)bdp_jfc->enabled_indices[n];
        if (hot_polled && idx == hot_idx) {
            continue;
        }
        int pcr_cnt_max = cr_cnt_remaining > URMA_UBAGG_MAX_CR_CNT_PER_DEV
                              ? URMA_UBAGG_MAX_CR_CNT_PER_DEV
                              : cr_cnt_remaining;
        int pcr_cnt = urma_poll_jfc(bdp_jfc->p_jfc[idx], pcr_cnt_max, pcr_buf);
        if (pcr_cnt < 0) {
            PERF_PROFILING_END(BOND_POLL_JFC);
            return pcr_cnt;
        }
        if (pcr_cnt == 0) {
            continue;
        }
        for (int cr_id = 0; cr_id < pcr_cnt; cr_id++) {
            urma_cr_t *pcr = &pcr_buf[cr_id];
            cr_convert_ret_t conv_ret;
            if (single_dev) {
                conv_ret = bondp_handle_cr_no_store(bdp_ctx, idx, pcr);
            } else {
                conv_ret = bondp_handle_cr_with_store(bdp_ctx, idx, pcr);
            }
            if (conv_ret == CONVERT_FAIL) {
                PERF_PROFILING_END(BOND_POLL_JFC);
                return -1;
            }
            if (conv_ret == CONVERT_SUCCESS) {
                bondp_set_cr_port_idx(pcr, (uint32_t)idx);
                cr[cr_cnt - cr_cnt_remaining] = *pcr;
                cr_cnt_remaining--;
            }
        }
        atomic_store(&bdp_jfc->lasted_polled_jfc_idx, idx);
    }
    PERF_PROFILING_END(BOND_POLL_JFC);
    return cr_cnt - cr_cnt_remaining;
}

int bondp_flush_jetty(urma_jetty_t *jetty, int cr_cnt, urma_cr_t *cr)
{
    static thread_local urma_cr_t pcr_buf[URMA_UBAGG_MAX_CR_CNT_PER_DEV];

    bondp_context_t *bdp_ctx = CONTAINER_OF_FIELD(jetty->urma_ctx, bondp_context_t, v_ctx);
    bondp_comp_t *bdp_jetty = CONTAINER_OF_FIELD(jetty, bondp_comp_t, v_jetty);

    int cr_cnt_remaining = cr_cnt;

    for (int i = 0; i < URMA_UBAGG_DEV_MAX_NUM && cr_cnt_remaining > 0; i++) {
        if (bdp_jetty->p_jetty[i] == NULL) {
            continue;
        }

        int pcr_cnt_max = cr_cnt_remaining > URMA_UBAGG_MAX_CR_CNT_PER_DEV
                              ? URMA_UBAGG_MAX_CR_CNT_PER_DEV
                              : cr_cnt_remaining;
        int pcr_cnt = urma_flush_jetty(bdp_jetty->p_jetty[i], pcr_cnt_max, pcr_buf);
        if (pcr_cnt < 0) {
            URMA_LOG_ERR("Failed to flush pjetty[%d], pcr_cnt=%d\n", i, pcr_cnt);
            return pcr_cnt;
        }
        URMA_LOG_DEBUG("flush pjetty[%d], pcr_cnt=%d\n", i, pcr_cnt);
        if (pcr_cnt == 0) {
            continue;
        }

        for (int cr_id = 0; cr_id < pcr_cnt; cr_id++) {
            urma_cr_t *pcr = &pcr_buf[cr_id];
            cr_convert_ret_t conv_ret;

            if (is_single_dev_mode(bdp_ctx)) {
                conv_ret = bondp_handle_cr_no_store(bdp_ctx, i, pcr);
            } else {
                conv_ret = bondp_handle_cr_with_store(bdp_ctx, i, pcr);
            }
            if (conv_ret == CONVERT_FAIL) {
                return -1;
            }
            if (conv_ret == CONVERT_SUCCESS) {
                bondp_set_cr_port_idx(pcr, (uint32_t)i);
                cr[cr_cnt - cr_cnt_remaining] = *pcr;
                cr_cnt_remaining--;
            }
        }
    }

    return cr_cnt - cr_cnt_remaining;
}
