/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Description: urma_diag resource management implementation
 * Author: qianguoxin
 * Create: 2026-12-07
 * Note:
 * History: 2026-12-07   create file
 */

#include <arpa/inet.h>
#include <errno.h>
#include <malloc.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "diag.h"
#include "diag_ctrl.h"
#include "diag_res.h"

#define DIAG_TOKEN_VALUE (0xABCDEF)
/* each send WR owns a local + a remote SGE array */
#define DIAG_SGE_CNT_PER_WR        (2)
/* jetty index occupies the high 32 bits of wr->user_ctx */
#define DIAG_USER_CTX_JETTY_SHIFT  (32)

static urma_token_t g_diag_token = { .token = DIAG_TOKEN_VALUE };

/* UB device must use share jfr (enforced by urma_create_jetty core check) */
static bool ub_force_share_jfr(const diag_res_t *res, const diag_config_t *cfg)
{
    if (cfg->share_jfr) {
        return true;
    }
    return res->urma_ctx != NULL && res->urma_ctx->dev != NULL &&
           res->urma_ctx->dev->type == URMA_TRANSPORT_UB;
}

/* number of shared jfr (== recv CQs) when share_jfr is in effect */
static uint32_t shared_jfr_num(const diag_config_t *cfg)
{
    uint32_t n = cfg->jettys / cfg->jettys_pre_jfr;

    return (n == 0) ? 1 : n;
}

/* uboe set_tp_attr bitmaps (aligned with perftest) */
#define DIAG_SET_ATTR_BITMAP_UBOE       (0x1FC)
#define DIAG_SET_ATTR_CNT_UBOE          (7)
#define DIAG_SET_ATTR_BITMAP_SL_FLAG    (0x400)
#define DIAG_SET_ATTR_BITMAP_SPRAY_FLAG (1u << 15)

static int init_device(diag_res_t *res, const diag_config_t *cfg)
{
    urma_init_attr_t init_attr = { .token = 0, .uasid = 0 };
    urma_device_t *dev;
    char dev_name[URMA_MAX_NAME];

    /* seed random() so the two ends derive distinct tx_psn sequences */
    (void)srand((unsigned)time(NULL) ^ (unsigned)getpid());

    if (urma_init(&init_attr) != URMA_SUCCESS) {
        DIAG_ERROR("urma_diag: urma_init failed\n");
        return -1;
    }
    (void)snprintf(dev_name, sizeof(dev_name), "%s", cfg->dev_name);
    dev = urma_get_device_by_name(dev_name);
    if (dev == NULL) {
        DIAG_ERROR("urma_diag: get device %s failed\n", cfg->dev_name);
        goto uninit;
    }
    if (urma_query_device(dev, &res->dev_attr) != URMA_SUCCESS) {
        DIAG_ERROR("urma_diag: query device failed\n");
        goto uninit;
    }
    res->urma_ctx = urma_create_context(dev, cfg->eid_idx);
    if (res->urma_ctx == NULL) {
        DIAG_ERROR("urma_diag: create context failed\n");
        goto uninit;
    }
    res->eid = res->urma_ctx->eid;
    return 0;
uninit:
    (void)urma_uninit();
    return -1;
}

static void uninit_device(diag_res_t *res)
{
    if (res->urma_ctx != NULL) {
        (void)urma_delete_context(res->urma_ctx);
        res->urma_ctx = NULL;
    }
    (void)urma_uninit();
}

static int check_dev_cap(diag_res_t *res, const diag_config_t *cfg)
{
    if (cfg->op == DIAG_OP_WRITE && cfg->size > res->dev_attr.dev_cap.max_write_size) {
        DIAG_ERROR("urma_diag: size %u > max_write_size %u\n",
                   cfg->size, res->dev_attr.dev_cap.max_write_size);
        return -1;
    }
    if (cfg->op == DIAG_OP_READ && cfg->size > res->dev_attr.dev_cap.max_read_size) {
        DIAG_ERROR("urma_diag: size %u > max_read_size %u\n",
                   cfg->size, res->dev_attr.dev_cap.max_read_size);
        return -1;
    }
    if (cfg->jfc_depth > res->dev_attr.dev_cap.max_jfc_depth) {
        DIAG_ERROR("urma_diag: jfc_depth > max_jfc_depth\n");
        return -1;
    }
    if (cfg->jfs_depth > res->dev_attr.dev_cap.max_jfs_depth) {
        DIAG_ERROR("urma_diag: jfs_depth > max_jfs_depth\n");
        return -1;
    }
    if (cfg->op == DIAG_OP_WRITE) {
        uint32_t jfr_depth = DIAG_JFR_DEPTH(cfg->l);
        if (jfr_depth > res->dev_attr.dev_cap.max_jfr_depth) {
            DIAG_ERROR("urma_diag: jfr_depth %u > max_jfr_depth %u\n",
                       jfr_depth, res->dev_attr.dev_cap.max_jfr_depth);
            return -1;
        }
    }
    if (cfg->jettys > res->dev_attr.dev_cap.max_jetty) {
        DIAG_ERROR("urma_diag: jettys %u > max_jetty %u\n",
                   cfg->jettys, res->dev_attr.dev_cap.max_jetty);
        return -1;
    }
    if (cfg->sge_num > res->dev_attr.dev_cap.max_jfs_sge) {
        DIAG_ERROR("urma_diag: sge_num %u > max_jfs_sge %u\n",
                   cfg->sge_num, res->dev_attr.dev_cap.max_jfs_sge);
        return -1;
    }
    /* note: no sge_num check against max_jfr_sge here — recv WRs carry the
     * imm only and use a single SGE, so sge_num only limits the send side. */
    /* share_jfr: the shared recv queue depth is DIAG_JFR_DEPTH(l); pre-posting
     * DIAG_RECV_PER_JETTY (>= l) per jetty would exceed it when l*jettys > depth. */
    if (cfg->op == DIAG_OP_WRITE && ub_force_share_jfr(res, cfg) &&
        (uint64_t)cfg->l * cfg->jettys > DIAG_JFR_DEPTH(cfg->l)) {
        DIAG_ERROR("urma_diag: l*jettys %llu > jfr_depth %u (share_jfr)\n",
                   (unsigned long long)((uint64_t)cfg->l * cfg->jettys),
                   DIAG_JFR_DEPTH(cfg->l));
        return -1;
    }
    return 0;
}

/* The create steps below roll back their own partial resources on failure
 * with ordered goto labels (same style as urma_perftest), so diag_res_create
 * only has to release what the earlier steps created. */
static void destroy_jfc(diag_res_t *res, const diag_config_t *cfg);

static int create_jfc(diag_res_t *res, const diag_config_t *cfg)
{
    urma_jfc_cfg_t jfc_cfg;
    uint32_t i;

    /* share_jfr reuses one recv CQ per jettys_pre_jfr jetties, so only
     * shared_jfr_num recv CQs are needed. */
    res->share_jfr = ub_force_share_jfr(res, cfg);
    res->recv_jfc_num = res->share_jfr ? shared_jfr_num(cfg) : cfg->jettys;

    res->jfc_s = calloc(cfg->jettys, sizeof(urma_jfc_t *));
    res->jfc_r = calloc(res->recv_jfc_num, sizeof(urma_jfc_t *));
    if (res->jfc_s == NULL || res->jfc_r == NULL) {
        goto delete_jfc;
    }
    if (cfg->use_jfce) {
        res->jfce_s = calloc(cfg->jettys, sizeof(urma_jfce_t *));
        res->jfce_r = calloc(res->recv_jfc_num, sizeof(urma_jfce_t *));
        if (res->jfce_s == NULL || res->jfce_r == NULL) {
            goto delete_jfc;
        }
    }

    memset(&jfc_cfg, 0, sizeof(jfc_cfg));
    jfc_cfg.depth = cfg->jfc_depth;
    jfc_cfg.flag.bs.lock_free = cfg->lock_free ? 1 : 0;
    jfc_cfg.flag.bs.jfc_inline = cfg->jfc_inline ? 1 : 0;

    for (i = 0; i < cfg->jettys; i++) {
        if (cfg->use_jfce) {
            res->jfce_s[i] = urma_create_jfce(res->urma_ctx);
            if (res->jfce_s[i] == NULL) {
                DIAG_ERROR("urma_diag: create jfce_s[%u] failed\n", i);
                goto delete_jfc;
            }
            jfc_cfg.jfce = res->jfce_s[i];
        }
        res->jfc_s[i] = urma_create_jfc(res->urma_ctx, &jfc_cfg);
        if (res->jfc_s[i] == NULL) {
            DIAG_ERROR("urma_diag: create jfc_s[%u] failed\n", i);
            goto delete_jfc;
        }
    }

    for (i = 0; i < res->recv_jfc_num; i++) {
        if (cfg->use_jfce) {
            res->jfce_r[i] = urma_create_jfce(res->urma_ctx);
            if (res->jfce_r[i] == NULL) {
                DIAG_ERROR("urma_diag: create jfce_r[%u] failed\n", i);
                goto delete_jfc;
            }
            jfc_cfg.jfce = res->jfce_r[i];
        }
        res->jfc_r[i] = urma_create_jfc(res->urma_ctx, &jfc_cfg);
        if (res->jfc_r[i] == NULL) {
            DIAG_ERROR("urma_diag: create jfc_r[%u] failed\n", i);
            goto delete_jfc;
        }
    }
    return 0;

delete_jfc:
    destroy_jfc(res, cfg);
    return -1;
}

static void destroy_jfc(diag_res_t *res, const diag_config_t *cfg)
{
    uint32_t i;

    for (i = 0; i < cfg->jettys; i++) {
        if (res->jfc_s != NULL && res->jfc_s[i] != NULL) {
            (void)urma_delete_jfc(res->jfc_s[i]);
            res->jfc_s[i] = NULL;
        }
        if (cfg->use_jfce && res->jfce_s != NULL && res->jfce_s[i] != NULL) {
            (void)urma_delete_jfce(res->jfce_s[i]);
            res->jfce_s[i] = NULL;
        }
    }
    for (i = 0; i < res->recv_jfc_num; i++) {
        if (res->jfc_r != NULL && res->jfc_r[i] != NULL) {
            (void)urma_delete_jfc(res->jfc_r[i]);
            res->jfc_r[i] = NULL;
        }
        if (cfg->use_jfce && res->jfce_r != NULL && res->jfce_r[i] != NULL) {
            (void)urma_delete_jfce(res->jfce_r[i]);
            res->jfce_r[i] = NULL;
        }
    }
    free(res->jfc_s);
    free(res->jfc_r);
    res->jfc_s = NULL;
    res->jfc_r = NULL;
    if (cfg->use_jfce) {
        free(res->jfce_s);
        free(res->jfce_r);
        res->jfce_s = NULL;
        res->jfce_r = NULL;
    }
}

static void fill_jfs_cfg(const diag_config_t *cfg, urma_jfs_cfg_t *jfs_cfg)
{
    memset(jfs_cfg, 0, sizeof(*jfs_cfg));
    jfs_cfg->depth = cfg->jfs_depth;
    jfs_cfg->flag.bs.lock_free = cfg->lock_free ? 1 : 0;
    jfs_cfg->flag.bs.error_suspend = cfg->error_suspend ? 1 : 0;
    jfs_cfg->trans_mode = cfg->trans_mode;
    jfs_cfg->priority = cfg->priority;
    jfs_cfg->max_sge = cfg->sge_num;
    jfs_cfg->max_rsge = cfg->sge_num;
    jfs_cfg->max_inline_data = 0;
    jfs_cfg->rnr_retry = URMA_TYPICAL_RNR_RETRY;
    jfs_cfg->err_timeout = cfg->err_timeout;
}

static void fill_jfr_cfg(const diag_config_t *cfg, urma_jfr_cfg_t *jfr_cfg)
{
    /* write: receive WRITE_IMM imm, depth = DIAG_JFR_DEPTH(l); read: no data, depth = 1 */
    uint32_t depth = (cfg->op == DIAG_OP_WRITE) ? DIAG_JFR_DEPTH(cfg->l) : 1;

    memset(jfr_cfg, 0, sizeof(*jfr_cfg));
    jfr_cfg->depth = depth;
    jfr_cfg->flag.bs.tag_matching = URMA_NO_TAG_MATCHING;
    jfr_cfg->flag.bs.lock_free = cfg->lock_free ? 1 : 0;
    jfr_cfg->trans_mode = cfg->trans_mode;
    jfr_cfg->min_rnr_timer = URMA_TYPICAL_MIN_RNR_TIMER;
    jfr_cfg->max_sge = cfg->sge_num;
    jfr_cfg->token_value = g_diag_token;
    jfr_cfg->id = 0;
}

static int create_jetties(diag_res_t *res, const diag_config_t *cfg)
{
    urma_jfs_cfg_t jfs_cfg;
    urma_jfr_cfg_t jfr_cfg;
    urma_jetty_cfg_t jetty_cfg;

    res->jetty_num = cfg->jettys;
    res->jetty = calloc(cfg->jettys, sizeof(urma_jetty_t *));
    if (res->jetty == NULL) {
        return -1;
    }

    fill_jfs_cfg(cfg, &jfs_cfg);
    fill_jfr_cfg(cfg, &jfr_cfg);

    /* res->share_jfr / res->jfr_num were computed in create_jfc */
    res->jfr_num = res->share_jfr ? shared_jfr_num(cfg) : 0;
    if (res->share_jfr) {
        res->jfr = calloc(res->jfr_num, sizeof(urma_jfr_t *));
        if (res->jfr == NULL) {
            goto free_jetty_arr;
        }
        for (uint32_t j = 0; j < res->jfr_num; j++) {
            jfr_cfg.jfc = res->jfc_r[j];
            res->jfr[j] = urma_create_jfr(res->urma_ctx, &jfr_cfg);
            if (res->jfr[j] == NULL) {
                DIAG_ERROR("urma_diag: create shared jfr[%u] failed\n", j);
                goto err_delete_jfr;
            }
        }
    }

    for (uint32_t i = 0; i < cfg->jettys; i++) {
        jfs_cfg.jfc = res->jfc_s[i];

        memset(&jetty_cfg, 0, sizeof(jetty_cfg));
        jetty_cfg.id = cfg->jetty_id;
        jetty_cfg.jfs_cfg = jfs_cfg;

        if (res->share_jfr) {
            jetty_cfg.flag.bs.share_jfr = URMA_SHARE_JFR;
            jetty_cfg.shared.jfr = res->jfr[i / cfg->jettys_pre_jfr];
            jetty_cfg.shared.jfc = res->jfc_r[i / cfg->jettys_pre_jfr];
        } else {
            jfr_cfg.jfc = res->jfc_r[i];
            jetty_cfg.flag.bs.share_jfr = 0;
            jetty_cfg.jfr_cfg = &jfr_cfg;
        }

        res->jetty[i] = urma_create_jetty(res->urma_ctx, &jetty_cfg);
        if (res->jetty[i] == NULL) {
            DIAG_ERROR("urma_diag: create jetty[%u] failed\n", i);
            goto err_delete_jetty;
        }
    }
    return 0;

/* rollback in reverse creation order: jetties reference the shared jfr,
 * so they must go first, then the jfr, then the arrays */
err_delete_jetty:
    for (uint32_t i = 0; i < cfg->jettys; i++) {
        if (res->jetty[i] != NULL) {
            (void)urma_delete_jetty(res->jetty[i]);
            res->jetty[i] = NULL;
        }
    }
err_delete_jfr:
    if (res->jfr != NULL) {
        for (uint32_t j = 0; j < res->jfr_num; j++) {
            if (res->jfr[j] != NULL) {
                (void)urma_delete_jfr(res->jfr[j]);
                res->jfr[j] = NULL;
            }
        }
        free(res->jfr);
        res->jfr = NULL;
    }
free_jetty_arr:
    free(res->jetty);
    res->jetty = NULL;
    return -1;
}

static int register_mem(diag_res_t *res, const diag_config_t *cfg)
{
    uint32_t seg_num = cfg->seg_pre_jetty ? cfg->jettys : 1;
    urma_seg_cfg_t seg_cfg;

    res->buf_size = cfg->size;
    res->per_wr_size = (cfg->size + cfg->page_size - 1) & ~(cfg->page_size - 1);
    res->buf_len = (uint64_t)res->per_wr_size * cfg->l;

    res->local_buf = calloc(cfg->jettys, sizeof(void *));
    res->local_tseg = calloc(cfg->jettys, sizeof(urma_target_seg_t *));
    res->local_buf_is_huge = calloc(cfg->jettys, sizeof(bool));
    if (res->local_buf == NULL || res->local_tseg == NULL || res->local_buf_is_huge == NULL) {
        goto free_arrays;
    }

    for (uint32_t i = 0; i < cfg->jettys; i++) {
        if (i < seg_num) {
            res->local_buf_is_huge[i] = false;
            if (cfg->use_huge_page) {
                res->local_buf[i] = ub_hugemalloc(res->buf_len, cfg->huge_page, NULL);
                if (res->local_buf[i] != NULL) {
                    res->local_buf_is_huge[i] = true;
                } else {
                    DIAG_ERROR("urma_diag: hugepage alloc failed, fall back to normal\n");
                }
            }
            if (res->local_buf[i] == NULL) {
                res->local_buf[i] = memalign(cfg->page_size, res->buf_len);
            }
        } else {
            res->local_buf[i] = res->local_buf[0];
            res->local_buf_is_huge[i] = res->local_buf_is_huge[0];
        }
        if (res->local_buf[i] == NULL) {
            DIAG_ERROR("urma_diag: alloc local_buf[%u] failed\n", i);
            goto free_bufs;
        }
    }

    memset(&seg_cfg, 0, sizeof(seg_cfg));
    seg_cfg.len = res->buf_len;
    seg_cfg.token_value = g_diag_token;
    seg_cfg.flag.bs.cacheable = URMA_NON_CACHEABLE;
    seg_cfg.flag.bs.access = URMA_ACCESS_READ | URMA_ACCESS_WRITE | URMA_ACCESS_ATOMIC;

    for (uint32_t i = 0; i < cfg->jettys; i++) {
        if (i < seg_num) {
            seg_cfg.va = (uint64_t)res->local_buf[i];
            res->local_tseg[i] = urma_register_seg(res->urma_ctx, &seg_cfg);
        } else {
            res->local_tseg[i] = res->local_tseg[0];
        }
        if (res->local_tseg[i] == NULL) {
            DIAG_ERROR("urma_diag: register seg[%u] failed\n", i);
            goto unregister_segs;
        }
    }
    return 0;

/* rollback in reverse creation order: registered segs first, then the
 * buffers (huge or normal per flag), then the arrays */
unregister_segs:
    for (uint32_t i = 0; i < seg_num; i++) {
        if (res->local_tseg != NULL && res->local_tseg[i] != NULL) {
            (void)urma_unregister_seg(res->local_tseg[i]);
            res->local_tseg[i] = NULL;
        }
    }
free_bufs:
    for (uint32_t i = 0; i < seg_num; i++) {
        if (res->local_buf != NULL && res->local_buf[i] != NULL) {
            if (res->local_buf_is_huge != NULL && res->local_buf_is_huge[i]) {
                (void)ub_hugefree(res->local_buf[i], res->buf_len);
            } else {
                free(res->local_buf[i]);
            }
            res->local_buf[i] = NULL;
        }
    }
free_arrays:
    free(res->local_tseg);
    free(res->local_buf);
    free(res->local_buf_is_huge);
    res->local_tseg = NULL;
    res->local_buf = NULL;
    res->local_buf_is_huge = NULL;
    return -1;
}

static void unregister_mem(diag_res_t *res, const diag_config_t *cfg)
{
    uint32_t seg_num = cfg->seg_pre_jetty ? cfg->jettys : 1;

    for (uint32_t i = 0; i < seg_num; i++) {
        if (res->local_tseg != NULL && res->local_tseg[i] != NULL) {
            (void)urma_unregister_seg(res->local_tseg[i]);
            res->local_tseg[i] = NULL;
        }
        if (res->local_buf != NULL && res->local_buf[i] != NULL) {
            if (res->local_buf_is_huge != NULL && res->local_buf_is_huge[i]) {
                (void)ub_hugefree(res->local_buf[i], res->buf_len);
            } else {
                free(res->local_buf[i]);
            }
            res->local_buf[i] = NULL;
        }
    }
    free(res->local_tseg);
    free(res->local_buf);
    free(res->local_buf_is_huge);
    res->local_tseg = NULL;
    res->local_buf = NULL;
    res->local_buf_is_huge = NULL;
}

static int exchange_info(diag_res_t *res, const diag_config_t *cfg)
{
    urma_seg_t *local_seg = calloc(cfg->jettys, sizeof(urma_seg_t));
    urma_seg_t *remote_seg = calloc(cfg->jettys, sizeof(urma_seg_t));
    urma_jetty_id_t *local_id = calloc(cfg->jettys, sizeof(urma_jetty_id_t));
    urma_jetty_id_t *remote_id = calloc(cfg->jettys, sizeof(urma_jetty_id_t));
    int ret = -1;

    if (local_seg == NULL || remote_seg == NULL || local_id == NULL || remote_id == NULL) {
        goto out;
    }
    for (uint32_t i = 0; i < cfg->jettys; i++) {
        local_seg[i] = res->local_tseg[i]->seg;
        local_id[i] = res->jetty[i]->jetty_id;
    }
    if (cfg->pair_flag) {
        /* multi-pair: one TCP connection per pair, exchange one seg/id each */
        for (uint32_t i = 0; i < cfg->pair_num; i++) {
            if (diag_sync_data(cfg, i, (int)sizeof(urma_seg_t),
                               (char *)&local_seg[i], (char *)&remote_seg[i]) != 0 ||
                diag_sync_data(cfg, i, (int)sizeof(urma_jetty_id_t),
                               (char *)&local_id[i], (char *)&remote_id[i]) != 0) {
                goto out;
            }
        }
    } else {
        /* single connection: batch exchange all jettys' segs/ids via index 0 */
        if (diag_sync_data(cfg, 0, (int)(cfg->jettys * sizeof(urma_seg_t)),
                           (char *)local_seg, (char *)remote_seg) != 0 ||
            diag_sync_data(cfg, 0, (int)(cfg->jettys * sizeof(urma_jetty_id_t)),
                           (char *)local_id, (char *)remote_id) != 0) {
            goto out;
        }
    }
    res->remote_seg = remote_seg;
    res->remote_jetty_id = remote_id;
    remote_seg = NULL;
    remote_id = NULL;
    ret = 0;
out:
    free(local_seg);
    free(local_id);
    free(remote_seg);
    free(remote_id);
    return ret;
}

static int create_tp_info(diag_res_t *res, const diag_config_t *cfg)
{
    urma_get_tp_cfg_t tp_cfg;
    uint32_t i;

    if (!cfg->tp_aware && !cfg->use_ctp && !cfg->uboe) {
        return 0;
    }

    res->tp_info = calloc(cfg->jettys, sizeof(urma_tp_info_t));
    if (res->tp_info == NULL) {
        goto free_tp_info;
    }

    memset(&tp_cfg, 0, sizeof(tp_cfg));
    if (cfg->use_ctp) {
        tp_cfg.flag.bs.ctp = 1;
    } else {
        tp_cfg.flag.bs.rtp = 1;
    }
    tp_cfg.flag.bs.uboe = cfg->uboe;
    tp_cfg.trans_mode = cfg->trans_mode;

    for (i = 0; i < cfg->jettys; i++) {
        uint32_t tp_cnt = 1;
        int ret;

        if (cfg->tp_reuse && cfg->trans_mode == URMA_TM_RM && i > 0) {
            res->tp_info[i] = res->tp_info[0];
            continue;
        }

        tp_cfg.local_eid = res->jetty[i]->jetty_id.eid;
        tp_cfg.peer_eid = res->remote_jetty_id[i].eid;
        ret = urma_get_tp_list(res->urma_ctx, &tp_cfg, &tp_cnt, &res->tp_info[i]);
        if (ret != URMA_SUCCESS || tp_cnt != 1) {
            DIAG_ERROR("urma_diag: get_tp_list[%u] failed ret=%d\n", i, ret);
            goto free_tp_info;
        }

        if (cfg->uboe) {
            urma_tp_attr_value_t tp_attr;
            uint8_t smac[URMA_MAC_BYTES];
            uint8_t dmac[URMA_MAC_BYTES];
            urma_net_addr_t net_addr;
            uint8_t cnt = DIAG_SET_ATTR_CNT_UBOE;
            uint32_t flag = DIAG_SET_ATTR_BITMAP_UBOE;

            memset(&tp_attr, 0, sizeof(tp_attr));
            memcpy(tp_attr.sip, cfg->sip.raw, URMA_IP_ADDR_BYTES);
            memcpy(tp_attr.dip, cfg->dip.raw, URMA_IP_ADDR_BYTES);

            if (urma_get_smac(res->urma_ctx, smac) != URMA_SUCCESS) {
                DIAG_ERROR("urma_diag: get_smac failed\n");
                goto free_tp_info;
            }
            memcpy(tp_attr.sma, smac, URMA_MAC_BYTES);

            memset(&net_addr, 0, sizeof(net_addr));
            net_addr.sin_family = AF_INET;
            net_addr.in4.s_addr = cfg->dip.in4.addr;
            if (memcmp(cfg->sip.raw, cfg->dip.raw, URMA_IP_ADDR_BYTES) == 0) {
                memcpy(dmac, smac, URMA_MAC_BYTES);
            } else if (urma_get_dmac(res->urma_ctx, &net_addr, dmac) != URMA_SUCCESS) {
                DIAG_ERROR("urma_diag: get_dmac failed\n");
                goto free_tp_info;
            }
            memcpy(tp_attr.dma, dmac, URMA_MAC_BYTES);

            if (cfg->uboe_vlan) {
                tp_attr.vlan_en = 1;
                tp_attr.vlan_id = cfg->vlan_id;
            }
            if (cfg->uboe_dscp) {
                tp_attr.dscp = cfg->dscp;
            }
            if (cfg->enable_sl) {
                tp_attr.sl = cfg->sl;
                cnt++;
                flag |= DIAG_SET_ATTR_BITMAP_SL_FLAG;
            }
            if (cfg->spray_en) {
                tp_attr.spray_en = 1;
                cnt++;
                flag |= DIAG_SET_ATTR_BITMAP_SPRAY_FLAG;
            }

            if (urma_set_tp_attr(res->urma_ctx, res->tp_info[i].tp_handle,
                                 cnt, flag, &tp_attr) != URMA_SUCCESS) {
                DIAG_ERROR("urma_diag: set_tp_attr[%u] failed\n", i);
                goto free_tp_info;
            }
        }
    }
    return 0;

free_tp_info:
    free(res->tp_info);
    res->tp_info = NULL;
    return -1;
}

static int exchange_tp_info(diag_res_t *res, const diag_config_t *cfg)
{
    uint32_t i;

    if (!cfg->tp_aware || cfg->use_ctp || cfg->trans_mode == URMA_TM_UM) {
        return 0;
    }

    res->local_tp_info = calloc(cfg->jettys, sizeof(diag_tp_info_t));
    res->remote_tp_info = calloc(cfg->jettys, sizeof(diag_tp_info_t));
    if (res->local_tp_info == NULL || res->remote_tp_info == NULL) {
        goto free_tp_info;
    }
    for (i = 0; i < cfg->jettys; i++) {
        res->local_tp_info[i].tp_handle = res->tp_info[i].tp_handle;
        res->local_tp_info[i].psn = (uint32_t)random();
    }
    if (cfg->pair_flag) {
        for (i = 0; i < cfg->pair_num; i++) {
            if (diag_sync_data(cfg, i, (int)sizeof(diag_tp_info_t),
                               (char *)&res->local_tp_info[i],
                               (char *)&res->remote_tp_info[i]) != 0) {
                goto free_tp_info;
            }
        }
    } else {
        if (diag_sync_data(cfg, 0, (int)(cfg->jettys * sizeof(diag_tp_info_t)),
                           (char *)res->local_tp_info,
                           (char *)res->remote_tp_info) != 0) {
            goto free_tp_info;
        }
    }
    return 0;

free_tp_info:
    free(res->local_tp_info);
    free(res->remote_tp_info);
    res->local_tp_info = NULL;
    res->remote_tp_info = NULL;
    return -1;
}

static int import_and_connect(diag_res_t *res, const diag_config_t *cfg)
{
    urma_import_seg_flag_t seg_flag;
    urma_rjetty_t rjetty;

    memset(&seg_flag, 0, sizeof(seg_flag));
    seg_flag.bs.cacheable = URMA_NON_CACHEABLE;
    seg_flag.bs.access = URMA_ACCESS_READ | URMA_ACCESS_WRITE | URMA_ACCESS_ATOMIC;
    seg_flag.bs.mapping = URMA_SEG_NOMAP;

    res->import_tseg = calloc(cfg->jettys, sizeof(urma_target_seg_t *));
    res->import_tjetty = calloc(cfg->jettys, sizeof(urma_target_jetty_t *));
    if (res->import_tseg == NULL || res->import_tjetty == NULL) {
        goto free_import_arr;
    }

    for (uint32_t i = 0; i < cfg->jettys; i++) {
        res->import_tseg[i] = urma_import_seg(res->urma_ctx, &res->remote_seg[i],
                                              &g_diag_token, 0, seg_flag);
        if (res->import_tseg[i] == NULL) {
            DIAG_ERROR("urma_diag: import seg[%u] failed\n", i);
            goto unimport_all;
        }

        memset(&rjetty, 0, sizeof(rjetty));
        rjetty.jetty_id = res->remote_jetty_id[i];
        rjetty.trans_mode = cfg->trans_mode;
        rjetty.type = URMA_JETTY;
        rjetty.tp_type = cfg->use_ctp ? URMA_CTP : URMA_RTP;

        if (cfg->tp_aware || cfg->use_ctp) {
            urma_import_jetty_ex_cfg_t active_cfg;
            memset(&active_cfg, 0, sizeof(active_cfg));
            if (cfg->use_ctp) {
                active_cfg.tp_handle = res->tp_info[i].tp_handle;
                active_cfg.tp_attr.tx_psn = (uint32_t)random();
            } else {
                active_cfg.tp_handle = res->local_tp_info[i].tp_handle;
                active_cfg.tp_attr.tx_psn = res->local_tp_info[i].psn;
                active_cfg.peer_tp_handle = res->remote_tp_info[i].tp_handle;
                active_cfg.tp_attr.rx_psn = res->remote_tp_info[i].psn;
            }
            res->import_tjetty[i] = urma_import_jetty_ex(res->urma_ctx, &rjetty,
                                                         &g_diag_token, &active_cfg);
        } else {
            res->import_tjetty[i] = urma_import_jetty(res->urma_ctx, &rjetty, &g_diag_token);
        }
        if (res->import_tjetty[i] == NULL) {
            DIAG_ERROR("urma_diag: import jetty[%u] failed\n", i);
            goto unimport_all;
        }

        /* RC needs urma_bind_jetty to establish connection (UB supports bind);
         * RM on UB is auto-connected, no extra call. */
        if (cfg->trans_mode == URMA_TM_RC) {
            urma_status_t ret = urma_bind_jetty(res->jetty[i], res->import_tjetty[i]);
            if (ret != URMA_SUCCESS && ret != URMA_EEXIST) {
                DIAG_ERROR("urma_diag: bind jetty[%u] failed ret=%d\n", i, (int)ret);
                goto unimport_all;
            }
        }
    }
    return 0;

/* rollback in reverse creation order: per pair the imported jetty goes
 * before its imported seg (RC jets are set to ERROR and unbound first,
 * mirroring the teardown order), then the arrays */
unimport_all:
    for (uint32_t i = 0; i < cfg->jettys; i++) {
        if (cfg->trans_mode == URMA_TM_RC && res->import_tjetty[i] != NULL &&
            res->jetty[i] != NULL) {
            urma_jetty_attr_t attr = { .mask = JETTY_STATE, .state = URMA_JETTY_STATE_ERROR };

            (void)urma_modify_jetty(res->jetty[i], &attr);
            (void)urma_unbind_jetty(res->jetty[i]);
        }
        if (res->import_tjetty[i] != NULL) {
            (void)urma_unimport_jetty(res->import_tjetty[i]);
            res->import_tjetty[i] = NULL;
        }
        if (res->import_tseg[i] != NULL) {
            (void)urma_unimport_seg(res->import_tseg[i]);
            res->import_tseg[i] = NULL;
        }
    }
free_import_arr:
    free(res->import_tjetty);
    free(res->import_tseg);
    res->import_tjetty = NULL;
    res->import_tseg = NULL;
    return -1;
}

static int prepare_recv(diag_res_t *res, const diag_config_t *cfg)
{
    if (cfg->op != DIAG_OP_WRITE) {
        return 0; /* read mode: no recv needed */
    }
    uint32_t per_jetty = DIAG_RECV_PER_JETTY(cfg->l, cfg->jettys);

    res->jfr_wr = calloc(cfg->jettys * per_jetty, sizeof(urma_jfr_wr_t));
    res->jfr_sge = calloc(cfg->jettys * per_jetty, sizeof(urma_sge_t));
    res->recv_ccnt = calloc(cfg->jettys, sizeof(uint64_t));
    if (res->jfr_wr == NULL || res->jfr_sge == NULL || res->recv_ccnt == NULL) {
        goto free_recv_res;
    }
    if (res->share_jfr) {
        /* per-jetty fresh CQE counters of the current round, allocated once
         * instead of per round */
        res->recv_got = calloc(cfg->jettys, sizeof(uint32_t));
        if (res->recv_got == NULL) {
            goto free_recv_res;
        }
    }
    for (uint32_t j = 0; j < cfg->jettys; j++) {
        for (uint32_t i = 0; i < per_jetty; i++) {
            urma_jfr_wr_t *wr = &res->jfr_wr[j * per_jetty + i];
            urma_sge_t *sg = &res->jfr_sge[j * per_jetty + i];

            sg->addr = (uint64_t)res->local_buf[j];
            sg->len = 1; /* imm lands in CQE; RQE only needs a valid registered buffer */
            sg->tseg = res->local_tseg[j];
            memset(wr, 0, sizeof(*wr));
            wr->src.sge = sg;
            wr->src.num_sge = 1;
            wr->user_ctx = (uint64_t)j;
        }
    }
    return 0;

free_recv_res:
    free(res->jfr_wr);
    free(res->jfr_sge);
    free(res->recv_ccnt);
    free(res->recv_got);
    res->jfr_wr = NULL;
    res->jfr_sge = NULL;
    res->recv_ccnt = NULL;
    res->recv_got = NULL;
    return -1;
}

int diag_res_prepare_wr(diag_res_t *res, const diag_config_t *cfg)
{
    uint32_t total = cfg->jettys * cfg->l;
    uint64_t sge_size = cfg->size / cfg->sge_num;

    res->jfs_wr = calloc(total, sizeof(urma_jfs_wr_t));
    res->jfs_sge = calloc((size_t)total * cfg->sge_num * DIAG_SGE_CNT_PER_WR, sizeof(urma_sge_t));
    res->send_deficit = calloc(cfg->jettys, sizeof(uint32_t));
    if (res->jfs_wr == NULL || res->jfs_sge == NULL || res->send_deficit == NULL) {
        goto free_send_res;
    }

    for (uint32_t j = 0; j < cfg->jettys; j++) {
        for (uint32_t i = 0; i < cfg->l; i++) {
            uint32_t idx = j * cfg->l + i;
            uint32_t block = idx * cfg->sge_num * DIAG_SGE_CNT_PER_WR;
            urma_jfs_wr_t *wr = &res->jfs_wr[idx];
            urma_sge_t *local_sge = &res->jfs_sge[block];
            urma_sge_t *remote_sge = &res->jfs_sge[block + cfg->sge_num];
            uint64_t base = (uint64_t)i * res->per_wr_size;

            for (uint32_t k = 0; k < cfg->sge_num; k++) {
                local_sge[k].addr = (uint64_t)res->local_buf[j] + base + k * sge_size;
                remote_sge[k].addr = res->import_tseg[j]->seg.ubva.va + base + k * sge_size;
                local_sge[k].len = (uint32_t)sge_size;
                remote_sge[k].len = (uint32_t)sge_size;
                local_sge[k].tseg = res->local_tseg[j];
                remote_sge[k].tseg = res->import_tseg[j];
            }

            memset(wr, 0, sizeof(*wr));
            wr->opcode = (cfg->op == DIAG_OP_WRITE) ? URMA_OPC_WRITE_IMM : URMA_OPC_READ;
            wr->flag.bs.complete_enable = (((i + 1) % cfg->cq_mod) == 0) ? 1 : 0;
            wr->tjetty = res->import_tjetty[j];
            wr->user_ctx = ((uint64_t)j << DIAG_USER_CTX_JETTY_SHIFT) | i;

            if (cfg->op == DIAG_OP_WRITE) {
                wr->rw.src.sge = local_sge;
                wr->rw.src.num_sge = cfg->sge_num;
                wr->rw.dst.sge = remote_sge;
                wr->rw.dst.num_sge = cfg->sge_num;
                wr->rw.notify_data = 0; /* imm, updated per round */
            } else {
                wr->rw.src.sge = remote_sge;
                wr->rw.src.num_sge = cfg->sge_num;
                wr->rw.dst.sge = local_sge;
                wr->rw.dst.num_sge = cfg->sge_num;
            }
            wr->next = (i + 1 < cfg->l) ? &res->jfs_wr[idx + 1] : NULL;
        }
    }
    if (prepare_recv(res, cfg) != 0) {
        goto free_send_res;
    }
    return 0;

free_send_res:
    free(res->jfs_wr);
    free(res->jfs_sge);
    free(res->send_deficit);
    res->jfs_wr = NULL;
    res->jfs_sge = NULL;
    res->send_deficit = NULL;
    return -1;
}

int diag_res_post_recv(diag_res_t *res, const diag_config_t *cfg, uint32_t jetty, int cnt)
{
    urma_jfr_wr_t *bad = NULL;
    uint32_t per_jetty = DIAG_RECV_PER_JETTY(cfg->l, cfg->jettys);

    for (int i = 0; i < cnt; i++) {
        urma_jfr_wr_t *wr = &res->jfr_wr[jetty * per_jetty + i];

        if (urma_post_jetty_recv_wr(res->jetty[jetty], wr, &bad) != URMA_SUCCESS) {
            DIAG_ERROR("urma_diag: post recv[%u] failed\n", jetty);
            return -1;
        }
    }
    return 0;
}

/* Full teardown. Safe on a partially-initialized res: every pointer was zeroed
 * by memset in diag_res_create, so all free/delete paths guard on NULL. */
static void destroy_res(diag_res_t *res, const diag_config_t *cfg)
{
    uint32_t i;

    free(res->jfs_sge);
    free(res->jfs_wr);
    free(res->jfr_sge);
    free(res->jfr_wr);
    free(res->recv_ccnt);
    free(res->recv_got);
    free(res->send_deficit);
    res->jfs_sge = NULL;
    res->jfs_wr = NULL;
    res->jfr_sge = NULL;
    res->jfr_wr = NULL;
    res->recv_ccnt = NULL;
    res->recv_got = NULL;
    res->send_deficit = NULL;

    for (i = 0; i < cfg->jettys; i++) {
        /* RC: transition the jetty to ERROR (flush) and unbind before unimport,
         * mirroring the perftest release order. The outer NULL guards are
         * required: this function also runs on a partially-initialized res
         * (early create failures leave these arrays NULL). */
        if (cfg->trans_mode == URMA_TM_RC && res->jetty != NULL && res->jetty[i] != NULL) {
            urma_jetty_attr_t attr = { .mask = JETTY_STATE, .state = URMA_JETTY_STATE_ERROR };

            (void)urma_modify_jetty(res->jetty[i], &attr);
            (void)urma_unbind_jetty(res->jetty[i]);
        }
        if (res->import_tjetty != NULL && res->import_tjetty[i] != NULL) {
            (void)urma_unimport_jetty(res->import_tjetty[i]);
            res->import_tjetty[i] = NULL;
        }
        if (res->import_tseg != NULL && res->import_tseg[i] != NULL) {
            (void)urma_unimport_seg(res->import_tseg[i]);
            res->import_tseg[i] = NULL;
        }
    }
    free(res->import_tjetty);
    free(res->import_tseg);
    res->import_tjetty = NULL;
    res->import_tseg = NULL;

    free(res->remote_seg);
    free(res->remote_jetty_id);
    res->remote_seg = NULL;
    res->remote_jetty_id = NULL;

    free(res->local_tp_info);
    free(res->remote_tp_info);
    free(res->tp_info);
    res->local_tp_info = NULL;
    res->remote_tp_info = NULL;
    res->tp_info = NULL;

    unregister_mem(res, cfg);

    for (i = 0; i < cfg->jettys; i++) {
        if (res->jetty != NULL && res->jetty[i] != NULL) {
            (void)urma_delete_jetty(res->jetty[i]);
            res->jetty[i] = NULL;
        }
    }
    free(res->jetty);
    res->jetty = NULL;

    if (res->jfr != NULL) {
        for (uint32_t j = 0; j < res->jfr_num; j++) {
            if (res->jfr[j] != NULL) {
                (void)urma_delete_jfr(res->jfr[j]);
                res->jfr[j] = NULL;
            }
        }
        free(res->jfr);
        res->jfr = NULL;
    }

    destroy_jfc(res, cfg);
    uninit_device(res);
}

int diag_res_create(diag_res_t *res, const diag_config_t *cfg)
{
    memset(res, 0, sizeof(*res));

    if (init_device(res, cfg) != 0) {
        return -1;
    }
    /* Every step rolls back its own partial resources on failure; this
     * teardown releases what the earlier steps created (and tolerates the
     * parts already rolled back), avoiding kernel resource leaks. */
    if (check_dev_cap(res, cfg) != 0 ||
        create_jfc(res, cfg) != 0 ||
        create_jetties(res, cfg) != 0 ||
        register_mem(res, cfg) != 0 ||
        exchange_info(res, cfg) != 0 ||
        create_tp_info(res, cfg) != 0 ||
        exchange_tp_info(res, cfg) != 0 ||
        import_and_connect(res, cfg) != 0 ||
        diag_res_prepare_wr(res, cfg) != 0) {
        destroy_res(res, cfg);
        return -1;
    }
    return 0;
}

void diag_res_destroy(diag_res_t *res, const diag_config_t *cfg)
{
    if (res == NULL) {
        return;
    }
    destroy_res(res, cfg);
}
