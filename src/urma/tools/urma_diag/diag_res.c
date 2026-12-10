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

