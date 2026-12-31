/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2022-2025. All rights reserved.
 * Description: resource operation for urma_perftest
 * Author: Qian Guoxin
 * Create: 2022-04-03
 * Note:
 * History: 2022-04-03   create file
 */

#include <errno.h>
#include <malloc.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "ub_util.h"
#include "urma_api.h"
#include "urma_provider.h"
#include "urma_ubagg.h"

#include "perftest_parameters.h"
#include "perftest_run_test.h"
#include "perftest_resources.h"

#define PERFTEST_DEF_ACCESS (URMA_ACCESS_READ | URMA_ACCESS_WRITE | URMA_ACCESS_ATOMIC)

#define PERFTEST_DEF_UM_MAX_SGE (2)

static urma_token_t g_perftest_token = {
    .token = 0xABCDEF,
};

static const char *log_level_str[] = {
    "EMERG",  /* URMA_VLOG_LEVEL_EMERG */
    "ALERT",  /* URMA_VLOG_LEVEL_ALERT */
    "CRIT",   /* URMA_VLOG_LEVEL_CRIT */
    "ERROR",  /* URMA_VLOG_LEVEL_ERR */
    "WARN",   /* URMA_VLOG_LEVEL_WARNING */
    "NOTICE", /* URMA_VLOG_LEVEL_NOTICE */
    "INFO",   /* URMA_VLOG_LEVEL_INFO */
    "DEBUG"   /* URMA_VLOG_LEVEL_DEBUG */
};

static void print_log(int level, char *message)
{
    PERFTEST_LOG_VVERBOSE("%s|%s", log_level_str[level], message);
}

static int check_share_jfr(perftest_config_t *cfg, urma_device_t *urma_dev)
{
    if (urma_dev->type == URMA_TRANSPORT_UB && cfg->share_jfr == false) {
        PERFTEST_LOG_WARN("Warning: URMA_TRANSPORT_UB only support share_jfr.\n");
        cfg->share_jfr = true;
    }

    // share_jfr updated, check realted cfg
    if (cfg->share_jfr && !is_jfr_depth_valid(cfg)) {
        PERFTEST_LOG_ERROR("Using share jfr depth should be greater than number of "
                           "cfg->jettys_pre_jfr * jfr_post_list.\n");
        return -1;
    }

    return 0;
}

static int check_dev_cap(perftest_context_t *ctx, perftest_config_t *cfg)
{
    struct urma_device *urma_dev = ctx->urma_ctx->dev;
    bool jfc_inline = (bool)ctx->dev_attr.dev_cap.feature.bs.jfc_inline;
    if (cfg->jfc_inline && (!jfc_inline)) {
        PERFTEST_LOG_WARN("Warning: device NOT support jfc_inline.\n");
        cfg->jfc_inline = false;
    }
    if (check_share_jfr(cfg, urma_dev) != 0) {
        return -1;
    }

    cfg->tp_type = urma_dev->type;

    if (cfg->sge_num > ctx->dev_attr.dev_cap.max_jfs_sge) {
        PERFTEST_LOG_ERROR("Error: max_jfs_sge out of range, max_jfs_sge:%u.\n", ctx->dev_attr.dev_cap.max_jfs_sge);
        return -1;
    }

    if (cfg->sge_num > ctx->dev_attr.dev_cap.max_jfr_sge) {
        PERFTEST_LOG_ERROR("Error: max_jfr_sge out of range, max_jfr_sge:%u.\n", ctx->dev_attr.dev_cap.max_jfr_sge);
        return -1;
    }

    uint32_t max_rsge = cfg->sge_num + (cfg->enable_notify ? 1 : 0);
    if (max_rsge > ctx->dev_attr.dev_cap.max_jfs_rsge) {
        PERFTEST_LOG_ERROR("Error: max_jfs_rsge out of range, max_jfs_rsge:%u.\n", ctx->dev_attr.dev_cap.max_jfs_rsge);
        return -1;
    }

    if (cfg->jetty_mode == PERFTEST_JETTY_DUPLEX && cfg->jettys > ctx->dev_attr.dev_cap.max_jetty) {
        PERFTEST_LOG_ERROR("Error: jettys: %u out of range, max_jetty: %u.\n", cfg->jettys,
                           ctx->dev_attr.dev_cap.max_jetty);
        return -1;
    }

    if (cfg->jetty_mode == PERFTEST_JETTY_SIMPLEX && cfg->jettys > ctx->dev_attr.dev_cap.max_jfs) {
        PERFTEST_LOG_ERROR("Error: jettys: %u out of range, max_jfs: %u.\n", cfg->jettys,
                           ctx->dev_attr.dev_cap.max_jfs);
        return -1;
    }

    if (cfg->jettys > ctx->dev_attr.dev_cap.max_jfr) {
        PERFTEST_LOG_ERROR("Error: jettys: %u out of range, max_jfr: %u.\n", cfg->jettys,
                           ctx->dev_attr.dev_cap.max_jfr);
        return -1;
    }

    if (cfg->jfc_depth > ctx->dev_attr.dev_cap.max_jfc_depth) {
        PERFTEST_LOG_ERROR("Error: jfc_depth: %u out of range, max_jfc_depth: %u.\n", cfg->jfc_depth,
                           ctx->dev_attr.dev_cap.max_jfc_depth);
        return -1;
    }

    if (cfg->jfs_depth > ctx->dev_attr.dev_cap.max_jfs_depth) {
        PERFTEST_LOG_ERROR("Error: jfs_depth: %u out of range, max_jfs_depth: %u.\n", cfg->jfs_depth,
                           ctx->dev_attr.dev_cap.max_jfs_depth);
        return -1;
    }

    if (cfg->jfr_depth > ctx->dev_attr.dev_cap.max_jfr_depth) {
        PERFTEST_LOG_ERROR("Error: jfr_depth: %u out of range, max_jfr_depth: %u.\n", cfg->jfr_depth,
                           ctx->dev_attr.dev_cap.max_jfr_depth);
        return -1;
    }

    return 0;
}

static inline bool priority_supports_tp(urma_device_attr_t *attr, uint8_t p, union urma_tp_type_en tp_type)
{
    if (p > URMA_MAX_PRIORITY) {
        return false;
    }
    return (attr->dev_cap.priority_info[p].tp_type.value & tp_type.value) != 0;
}

static int get_jetty_priority_by_tp_type(urma_device_attr_t *dev_attr, union urma_tp_type_en tp_type)
{
    for (int i = 0; i <= URMA_MAX_PRIORITY; i++) {
        if ((dev_attr->dev_cap.priority_info[i].tp_type.value & tp_type.value) != 0) {
            return i;
        }
    }
    PERFTEST_LOG_ERROR("Failed to get sl resources for tp_type=0x%x\n", tp_type.value);
    return PERFTEST_INVALID_PRIORITY;
}

static int init_device(perftest_context_t *ctx, perftest_config_t *cfg)
{
    urma_status_t status;
    urma_init_attr_t init_attr = {
        .token = 0,
        .uasid = 0,
    };

    if (verbose_get_level() >= VLOG_LEVEL_VVERBOSE) {
        status = urma_register_log_func(print_log);
        if (status != URMA_SUCCESS) {
            PERFTEST_LOG_ERROR("Failed to register log func, status:%d!\n", (int)status);
            return -1;
        }
    }

    status = urma_init(&init_attr);
    if (status != URMA_SUCCESS) {
        PERFTEST_LOG_ERROR("Failed to urma init, status:%d!\n", (int)status);
        return -1;
    }

    if (strlen(cfg->dev_name) == 0 || strnlen(cfg->dev_name, URMA_MAX_NAME) >= URMA_MAX_NAME) {
        PERFTEST_LOG_ERROR("dev name invailed!\n");
        goto uninit;
    }

    urma_device_t *urma_dev = urma_get_device_by_name(cfg->dev_name);
    if (urma_dev == NULL) {
        PERFTEST_LOG_ERROR("Failed to get device by name %s.\n", cfg->dev_name);
        goto uninit;
    }

    if (urma_query_device(urma_dev, &ctx->dev_attr) != URMA_SUCCESS) {
        PERFTEST_LOG_ERROR("Failed to query device, name: %s.\n", cfg->dev_name);
        goto uninit;
    }

    ctx->urma_ctx = urma_create_context(urma_dev, cfg->eid_idx);
    if (ctx->urma_ctx == NULL) {
        PERFTEST_LOG_ERROR("Failed to create urma instance!\n");
        goto uninit;
    }

    union urma_tp_type_en tp_type = {0};
    if (cfg->priority == PERFTEST_INVALID_PRIORITY) {
        if (ctx->urma_ctx->ops->import_jetty_ex == NULL &&
            !perftest_is_bonding_dev(ctx->urma_ctx->dev->name)) {
            cfg->priority = 0;
        } else if (cfg->use_ctp) {
            tp_type.bs.ctp = 1;
            cfg->priority = (uint8_t)get_jetty_priority_by_tp_type(&ctx->dev_attr, tp_type);
        } else if (cfg->use_utp) {
            tp_type.bs.utp = 1;
            cfg->priority = (uint8_t)get_jetty_priority_by_tp_type(&ctx->dev_attr, tp_type);
        } else {
            tp_type.bs.rtp = 1;
            cfg->priority = (uint8_t)get_jetty_priority_by_tp_type(&ctx->dev_attr, tp_type);
        }
        if (cfg->priority > URMA_MAX_PRIORITY) {
            PERFTEST_LOG_ERROR("The priority parameter %hhu is invalid; it should be 0-15.\n",
                               cfg->priority);
            goto del_ctx;
        }
        PERFTEST_LOG_WARN("Warning: %s should set priority to %hhu.\n",
                          (cfg->use_ctp == true ? "ctp" : (cfg->use_utp == true ? "utp" : "rtp")),
                          cfg->priority);
    } else {
        if (cfg->priority > URMA_MAX_PRIORITY) {
            PERFTEST_LOG_ERROR("The priority parameter %hhu is invalid; it should be 0-15.\n",
                               cfg->priority);
        }
        if (cfg->use_ctp && ctx->urma_ctx->ops->import_jetty_ex != NULL) {
            tp_type.bs.ctp = 1;
            if (!priority_supports_tp(&ctx->dev_attr, cfg->priority, tp_type)) {
                PERFTEST_LOG_ERROR("Priority %hhu does not support CTP\n", cfg->priority);
                goto del_ctx;
            }
        } else if (cfg->use_utp && ctx->urma_ctx->ops->import_jetty_ex != NULL) {
            tp_type.bs.utp = 1;
            if (!priority_supports_tp(&ctx->dev_attr, cfg->priority, tp_type)) {
                PERFTEST_LOG_ERROR("Priority %hhu does not support UTP\n", cfg->priority);
                goto del_ctx;
            }
        } else if (ctx->urma_ctx->ops->import_jetty_ex != NULL) {
            tp_type.bs.rtp = 1;
            if (!priority_supports_tp(&ctx->dev_attr, cfg->priority, tp_type)) {
                PERFTEST_LOG_ERROR("Priority %hhu does not support RTP\n", cfg->priority);
                goto del_ctx;
            }
        }
    }

    if (cfg->enable_user_tp == true) {
        PERFTEST_LOG_ERROR("The UB device does not support user_tp!\n");
        goto del_ctx;
    }

    ctx->eid = ctx->urma_ctx->eid;

    if (strncmp(ctx->urma_ctx->dev->name, "bonding", strlen("bonding")) == 0) {
        bondp_set_bonding_mode_in_t in_arg = {
            .bonding_mode = cfg->bond_mode,
            .bonding_level = cfg->bond_level,
        };
        urma_user_ctl_in_t in = {
            .addr = (uint64_t)&in_arg,
            .len = sizeof(in_arg),
            .opcode = BONDP_USER_CTL_SET_BONDING_MODE,
        };
        urma_user_ctl_out_t out = {0};
        status = urma_user_ctl(ctx->urma_ctx, &in, &out);
        if (status != URMA_SUCCESS) {
            PERFTEST_LOG_ERROR("Failed to set bonding mode, status:%d!\n", (int)status);
            goto del_ctx;
        }
    }

    if (check_dev_cap(ctx, cfg) != 0) {
        goto del_ctx;
    }

    return 0;
del_ctx:
    (void)urma_delete_context(ctx->urma_ctx);
uninit:
    (void)urma_uninit();
    return -1;
}

static void uninit_device(perftest_context_t *ctx)
{
    urma_status_t status;

    status = urma_delete_context(ctx->urma_ctx);
    if (status != URMA_SUCCESS) {
        PERFTEST_LOG_ERROR("Failed to delete context, status:%d!\n", (int)status);
        return;
    }

    status = urma_uninit();
    if (status != URMA_SUCCESS) {
        PERFTEST_LOG_ERROR("Failed to uninit, status:%d!\n", (int)status);
        return;
    }
}

static int alloc_jfc(perftest_context_t *ctx, perftest_config_t *cfg)
{
    if (cfg->use_jfce == true) {
        ctx->jfce_s = calloc(1, sizeof(urma_jfce_t *) * cfg->jettys);
        if (ctx->jfce_s == NULL) {
            return -1;
        }

        ctx->jfce_r = calloc(1, sizeof(urma_jfce_t *) * cfg->jettys);
        if (ctx->jfce_r == NULL) {
            free(ctx->jfce_s);
            return -1;
        }
    }

    ctx->jfc_s = calloc(1, sizeof(urma_jfc_t *) * cfg->jettys);
    if (ctx->jfc_s == NULL) {
        goto free_jfce;
    }
    ctx->jfc_r = calloc(1, sizeof(urma_jfc_t *) * cfg->jettys);
    if (ctx->jfc_r == NULL) {
        free(ctx->jfc_s);
        goto free_jfce;
    }

    return 0;

free_jfce:
    if (cfg->use_jfce == true) {
        free(ctx->jfce_s);
        free(ctx->jfce_r);
    }
    return -1;
}

static void destroy_jfc(perftest_context_t *ctx, const perftest_config_t *cfg)
{
    for (uint32_t i = 0; i < cfg->jettys; i++) {
        if (i > 0 && (cfg->pair_flag == false || cfg->type == PERFTEST_BW)) {
            break;
        }
        (void)urma_delete_jfc(ctx->jfc_r[i]);
        (void)urma_delete_jfc(ctx->jfc_s[i]);
        if (cfg->use_jfce == true) {
            (void)urma_delete_jfce(ctx->jfce_r[i]);
            (void)urma_delete_jfce(ctx->jfce_s[i]);
        }
    }
    free(ctx->jfc_r);
    free(ctx->jfc_s);
    ctx->jfc_r = NULL;
    ctx->jfc_s = NULL;
    if (cfg->use_jfce == true) {
        free(ctx->jfce_r);
        free(ctx->jfce_s);
        ctx->jfce_r = NULL;
        ctx->jfce_s = NULL;
    }
}

static int create_jfc(perftest_context_t *ctx, perftest_config_t *cfg)
{
    if (alloc_jfc(ctx, cfg) != 0) {
        return -ENOMEM;
    }

    urma_jfc_cfg_t jfc_cfg = {
        .depth = cfg->jfc_depth,
        .flag = {
            .bs.lock_free = cfg->lock_free ? 1 : 0,
            .bs.jfc_inline = cfg->jfc_inline ? 1 : 0,
        },
        .jfce = NULL,
        .user_ctx = (uint64_t)NULL,
    };

    for (uint32_t i = 0; i < cfg->jettys; i++) {
        if (i > 0 && (cfg->pair_flag == false || cfg->type == PERFTEST_BW)) {
            if (cfg->use_jfce == true) {
                ctx->jfce_s[i] = ctx->jfce_s[0];
                ctx->jfce_r[i] = ctx->jfce_r[0];
            }
            ctx->jfc_s[i] = ctx->jfc_s[0];
            ctx->jfc_r[i] = ctx->jfc_r[0];
            continue;
        }

        if (cfg->use_jfce == true) {
            ctx->jfce_s[i] = urma_create_jfce(ctx->urma_ctx);
            if (ctx->jfce_s[i] == NULL) {
                PERFTEST_LOG_ERROR("Failed to create jfce_s!\n");
                goto delete_jfc;
            }

            ctx->jfce_r[i] = urma_create_jfce(ctx->urma_ctx);
            if (ctx->jfce_r[i] == NULL) {
                PERFTEST_LOG_ERROR("Failed to create jfce_r!\n");
                goto delete_jfc;
            }
        }

        jfc_cfg.jfce = cfg->use_jfce == true ? ctx->jfce_s[i] : NULL;
        ctx->jfc_s[i] = urma_create_jfc(ctx->urma_ctx, &jfc_cfg);
        if (ctx->jfc_s[i] == NULL) {
            PERFTEST_LOG_ERROR("Failed to create jfc_s, tx jfc_depth: %u.\n", cfg->jfc_depth);
            goto delete_jfc;
        }

        jfc_cfg.jfce = cfg->use_jfce == true ? ctx->jfce_r[i] : NULL;
        ctx->jfc_r[i] = urma_create_jfc(ctx->urma_ctx, &jfc_cfg);
        if (ctx->jfc_r[i] == NULL) {
            PERFTEST_LOG_ERROR("Failed to create jfc_r, rx jfc_depth: %u.\n", cfg->jfc_depth);
            goto delete_jfc;
        }
    }
    return 0;
delete_jfc:
    destroy_jfc(ctx, cfg);
    return -1;
}

static void modify_jfs_to_error(perftest_context_t *ctx)
{
    urma_jfs_attr_t attr = {
        .mask = JFS_STATE,
        .state = URMA_JETTY_STATE_ERROR,
    };
    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        if (ctx->jetty_num > 1 && i > 0 && ctx->jfs[i] == ctx->jfs[0]) {
            break;
        }
        if (ctx->jfs[i] != NULL) {
            urma_status_t ret = urma_modify_jfs(ctx->jfs[i], &attr);
            if (ret != URMA_SUCCESS) {
                PERFTEST_LOG_ERROR("Failed to modify jfs %u to ERROR, ret=%d\n", i, (int)ret);
            }
        }
    }
}

static void modify_jfr_to_error(perftest_context_t *ctx, uint32_t jfr_num)
{
    urma_jfr_attr_t attr = {
        .mask = JFR_STATE,
        .state = URMA_JFR_STATE_ERROR,
    };
    for (uint32_t i = 0; i < jfr_num; i++) {
        if (ctx->jfr[i] == NULL) {
            continue;
        }
        urma_status_t ret = urma_modify_jfr(ctx->jfr[i], &attr);
        if (ret != URMA_SUCCESS) {
            PERFTEST_LOG_ERROR("Failed to modify jfr %u to ERROR, ret=%d\n", i, (int)ret);
        }
    }
}

static inline void destroy_jfs(perftest_context_t *ctx, const int idx)
{
    if (idx > 1 && ctx->jfs[0] != ctx->jfs[1]) {
        for (int k = 0; k < idx; k++) {
            (void)urma_delete_jfs(ctx->jfs[k]);
        }
    } else {
        (void)urma_delete_jfs(ctx->jfs[0]);
    }

    free(ctx->jfs);
}

static int create_jfs(perftest_context_t *ctx, const perftest_config_t *cfg)
{
    if (cfg->inline_size > ctx->dev_attr.dev_cap.max_jfs_inline_len) {
        PERFTEST_LOG_ERROR("Failed parameter, jfs inline size %u exceeds the device max_inline_data %u\n",
                           cfg->inline_size, ctx->dev_attr.dev_cap.max_jfs_inline_len);
        return -1;
    }

    urma_jfs_cfg_t jfs_cfg = {
        .depth = cfg->jfs_depth,
        .flag.bs.lock_free = cfg->lock_free ? 1 : 0,
        .flag.bs.error_suspend = cfg->error_suspend ? 1 : 0,
        .trans_mode = cfg->trans_mode,
        .priority = cfg->priority, /* Highest priority */
        .max_sge = 1,
        .max_rsge = 1,
        .max_inline_data = cfg->inline_size,
        .rnr_retry = URMA_TYPICAL_RNR_RETRY,
        .err_timeout = cfg->err_timeout,
        .user_ctx = (uint64_t)NULL,
    };
    if (cfg->enable_notify) {
        jfs_cfg.max_rsge += 1; /* one more remote sge for notify */
    }

    ctx->jfs = calloc(1, sizeof(urma_jfs_t *) * cfg->jettys);
    if (ctx->jfs == NULL) {
        return -ENOMEM;
    }

    for (uint32_t i = 0; i < cfg->jettys; i++) {
        jfs_cfg.jfc = ctx->jfc_s[i];
        if (!cfg->share_jfs || i == 0) {
            ctx->jfs[i] = urma_create_jfs(ctx->urma_ctx, &jfs_cfg);
        } else {
            ctx->jfs[i] = ctx->jfs[0];
        }
        if (ctx->jfs[i] == NULL) {
            PERFTEST_LOG_ERROR("Failed to create jfs: %u!\n", i);
            goto delete_jfs;
        }
    }

    return 0;

delete_jfs:
    destroy_jfs(ctx, cfg->jettys);
    return -1;
}

static inline void destroy_jfr(perftest_context_t *ctx, const int idx)
{
    for (int k = 0; k < idx; k++) {
        (void)urma_delete_jfr(ctx->jfr[k]);
    }

    free(ctx->jfr);
    ctx->jfr = NULL;
}

static int create_jfr(perftest_context_t *ctx, const perftest_config_t *cfg)
{
    urma_jfr_cfg_t jfr_cfg = {
        .depth = cfg->jfr_depth,
        .flag.bs.tag_matching = URMA_NO_TAG_MATCHING,
        .flag.bs.lock_free = cfg->lock_free ? 1 : 0,
        .trans_mode = cfg->trans_mode,
        .min_rnr_timer = URMA_TYPICAL_MIN_RNR_TIMER,
        .max_sge = 1,
        .token_value = g_perftest_token,
        .id = 0,
        .user_ctx = (uint64_t)NULL,
    };

    ctx->jfr = calloc(1, sizeof(urma_jfr_t *) * cfg->jettys);
    if (ctx->jfr == NULL) {
        return -ENOMEM;
    }

    for (uint32_t i = 0; i < cfg->jettys; i++) {
        jfr_cfg.jfc = ctx->jfc_r[i];
        ctx->jfr[i] = urma_create_jfr(ctx->urma_ctx, &jfr_cfg);
        if (ctx->jfr[i] == NULL) {
            PERFTEST_LOG_ERROR("Failed to create jfr: %u!\n", i);
            goto delete_jfr;
        }
    }

    return 0;

delete_jfr:
    destroy_jfr(ctx, cfg->jettys);
    return -1;
}

static void fill_jfs_cfg(perftest_context_t *ctx, const perftest_config_t *cfg, uint32_t jfs_max_inline_data,
                         urma_jfs_cfg_t *jfs_cfg)
{
    jfs_cfg->depth = cfg->jfs_depth;
    jfs_cfg->flag.value = 0;
    jfs_cfg->flag.bs.lock_free = cfg->lock_free ? 1 : 0;
    jfs_cfg->flag.bs.error_suspend = cfg->error_suspend ? 1 : 0;
    jfs_cfg->trans_mode = cfg->trans_mode;
    jfs_cfg->priority = cfg->priority; /* Highest priority */
    jfs_cfg->max_sge = 1;
    jfs_cfg->max_rsge = 1;
    jfs_cfg->max_inline_data = jfs_max_inline_data;
    jfs_cfg->rnr_retry = URMA_TYPICAL_RNR_RETRY;
    jfs_cfg->err_timeout = cfg->err_timeout;
    jfs_cfg->user_ctx = (uint64_t)NULL;
    if (cfg->sge_num != 1) {
        jfs_cfg->max_sge = cfg->sge_num;
        jfs_cfg->max_rsge = cfg->sge_num;
    }
    if (cfg->enable_notify) {
        jfs_cfg->max_rsge += 1; /* there is one more remote sge for notify */
    }
    jfs_cfg->flag.bs.order_type = cfg->order_type;
    if (jfs_cfg->trans_mode == URMA_TM_RC &&
        (jfs_cfg->flag.bs.order_type == URMA_OT)) {
    }
}

static void fill_jfr_cfg(perftest_context_t *ctx, const perftest_config_t *cfg, urma_jfr_cfg_t *jfr_cfg)
{
    jfr_cfg->depth = cfg->jfr_depth;
    jfr_cfg->flag.bs.tag_matching = URMA_NO_TAG_MATCHING;
    jfr_cfg->flag.bs.lock_free = cfg->lock_free ? 1 : 0;
    jfr_cfg->trans_mode = cfg->trans_mode;
    jfr_cfg->flag.bs.order_type = cfg->order_type;
    jfr_cfg->min_rnr_timer = URMA_TYPICAL_MIN_RNR_TIMER;
    jfr_cfg->max_sge = 1;
    jfr_cfg->token_value = g_perftest_token;
    jfr_cfg->id = 0;
    if (cfg->sge_num != 1) {
        jfr_cfg->max_sge = cfg->sge_num;
    }
}

static void modify_jetty_to_error(perftest_context_t *ctx)
{
    urma_jetty_attr_t attr = {
        .mask = JETTY_STATE,
        .state = URMA_JETTY_STATE_ERROR,
    };
    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        if (ctx->jetty_num > 1 && i > 0 && ctx->jetty[i] == ctx->jetty[0]) {
            break;
        }
        if (ctx->jetty[i] != NULL) {
            urma_status_t ret = urma_modify_jetty(ctx->jetty[i], &attr);
            if (ret != URMA_SUCCESS) {
                PERFTEST_LOG_ERROR("Failed to modify jetty %u to ERROR, ret=%d\n", i, (int)ret);
            }
        }
    }
}

static void destroy_jetty(perftest_context_t *ctx)
{
    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        if (ctx->jetty_num > 1 && i > 0 && ctx->jetty[i] == ctx->jetty[0]) {
            break;
        }
        if (ctx->jetty[i] != NULL) {
            (void)urma_delete_jetty(ctx->jetty[i]);
        }
    }
    free(ctx->jetty);
    ctx->jetty = NULL;
}

static int create_jetty(perftest_context_t *ctx, const perftest_config_t *cfg)
{
    uint32_t j = 0;
    uint32_t jfr_num = cfg->jettys / cfg->jettys_pre_jfr;
    urma_jetty_flag_t jetty_flag = {0};
    uint32_t jfs_max_inline_data = cfg->inline_size;
    if (jfs_max_inline_data > ctx->dev_attr.dev_cap.max_jfs_inline_len) {
        PERFTEST_LOG_ERROR("Failed parameter, jfs_max_inline_data %u exceeds the device max_inline_data %u\n",
                           jfs_max_inline_data, ctx->dev_attr.dev_cap.max_jfs_inline_len);
        return -1;
    }
    urma_jfs_cfg_t jfs_cfg = {0};
    fill_jfs_cfg(ctx, cfg, jfs_max_inline_data, &jfs_cfg);

    /* Independent jfr_cfg, no shared_jfr */
    urma_jfr_cfg_t jfr_cfg = {0};
    fill_jfr_cfg(ctx, cfg, &jfr_cfg);

    urma_jetty_cfg_t jetty_cfg = {0};
    if (cfg->share_jfr == false) {
        jetty_flag.bs.share_jfr = 0; /* No shared jfr */
        jetty_cfg.flag = jetty_flag;
        jetty_cfg.jfs_cfg = jfs_cfg;
        jetty_cfg.jfr_cfg = &jfr_cfg;
    } else {
        ctx->jfr = calloc(1, sizeof(urma_jfr_t *) * jfr_num);
        if (ctx->jfr == NULL) {
            return -ENOMEM;
        }
        for (j = 0; j < jfr_num; j++) {
            jfr_cfg.jfc = ctx->jfc_r[j];
            ctx->jfr[j] = urma_create_jfr(ctx->urma_ctx, &jfr_cfg);
            if (ctx->jfr[j] == NULL) {
                PERFTEST_LOG_ERROR("Failed to create share_jfr, %u!\n", j);
                goto err_delete_jfr;
            }
        }
        jetty_flag.bs.share_jfr = 1;
        jetty_cfg.flag = jetty_flag;
        jetty_cfg.jfs_cfg = jfs_cfg;
    }
    ctx->jetty = calloc(1, sizeof(urma_jetty_t *) * cfg->jettys);
    if (ctx->jetty == NULL) {
        goto err_delete_jfr;
    }
    for (uint32_t i = 0; i < cfg->jettys; i++) {
        if (cfg->share_jfs && i > 0) {
            ctx->jetty[i] = ctx->jetty[0];
            continue;
        }
        jetty_cfg.jfs_cfg.jfc = ctx->jfc_s[i];
        if (cfg->share_jfr == false) {
            jetty_cfg.jfr_cfg->jfc = ctx->jfc_r[i];
        } else {
            jetty_cfg.shared.jfc = ctx->jfc_r[i / cfg->jettys_pre_jfr];
            jetty_cfg.shared.jfr = ctx->jfr[i / cfg->jettys_pre_jfr];
        }
        jetty_cfg.id = cfg->jetty_id;
        ctx->jetty[i] = urma_create_jetty(ctx->urma_ctx, &jetty_cfg);
        if (ctx->jetty[i] == NULL) {
            PERFTEST_LOG_ERROR("Failed to create jetty: %d!\n", i);
            goto err_delete_jetty;
        }
        if (cfg->jetty_id != 0 && cfg->jetty_id != ctx->jetty[i]->jetty_id.id) {
            PERFTEST_LOG_ERROR("Set jetty id %u, actually jetty id %d\n",
                               cfg->jetty_id, ctx->jetty[i]->jetty_id.id);
        }
    }

    return 0;
err_delete_jetty:
    destroy_jetty(ctx);
err_delete_jfr:
    if (cfg->share_jfr == true) {
        destroy_jfr(ctx, (int)j);
    }
    return -1;
}

static int create_simplex_jettys(perftest_context_t *ctx, perftest_config_t *cfg)
{
    ctx->jetty_num = cfg->jettys;

    if (create_jfc(ctx, cfg) != 0) {
        return -1;
    }
    if (create_jfs(ctx, cfg) != 0) {
        goto delete_simp_jfc;
    }
    if (create_jfr(ctx, cfg) != 0) {
        goto delete_simp_jfs;
    }
    return 0;
delete_simp_jfs:
    destroy_jfs(ctx, (int)ctx->jetty_num);
delete_simp_jfc:
    destroy_jfc(ctx, cfg);
    return -1;
}

static int create_duplex_jettys(perftest_context_t *ctx, perftest_config_t *cfg)
{
    ctx->jetty_num = cfg->jettys;

    if (create_jfc(ctx, cfg) != 0) {
        return -1;
    }
    if (create_jetty(ctx, cfg) != 0) {
        goto delete_dup_jfc;
    }
    return 0;
delete_dup_jfc:
    destroy_jfc(ctx, cfg);
    return -1;
}

static inline void destroy_simplex_jettys(perftest_context_t *ctx, perftest_config_t *cfg)
{
    destroy_jfr(ctx, (int)ctx->jetty_num);
    destroy_jfs(ctx, (int)ctx->jetty_num);
    destroy_jfc(ctx, cfg);
}

static void destroy_duplex_jettys(perftest_context_t *ctx, perftest_config_t *cfg)
{
    uint32_t i;
    uint32_t jfr_num = cfg->jettys / cfg->jettys_pre_jfr;

    destroy_jetty(ctx);
    if (cfg->share_jfr == true && ctx->jfr != NULL) {
        for (i = 0; i < jfr_num; i++) {
            (void)urma_delete_jfr(ctx->jfr[i]);
        }
        free(ctx->jfr);
        ctx->jfr = NULL;
    }
    destroy_jfc(ctx, cfg);
}

static void drain_inflight_wr(perftest_context_t *ctx, const perftest_config_t *cfg)
{
    const uint32_t drain_poll_batch = 16;
    const uint32_t drain_max_retry = 100;
    const uint32_t drain_retry_us = 10000; /* 10ms */

    if (ctx->jfc_s == NULL && ctx->jfc_r == NULL) {
        return;
    }
    urma_cr_t cr[drain_poll_batch];
    for (uint32_t i = 0; i < cfg->jettys; i++) {
        if (i > 0 && (cfg->pair_flag == false || cfg->type == PERFTEST_BW)) {
            break;
        }
        if (ctx->jfc_s != NULL && ctx->jfc_s[i] != NULL) {
            /* Only send JFC generates URMA_CR_WR_FLUSH_ERR_DONE after jetty/jfs
             * is set to ERROR. Poll with retry until flush done is received. */
            bool flush_done = false;
            uint32_t retry = 0;
            while (!flush_done && retry < drain_max_retry) {
                int n = urma_poll_jfc(ctx->jfc_s[i], drain_poll_batch, cr);
                if (n <= 0) {
                    usleep(drain_retry_us);
                    retry++;
                    continue;
                }
                retry = 0;
                for (int j = 0; j < n; j++) {
                    if (cr[j].status == URMA_CR_WR_FLUSH_ERR_DONE) {
                        flush_done = true;
                    }
                }
            }
        }
        if (ctx->jfc_r != NULL && ctx->jfc_r[i] != NULL) {
            /* Recv JFC does not generate URMA_CR_WR_FLUSH_ERR_DONE, just drain. */
            while (urma_poll_jfc(ctx->jfc_r[i], drain_poll_batch, cr) > 0) {
                /* drain recv completions */
            }
        }
    }
}

static inline void unregister_seg(perftest_context_t *ctx, const perftest_config_t *cfg, const int idx)
{
    uint32_t seg_num = (cfg->seg_pre_jetty == false) ? 1 : cfg->jettys;
    for (uint32_t k = 0; k < idx; k++) {
        if (k < seg_num) {
            (void)urma_unregister_seg(ctx->local_tseg[k]);
        }
    }
    free(ctx->local_tseg);
    ctx->local_tseg = NULL;
}

static inline void free_token_id(perftest_context_t *ctx, const perftest_config_t *cfg, const int idx)
{
    uint32_t seg_num = (cfg->seg_pre_jetty == false) ? 1 : cfg->jettys;
    for (uint32_t k = 0; k < idx; k++) {
        if (k < seg_num) {
            (void)urma_free_token_id(ctx->token_id[k]);
        }
    }
    free(ctx->token_id);
    ctx->token_id = NULL;
}

static void free_memory(perftest_context_t *ctx, const perftest_config_t *cfg, const int idx)
{
    int ret = 0;
    uint32_t seg_num = (cfg->seg_pre_jetty == false) ? 1 : cfg->jettys;
    for (uint32_t j = 0; j < idx; j++) {
        if (j < seg_num) {
            if (cfg->use_huge_page == false) {
                free(ctx->local_buf[j]);
            } else {
                ret = ub_hugefree(ctx->local_buf[j], ctx->buf_len);
                if (ret != 0) {
                    PERFTEST_LOG_ERROR("addr=%p, length=%lu\n", ctx->local_buf[j], ctx->buf_len);
                }
            }
        }
    }
    free(ctx->local_buf);
    ctx->local_buf = NULL;
}

static int register_mem(perftest_context_t *ctx, perftest_config_t *cfg)
{
    uint32_t i = 0, j = 0, k = 0;
    const uint64_t perftest_page_size_2MB = 2 * 1024 * 1024;
    const uint64_t perftest_page_size_1GB = 1024 * 1024 * 1024;
    ctx->local_buf = calloc(1, sizeof(void *) * cfg->jettys);
    if (ctx->local_buf == NULL) {
        return -ENOMEM;
    }

    uint32_t seg_num = (cfg->seg_pre_jetty == false) ? 1 : cfg->jettys;

    ctx->page_size = cfg->page_size;
    if (cfg->use_huge_page) {
        switch (cfg->huge_page) {
            case UB_HUGE_PAGE_SIZE_2MB:
                ctx->page_size = perftest_page_size_2MB;
                break;
            case UB_HUGE_PAGE_SIZE_1GB:
                ctx->page_size = perftest_page_size_1GB;
                break;
            default:
                break;
        }
    }

    // holds the size of maximum between cfg->size and page_size, aligned to cache line.
    uint64_t max_size = MAX(cfg->size, ctx->page_size);
    ctx->buf_size = PERFTEST_ALIGN_CACHELINE(max_size, cfg->cache_line_size);
    // Buff is divided into two parts, one for recv and the other for send
    ctx->buf_len = ctx->buf_size * PERFTEST_BUF_NUM *
                   ((cfg->seg_pre_jetty == true) ? 1 : cfg->jettys);

    for (i = 0; i < cfg->jettys; i++) {
        if (cfg->use_huge_page) {
            if (i < seg_num) {
                ctx->local_buf[i] = ub_hugemalloc(ctx->buf_len, cfg->huge_page, NULL);
            } else {
                ctx->local_buf[i] = ctx->local_buf[0];
            }
        } else if (cfg->enable_va) {
            if (i < seg_num) {
                ctx->local_buf[i] = (void *)(cfg->v_address);
            } else {
                ctx->local_buf[i] = ctx->local_buf[0];
            }
        } else {
            if (i < seg_num) {
                ctx->local_buf[i] = memalign(ctx->page_size, ctx->buf_len);
            } else {
                ctx->local_buf[i] = ctx->local_buf[0];
            }
        }
        if (ctx->local_buf[i] == NULL) {
            PERFTEST_LOG_ERROR("Failed to alloc local buff: %u!\n", i);
            goto free_memory;
        }
    }

    if (ctx->urma_ctx->dev->type == URMA_TRANSPORT_UB) {
        ctx->token_id = calloc(1, sizeof(urma_token_id_t *) * cfg->jettys);
        if (ctx->token_id == NULL) {
            goto free_memory;
        }
        for (k = 0; k < cfg->jettys; k++) {
            if (k < seg_num) {
                ctx->token_id[k] = urma_alloc_token_id(ctx->urma_ctx);
            } else {
                ctx->token_id[k] = ctx->token_id[0];
            }
            if (ctx->token_id[k] == NULL) {
                PERFTEST_LOG_ERROR("Failed to alloc token id: %u!\n", k);
                goto free_token_id;
            }
        }
    }

    ctx->local_tseg = calloc(1, sizeof(urma_target_seg_t *) * cfg->jettys);
    if (ctx->local_tseg == NULL) {
        goto free_token_id;
    }

    urma_reg_seg_flag_t flag = {
        .bs.token_policy = cfg->token_policy,
        .bs.cacheable = URMA_NON_CACHEABLE,
        .bs.access = PERFTEST_DEF_ACCESS,
        .bs.token_id_valid = URMA_TOKEN_ID_VALID,
        .bs.reserved = 0,
    };
    urma_seg_cfg_t seg_cfg = {
        .va = 0,
        .len = ctx->buf_len,
        .token_value = g_perftest_token,
        .flag = flag,
        .user_ctx = (uintptr_t)NULL,
        .iova = 0,
    };
    for (j = 0; j < cfg->jettys; j++) {
        if (j < seg_num) {
            seg_cfg.va = (uint64_t)ctx->local_buf[j];
            if (ctx->urma_ctx->dev->type == URMA_TRANSPORT_UB) {
                seg_cfg.token_id = ctx->token_id[j];
            }
            ctx->local_tseg[j] = urma_register_seg(ctx->urma_ctx, &seg_cfg);
        } else {
            ctx->local_tseg[j] = ctx->local_tseg[0];
        }
        if (ctx->local_tseg[j] == NULL) {
            PERFTEST_LOG_ERROR("Failed to register seg: %u!\n", j);
            goto unregister_seg;
        }
    }

    return 0;

unregister_seg:
    unregister_seg(ctx, cfg, j);
free_token_id:
    if (ctx->urma_ctx->dev->type == URMA_TRANSPORT_UB) {
        free_token_id(ctx, cfg, k);
    }
free_memory:
    free_memory(ctx, cfg, i);
    return -1;
}

static void unregister_mem(perftest_context_t *ctx, const perftest_config_t *cfg)
{
    unregister_seg(ctx, cfg, (int)ctx->jetty_num);
    if (ctx->urma_ctx->dev->type == URMA_TRANSPORT_UB) {
        free_token_id(ctx, cfg, (int)ctx->jetty_num);
    }
    free_memory(ctx, cfg, (int)ctx->jetty_num);
}

static inline void free_remote_seg(perftest_context_t *ctx)
{
    free(ctx->remote_seg);
    ctx->remote_seg = NULL;
}

static inline void free_remote_seg_duplex(perftest_context_t *ctx, const perftest_config_t *cfg)
{
    if (ctx->remote_seg_duplex == NULL) {
        return;
    }
    uint32_t put_num = (cfg->pair_flag) ? cfg->pair_num : ctx->jetty_num;
    for (uint32_t i = 0; i < put_num; i++) {
        urma_put_seg_ctx(ctx->remote_seg_duplex[i]);
    }
    free(ctx->remote_seg_duplex);
    ctx->remote_seg_duplex = NULL;
}

static int sync_var_data(const perftest_config_t *cfg, uint32_t index,
                         const char *local_ptr, uint32_t local_len,
                         char **remote_ptr, uint32_t *remote_len)
{
    if (remote_ptr == NULL || remote_len == NULL) {
        return -1;
    }

    uint32_t peer_len = 0;
    if (sync_data(cfg, index, sizeof(uint32_t), (char *)&local_len, (char *)&peer_len) != 0) {
        PERFTEST_LOG_ERROR("Failed to sync var data length, index: %u!\n", index);
        return -1;
    }
    if (peer_len == 0) {
        PERFTEST_LOG_ERROR("Peer var data length is 0, index: %u!\n", index);
        return -1;
    }

    uint32_t sync_len = MAX(local_len, peer_len);
    char *local_buf = calloc(1, sync_len);
    char *peer_buf = calloc(1, sync_len);
    if (local_buf == NULL || peer_buf == NULL) {
        PERFTEST_LOG_ERROR("Failed to alloc var data buf, len: %u!\n", sync_len);
        free(local_buf);
        free(peer_buf);
        return -1;
    }
    if (local_len > 0) {
        (void)memcpy(local_buf, local_ptr, local_len);
    }
    if (sync_data(cfg, index, (int)sync_len, local_buf, peer_buf) != 0) {
        PERFTEST_LOG_ERROR("Failed to sync var data body, index: %u, len: %u!\n", index, sync_len);
        free(local_buf);
        free(peer_buf);
        return -1;
    }
    free(local_buf);

    *remote_ptr = peer_buf;
    *remote_len = peer_len;
    return 0;
}

static int exchange_seg_info(perftest_context_t *ctx, perftest_config_t *cfg)
{
    urma_seg_t *local_seg_buf = calloc(ctx->jetty_num, sizeof(urma_seg_t));
    urma_seg_t *remote_seg_buf = calloc(ctx->jetty_num, sizeof(urma_seg_t));
    if (local_seg_buf == NULL || remote_seg_buf == NULL) {
        goto free_buf;
    }

    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        local_seg_buf[i] = ctx->local_tseg[i]->seg;
    }

    if (cfg->pair_flag) {
        for (uint32_t i = 0; i < cfg->pair_num; i++) {
            if (sync_data(cfg, i, sizeof(urma_seg_t),
                          (char *)&local_seg_buf[i], (char *)&remote_seg_buf[i]) != 0) {
                PERFTEST_LOG_ERROR("Failed to exchange seg %u!\n", i);
                goto free_buf;
            }
        }
    } else {
        if (sync_data(cfg, 0, ctx->jetty_num * sizeof(urma_seg_t),
                      (char *)local_seg_buf, (char *)remote_seg_buf) != 0) {
            PERFTEST_LOG_ERROR("Failed to exchange seg!\n");
            goto free_buf;
        }
    }

    ctx->remote_seg = remote_seg_buf;
    free(local_seg_buf);
    return 0;

free_buf:
    free(local_seg_buf);
    free(remote_seg_buf);
    return -1;
}

static int exchange_seg_ctx(perftest_context_t *ctx, perftest_config_t *cfg)
{
    uint32_t sync_num = cfg->pair_flag ? cfg->pair_num : ctx->jetty_num;
    urma_seg_t **local_seg_arr = calloc(ctx->jetty_num, sizeof(urma_seg_t *));
    uint32_t *local_len_arr = calloc(ctx->jetty_num, sizeof(uint32_t));
    ctx->remote_seg_duplex = calloc(ctx->jetty_num, sizeof(urma_seg_t *));
    if (local_seg_arr == NULL || local_len_arr == NULL || ctx->remote_seg_duplex == NULL) {
        goto free_buf;
    }

    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        if (urma_get_seg_ctx(ctx->local_tseg[i], &local_seg_arr[i], &local_len_arr[i]) != URMA_SUCCESS) {
            PERFTEST_LOG_ERROR("Failed to urma_get_seg_ctx %u!\n", i);
            goto free_buf;
        }
    }

    for (uint32_t i = 0; i < sync_num; i++) {
        char *peer_buf = NULL;
        uint32_t peer_len = 0;
        if (sync_var_data(cfg, cfg->pair_flag ? i : 0,
                          (const char *)local_seg_arr[i], local_len_arr[i],
                          &peer_buf, &peer_len) != 0) {
            PERFTEST_LOG_ERROR("Failed to exchange seg %u!\n", i);
            goto free_buf;
        }
        ctx->remote_seg_duplex[i] = (urma_seg_t *)peer_buf;
    }
    if (cfg->pair_flag) {
        for (uint32_t i = cfg->pair_num; i < ctx->jetty_num; i++) {
            ctx->remote_seg_duplex[i] = ctx->remote_seg_duplex[i % cfg->pair_num];
        }
    }

    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        if (local_seg_arr[i] != NULL) {
            urma_put_seg_ctx(local_seg_arr[i]);
        }
    }
    free(local_seg_arr);
    free(local_len_arr);
    return 0;

free_buf:
    if (local_seg_arr != NULL) {
        for (uint32_t i = 0; i < ctx->jetty_num; i++) {
            if (local_seg_arr[i] != NULL) {
                urma_put_seg_ctx(local_seg_arr[i]);
            }
        }
        free(local_seg_arr);
    }
    free(local_len_arr);
    if (ctx->remote_seg_duplex != NULL) {
        for (uint32_t i = 0; i < sync_num; i++) {
            if (ctx->remote_seg_duplex[i] != NULL) {
                urma_put_seg_ctx(ctx->remote_seg_duplex[i]);
            }
        }
        free(ctx->remote_seg_duplex);
        ctx->remote_seg_duplex = NULL;
    }
    return -1;
}

static inline void free_remote_jetty(perftest_context_t *ctx)
{
    free(ctx->remote_jetty_id);
    ctx->remote_jetty_id = NULL;
}

static inline void free_remote_rjetty(perftest_context_t *ctx, const perftest_config_t *cfg)
{
    if (ctx->remote_rjetty == NULL) {
        return;
    }
    uint32_t put_num = (cfg->pair_flag) ? cfg->pair_num : ctx->jetty_num;
    for (uint32_t i = 0; i < put_num; i++) {
        urma_put_rjetty(ctx->remote_rjetty[i]);
    }
    free(ctx->remote_rjetty);
    ctx->remote_rjetty = NULL;
}

static int exchange_jetty_id(perftest_context_t *ctx, perftest_config_t *cfg)
{
    urma_jetty_id_t *local_jetty_id_buf = calloc(ctx->jetty_num, sizeof(urma_jetty_id_t));
    urma_jetty_id_t *remote_jetty_id_buf = calloc(ctx->jetty_num, sizeof(urma_jetty_id_t));
    if (local_jetty_id_buf == NULL || remote_jetty_id_buf == NULL) {
        goto free_buf;
    }

    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        local_jetty_id_buf[i] =
            cfg->jetty_mode == PERFTEST_JETTY_SIMPLEX
                ? ctx->jfr[i]->jfr_id
                : ctx->jetty[i]->jetty_id;
    }

    if (cfg->pair_flag) {
        for (uint32_t i = 0; i < cfg->pair_num; i++) {
            if (sync_data(cfg, i, sizeof(urma_jetty_id_t),
                          (char *)&local_jetty_id_buf[i], (char *)&remote_jetty_id_buf[i]) != 0) {
                PERFTEST_LOG_ERROR("Failed to exchange jetty %u!\n", i);
                goto free_buf;
            }
        }
    } else {
        if (sync_data(cfg, 0, ctx->jetty_num * sizeof(urma_jetty_id_t),
                      (char *)local_jetty_id_buf, (char *)remote_jetty_id_buf) != 0) {
            PERFTEST_LOG_ERROR("Failed to exchange jetty id!\n");
            goto free_buf;
        }
    }

    ctx->remote_jetty_id = remote_jetty_id_buf;
    free(local_jetty_id_buf);
    return 0;

free_buf:
    free(local_jetty_id_buf);
    free(remote_jetty_id_buf);
    return -1;
}

static int exchange_rjetty(perftest_context_t *ctx, perftest_config_t *cfg)
{
    uint32_t sync_num = cfg->pair_flag ? cfg->pair_num : ctx->jetty_num;
    urma_rjetty_t **local_rjetty_arr = calloc(ctx->jetty_num, sizeof(urma_rjetty_t *));
    uint32_t *local_len_arr = calloc(ctx->jetty_num, sizeof(uint32_t));
    ctx->remote_rjetty = calloc(ctx->jetty_num, sizeof(urma_rjetty_t *));
    if (local_rjetty_arr == NULL || local_len_arr == NULL || ctx->remote_rjetty == NULL) {
        goto free_buf;
    }

    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        if (urma_get_rjetty(ctx->jetty[i], &local_rjetty_arr[i], &local_len_arr[i]) != URMA_SUCCESS) {
            PERFTEST_LOG_ERROR("Failed to urma_get_rjetty %u!\n", i);
            goto free_buf;
        }
    }

    for (uint32_t i = 0; i < sync_num; i++) {
        char *peer_buf = NULL;
        uint32_t peer_len = 0;
        if (sync_var_data(cfg, cfg->pair_flag ? i : 0,
                          (const char *)local_rjetty_arr[i], local_len_arr[i],
                          &peer_buf, &peer_len) != 0) {
            PERFTEST_LOG_ERROR("Failed to exchange rjetty %u!\n", i);
            goto free_buf;
        }
        ctx->remote_rjetty[i] = (urma_rjetty_t *)peer_buf;
    }
    if (cfg->pair_flag) {
        for (uint32_t i = cfg->pair_num; i < ctx->jetty_num; i++) {
            ctx->remote_rjetty[i] = ctx->remote_rjetty[i % cfg->pair_num];
        }
    }

    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        if (local_rjetty_arr[i] != NULL) {
            urma_put_rjetty(local_rjetty_arr[i]);
        }
    }
    free(local_rjetty_arr);
    free(local_len_arr);
    return 0;

free_buf:
    if (local_rjetty_arr != NULL) {
        for (uint32_t i = 0; i < ctx->jetty_num; i++) {
            if (local_rjetty_arr[i] != NULL) {
                urma_put_rjetty(local_rjetty_arr[i]);
            }
        }
        free(local_rjetty_arr);
    }
    free(local_len_arr);
    if (ctx->remote_rjetty != NULL) {
        for (uint32_t i = 0; i < sync_num; i++) {
            if (ctx->remote_rjetty[i] != NULL) {
                urma_put_rjetty(ctx->remote_rjetty[i]);
            }
        }
        free(ctx->remote_rjetty);
        ctx->remote_rjetty = NULL;
    }
    return -1;
}

static void free_remote_credit(perftest_context_t *ctx)
{
    if (ctx->remote_credit_seg == NULL) {
        return;
    }
    free(ctx->remote_credit_seg);
    ctx->remote_credit_seg = NULL;
}

static void free_remote_credit_duplex(perftest_context_t *ctx, const perftest_config_t *cfg)
{
    if (ctx->remote_credit_seg_duplex == NULL) {
        return;
    }
    uint32_t put_num = (cfg->pair_flag) ? cfg->pair_num : ctx->jetty_num;
    for (uint32_t i = 0; i < put_num; i++) {
        urma_put_seg_ctx(ctx->remote_credit_seg_duplex[i]);
    }
    free(ctx->remote_credit_seg_duplex);
    ctx->remote_credit_seg_duplex = NULL;
}

static int exchange_credit_info(perftest_context_t *ctx, perftest_config_t *cfg)
{
    if (!cfg->enable_credit) {
        return 0;
    }

    urma_seg_t *local_seg_buf = calloc(ctx->jetty_num, sizeof(urma_seg_t));
    urma_seg_t *remote_seg_buf = calloc(ctx->jetty_num, sizeof(urma_seg_t));
    if (local_seg_buf == NULL || remote_seg_buf == NULL) {
        goto free_buf;
    }

    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        local_seg_buf[i] = ctx->credit_seg[i]->seg;
    }

    if (cfg->pair_flag) {
        for (uint32_t i = 0; i < cfg->pair_num; i++) {
            if (sync_data(cfg, i, sizeof(urma_seg_t),
                          (char *)&local_seg_buf[i], (char *)&remote_seg_buf[i]) != 0) {
                PERFTEST_LOG_ERROR("Failed to exchange seg %u!\n", i);
                goto free_buf;
            }
        }
    } else {
        if (sync_data(cfg, 0, ctx->jetty_num * sizeof(urma_seg_t),
                      (char *)local_seg_buf, (char *)remote_seg_buf) != 0) {
            PERFTEST_LOG_ERROR("Failed to exchange seg!\n");
            goto free_buf;
        }
    }

    ctx->remote_credit_seg = remote_seg_buf;
    free(local_seg_buf);
    return 0;

free_buf:
    free(local_seg_buf);
    free(remote_seg_buf);
    return -1;
}

static void free_remote_notify(perftest_context_t *ctx)
{
    if (ctx->remote_notify_seg == NULL) {
        return;
    }
    free(ctx->remote_notify_seg);
    ctx->remote_notify_seg = NULL;
}

static void free_remote_notify_duplex(perftest_context_t *ctx, const perftest_config_t *cfg)
{
    if (ctx->remote_notify_seg_duplex == NULL) {
        return;
    }
    uint32_t put_num = (cfg->pair_flag) ? cfg->pair_num : ctx->jetty_num;
    for (uint32_t i = 0; i < put_num; i++) {
        urma_put_seg_ctx(ctx->remote_notify_seg_duplex[i]);
    }
    free(ctx->remote_notify_seg_duplex);
    ctx->remote_notify_seg_duplex = NULL;
}

static int exchange_notify_info(perftest_context_t *ctx, perftest_config_t *cfg)
{
    if (!cfg->enable_notify) {
        return 0;
    }

    urma_seg_t *local_seg_buf = calloc(ctx->jetty_num, sizeof(urma_seg_t));
    urma_seg_t *remote_seg_buf = calloc(ctx->jetty_num, sizeof(urma_seg_t));
    if (local_seg_buf == NULL || remote_seg_buf == NULL) {
        goto free_buf;
    }

    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        local_seg_buf[i] = ctx->notify_seg->seg;
    }

    if (cfg->pair_flag) {
        for (uint32_t i = 0; i < cfg->pair_num; i++) {
            if (sync_data(cfg, i, sizeof(urma_seg_t),
                          (char *)&local_seg_buf[i], (char *)&remote_seg_buf[i]) != 0) {
                PERFTEST_LOG_ERROR("Failed to exchange seg %u!\n", i);
                goto free_buf;
            }
            if (sync_data(cfg, i, sizeof(uint32_t),
                          (char *)&i, (char *)&ctx->remote_jetty_idx) != 0) {
                PERFTEST_LOG_ERROR("Failed to exchange jetty_idx %u!\n", i);
                goto free_buf;
            }
        }
    } else {
        if (sync_data(cfg, 0, ctx->jetty_num * sizeof(urma_seg_t),
                      (char *)local_seg_buf, (char *)remote_seg_buf) != 0) {
            PERFTEST_LOG_ERROR("Failed to exchange seg!\n");
            goto free_buf;
        }
    }

    ctx->remote_notify_seg = remote_seg_buf;
    free(local_seg_buf);
    return 0;

free_buf:
    free(local_seg_buf);
    free(remote_seg_buf);
    return -1;
}

/* Delegated variant: exchange credit seg ctx via urma_get_seg_ctx (bonding duplex only). */
static int exchange_credit_seg_ctx(perftest_context_t *ctx, perftest_config_t *cfg)
{
    if (!cfg->enable_credit) {
        return 0;
    }

    uint32_t sync_num = cfg->pair_flag ? cfg->pair_num : ctx->jetty_num;
    urma_seg_t **local_seg_arr = calloc(ctx->jetty_num, sizeof(urma_seg_t *));
    uint32_t *local_len_arr = calloc(ctx->jetty_num, sizeof(uint32_t));
    ctx->remote_credit_seg_duplex = calloc(ctx->jetty_num, sizeof(urma_seg_t *));
    if (local_seg_arr == NULL || local_len_arr == NULL || ctx->remote_credit_seg_duplex == NULL) {
        goto free_buf;
    }

    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        if (urma_get_seg_ctx(ctx->credit_seg[i], &local_seg_arr[i], &local_len_arr[i]) != URMA_SUCCESS) {
            PERFTEST_LOG_ERROR("Failed to urma_get_seg_ctx credit %u!\n", i);
            goto free_buf;
        }
    }

    for (uint32_t i = 0; i < sync_num; i++) {
        char *peer_buf = NULL;
        uint32_t peer_len = 0;
        if (sync_var_data(cfg, cfg->pair_flag ? i : 0,
                          (const char *)local_seg_arr[i], local_len_arr[i],
                          &peer_buf, &peer_len) != 0) {
            PERFTEST_LOG_ERROR("Failed to exchange credit seg %u!\n", i);
            goto free_buf;
        }
        ctx->remote_credit_seg_duplex[i] = (urma_seg_t *)peer_buf;
    }
    if (cfg->pair_flag) {
        for (uint32_t i = cfg->pair_num; i < ctx->jetty_num; i++) {
            ctx->remote_credit_seg_duplex[i] = ctx->remote_credit_seg_duplex[i % cfg->pair_num];
        }
    }

    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        if (local_seg_arr[i] != NULL) {
            urma_put_seg_ctx(local_seg_arr[i]);
        }
    }
    free(local_seg_arr);
    free(local_len_arr);
    return 0;

free_buf:
    if (local_seg_arr != NULL) {
        for (uint32_t i = 0; i < ctx->jetty_num; i++) {
            if (local_seg_arr[i] != NULL) {
                urma_put_seg_ctx(local_seg_arr[i]);
            }
        }
        free(local_seg_arr);
    }
    free(local_len_arr);
    if (ctx->remote_credit_seg_duplex != NULL) {
        for (uint32_t i = 0; i < sync_num; i++) {
            if (ctx->remote_credit_seg_duplex[i] != NULL) {
                urma_put_seg_ctx(ctx->remote_credit_seg_duplex[i]);
            }
        }
        free(ctx->remote_credit_seg_duplex);
        ctx->remote_credit_seg_duplex = NULL;
    }
    return -1;
}

/* Delegated variant: exchange notify seg ctx via urma_get_seg_ctx (bonding duplex only). */
static int exchange_notify_seg_ctx(perftest_context_t *ctx, perftest_config_t *cfg)
{
    if (!cfg->enable_notify) {
        return 0;
    }

    uint32_t sync_num = cfg->pair_flag ? cfg->pair_num : ctx->jetty_num;
    urma_seg_t *local_seg = NULL;
    uint32_t local_len = 0;
    ctx->remote_notify_seg_duplex = calloc(ctx->jetty_num, sizeof(urma_seg_t *));
    if (ctx->remote_notify_seg_duplex == NULL) {
        return -1;
    }

    if (urma_get_seg_ctx(ctx->notify_seg, &local_seg, &local_len) != URMA_SUCCESS) {
        PERFTEST_LOG_ERROR("Failed to urma_get_seg_ctx notify!\n");
        goto free_buf;
    }

    for (uint32_t i = 0; i < sync_num; i++) {
        char *peer_buf = NULL;
        uint32_t peer_len = 0;
        if (sync_var_data(cfg, cfg->pair_flag ? i : 0,
                          (const char *)local_seg, local_len,
                          &peer_buf, &peer_len) != 0) {
            PERFTEST_LOG_ERROR("Failed to exchange notify seg %u!\n", i);
            goto free_buf;
        }
        ctx->remote_notify_seg_duplex[i] = (urma_seg_t *)peer_buf;
        if (cfg->pair_flag) {
            if (sync_data(cfg, i, sizeof(uint32_t),
                          (char *)&i, (char *)&ctx->remote_jetty_idx) != 0) {
                PERFTEST_LOG_ERROR("Failed to exchange jetty_idx %u!\n", i);
                goto free_buf;
            }
        }
    }
    if (cfg->pair_flag) {
        for (uint32_t i = cfg->pair_num; i < ctx->jetty_num; i++) {
            ctx->remote_notify_seg_duplex[i] = ctx->remote_notify_seg_duplex[i % cfg->pair_num];
        }
    }

    if (local_seg != NULL) {
        urma_put_seg_ctx(local_seg);
    }
    return 0;

free_buf:
    if (local_seg != NULL) {
        urma_put_seg_ctx(local_seg);
    }
    if (ctx->remote_notify_seg_duplex != NULL) {
        for (uint32_t i = 0; i < sync_num; i++) {
            if (ctx->remote_notify_seg_duplex[i] != NULL) {
                urma_put_seg_ctx(ctx->remote_notify_seg_duplex[i]);
            }
        }
        free(ctx->remote_notify_seg_duplex);
        ctx->remote_notify_seg_duplex = NULL;
    }
    return -1;
}

static void free_tp_info(perftest_context_t *ctx)
{
    if (ctx->tp_info == NULL) {
        return;
    }
    free(ctx->tp_info);
    ctx->tp_info = NULL;
}

static void create_tp_info_get_attr_uboe(perftest_config_t *cfg, urma_tp_attr_value_t *tp_attr,
                                         uint8_t *set_tp_attr_cnt, uint32_t *set_tp_attr_flag)
{
    memcpy(tp_attr->sip, cfg->sip.raw, URMA_IP_ADDR_BYTES);
    memcpy(tp_attr->dip, cfg->dip.raw, URMA_IP_ADDR_BYTES);
    memcpy(tp_attr->sma, cfg->smac, URMA_MAC_BYTES);
    memcpy(tp_attr->dma, cfg->dmac, URMA_MAC_BYTES);
    if (cfg->uboe_vlan) {
        tp_attr->vlan_en = 1;
        tp_attr->vlan_id = cfg->vlan_id;
    }
    if (cfg->uboe_dscp) {
        tp_attr->dscp = cfg->dscp;
    }
    if (cfg->enable_sl) {
        tp_attr->sl = cfg->sl;
        (*set_tp_attr_cnt)++;
        (*set_tp_attr_flag) |= PERFTEST_SET_ATTR_BITMAP_SL_FLAG;
    }
    if (cfg->spray_en) {
        tp_attr->spray_en = cfg->spray_en;
        (*set_tp_attr_cnt)++;
        (*set_tp_attr_flag) |= PERFTEST_SET_ATTR_BITMAP_SPRAY_FLAG;
    }
}

static int create_tp_info(perftest_context_t *ctx, perftest_config_t *cfg)
{
    if (!cfg->tp_aware) {
        return 0;
    }

    ctx->tp_info = calloc(ctx->jetty_num, sizeof(urma_tp_info_t));
    if (ctx->tp_info == NULL) {
        return -1;
    }

    urma_get_tp_cfg_t tp_cfg = {0};
    if (cfg->use_ctp) {
        tp_cfg.flag.bs.ctp = 1;
    } else if (cfg->use_utp) {
        tp_cfg.flag.bs.utp = 1;
    } else {
        tp_cfg.flag.bs.rtp = 1;
    }
    tp_cfg.flag.bs.uboe = cfg->uboe;
    tp_cfg.trans_mode = cfg->trans_mode;

    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        if (cfg->tp_reuse && cfg->trans_mode == URMA_TM_RM && i > 0) {
            ctx->tp_info[i] = ctx->tp_info[0];
            continue;
        }
        tp_cfg.local_eid =
            cfg->jetty_mode == PERFTEST_JETTY_SIMPLEX
                ? ctx->jfs[i]->jfs_id.eid
                : ctx->jetty[i]->jetty_id.eid;
        tp_cfg.peer_eid =
            (cfg->jetty_mode == PERFTEST_JETTY_DUPLEX && ctx->remote_rjetty != NULL)
                ? ctx->remote_rjetty[i]->jetty_id.eid
                : ctx->remote_jetty_id[i].eid;
        uint32_t tp_cnt = 1;
        int ret = urma_get_tp_list(ctx->urma_ctx, &tp_cfg, &tp_cnt, &ctx->tp_info[i]);
        if (ret != URMA_SUCCESS || tp_cnt != 1) {
            PERFTEST_LOG_ERROR("Failed to get tpid list, ret:%d, tp_cnt:%u!\n", ret, tp_cnt);
            goto free_buf;
        }
        if (cfg->uboe) {
            uint32_t set_tp_attr_flag = PERFTEST_SET_ATTR_BITMAP_UBOE;
            uint8_t set_tp_attr_cnt = PERFTEST_SET_ATTR_CNT_UBOE;
            if (cfg->use_ctp) {
                PERFTEST_LOG_ERROR("ctp is not supported by uboe!\n");
                goto free_buf;
            }
            if (!cfg->uboe_dip || !cfg->uboe_sip) {
                PERFTEST_LOG_ERROR("uboe module need parametres: sip, dip, optional parametres: dscp, vlan, sl\n");
                goto free_buf;
            }
            ret = urma_get_smac(ctx->urma_ctx, cfg->smac);
            if (ret != URMA_SUCCESS) {
                PERFTEST_LOG_ERROR("Failed to get smac, ret:%d\n", ret);
                goto free_buf;
            }
            urma_net_addr_t net_addr;
            net_addr.sin_family = AF_INET;
            net_addr.in4.s_addr = cfg->dip.in4.addr;
            if (memcmp(cfg->sip.raw, cfg->dip.raw, URMA_IP_ADDR_BYTES) == 0) {
                (void)memcpy(cfg->dmac, cfg->smac, URMA_MAC_BYTES);
            } else if (urma_get_dmac(ctx->urma_ctx, &net_addr, cfg->dmac) != URMA_SUCCESS) {
                PERFTEST_LOG_ERROR("Failed to get dmac by dip, ret:%d\n", ret);
                goto free_buf;
            }

            urma_tp_attr_value_t tp_attr = {0};
            create_tp_info_get_attr_uboe(cfg, &tp_attr, &set_tp_attr_cnt, &set_tp_attr_flag);

            ret = urma_set_tp_attr(ctx->urma_ctx, ctx->tp_info[i].tp_handle, set_tp_attr_cnt,
                                   set_tp_attr_flag, &tp_attr);
            if (ret != URMA_SUCCESS) {
                PERFTEST_LOG_ERROR("Failed to set_tp_attr, ret:%d\n", ret);
                goto free_buf;
            }
        } else if (cfg->enable_sl) {
            if (cfg->use_ctp) {
                PERFTEST_LOG_ERROR("ctp does not support setting sl.\n");
                goto free_buf;
            }
            urma_tp_attr_value_t tp_attr = {0};
            uint8_t set_tp_attr_cnt = 0;
            uint32_t set_tp_attr_flag = 0;
            tp_attr.sl = cfg->sl;
            set_tp_attr_cnt++;
            set_tp_attr_flag |= PERFTEST_SET_ATTR_BITMAP_SL_FLAG;
            ret = urma_set_tp_attr(ctx->urma_ctx, ctx->tp_info[i].tp_handle, set_tp_attr_cnt,
                                   set_tp_attr_flag, &tp_attr);
            if (ret != URMA_SUCCESS) {
                PERFTEST_LOG_ERROR("Failed to set_tp_attr(sl), ret:%d\n", ret);
                goto free_buf;
            }
        }
    }
    return 0;

free_buf:
    free(ctx->tp_info);
    ctx->tp_info = NULL;
    return -1;
}

static inline void free_remote_tp_info(perftest_context_t *ctx)
{
    free(ctx->local_tp_info);
    ctx->local_tp_info = NULL;
    free(ctx->remote_tp_info);
    ctx->remote_tp_info = NULL;
}

static int exchange_tp_info(perftest_context_t *ctx, perftest_config_t *cfg)
{
    if (!cfg->tp_aware || cfg->trans_mode == URMA_TM_UM || cfg->use_ctp) {
        return 0;
    }

    perftest_tp_info_t *local_tp_info_buf = calloc(ctx->jetty_num, sizeof(perftest_tp_info_t));
    perftest_tp_info_t *remote_tp_info_buf = calloc(ctx->jetty_num, sizeof(perftest_tp_info_t));
    if (local_tp_info_buf == NULL || remote_tp_info_buf == NULL) {
        goto free_buf;
    }

    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        local_tp_info_buf[i].tp_handle = ctx->tp_info[i].tp_handle;
        local_tp_info_buf[i].psn = (uint32_t)random();
    }

    if (cfg->pair_flag) {
        for (uint32_t i = 0; i < cfg->pair_num; i++) {
            if (sync_data(cfg, i, sizeof(perftest_tp_info_t),
                          (char *)&local_tp_info_buf[i], (char *)&remote_tp_info_buf[i]) != 0) {
                PERFTEST_LOG_ERROR("Failed to exchange tp info %u!\n", i);
                goto free_buf;
            }
        }
    } else {
        if (sync_data(cfg, 0, ctx->jetty_num * sizeof(perftest_tp_info_t),
                      (char *)local_tp_info_buf, (char *)remote_tp_info_buf) != 0) {
            PERFTEST_LOG_ERROR("Failed to exchange tp info!\n");
            goto free_buf;
        }
    }

    ctx->remote_tp_info = remote_tp_info_buf;
    ctx->local_tp_info = local_tp_info_buf;
    return 0;

free_buf:
    free(local_tp_info_buf);
    free(remote_tp_info_buf);
    return -1;
}

static int exchange_connection_info(perftest_context_t *ctx, perftest_config_t *cfg)
{
    int ret;
    /* Bonding DUPLEX uses variable-length delegated sync; single-device DUPLEX
     * falls back to fixed-length sync for interop with older binaries. */
    bool is_bonding_duplex = (cfg->jetty_mode == PERFTEST_JETTY_DUPLEX) &&
                             perftest_is_bonding_dev(ctx->urma_ctx->dev->name);
    if (is_bonding_duplex) {
        ret = exchange_seg_ctx(ctx, cfg);
    } else {
        ret = exchange_seg_info(ctx, cfg);
    }
    if (ret != 0) {
        PERFTEST_LOG_ERROR("Failed to exchange_seg, ret: %d\n", ret);
        return -1;
    }

    if (is_bonding_duplex) {
        ret = exchange_rjetty(ctx, cfg);
    } else {
        ret = exchange_jetty_id(ctx, cfg);
    }
    if (ret != 0) {
        PERFTEST_LOG_ERROR("Failed to exchange jetty info, ret: %d\n", ret);
        goto exchange_jetty_id_fail;
    }

    if (is_bonding_duplex) {
        ret = exchange_credit_seg_ctx(ctx, cfg);
    } else {
        ret = exchange_credit_info(ctx, cfg);
    }
    if (ret != 0) {
        PERFTEST_LOG_ERROR("Failed to exchange_credit_info, ret: %d\n", ret);
        goto exchange_credit_fail;
    }

    if (is_bonding_duplex) {
        ret = exchange_notify_seg_ctx(ctx, cfg);
    } else {
        ret = exchange_notify_info(ctx, cfg);
    }
    if (ret != 0) {
        PERFTEST_LOG_ERROR("Failed to exchange_notify_info, ret: %d\n", ret);
        goto exchange_notify_fail;
    }

    ret = create_tp_info(ctx, cfg);
    if (ret != 0) {
        PERFTEST_LOG_ERROR("Failed to create tp info, ret: %d\n", ret);
        goto create_tp_info_fail;
    }
    ret = exchange_tp_info(ctx, cfg);
    if (ret != 0) {
        PERFTEST_LOG_ERROR("Failed to create tp info, ret: %d\n", ret);
        goto exchange_tp_info_fail;
    }
    return 0;

exchange_tp_info_fail:
    free_tp_info(ctx);
create_tp_info_fail:
    if (ctx->remote_notify_seg_duplex != NULL) {
        free_remote_notify_duplex(ctx, cfg);
    } else {
        free_remote_notify(ctx);
    }
exchange_notify_fail:
    if (ctx->remote_credit_seg_duplex != NULL) {
        free_remote_credit_duplex(ctx, cfg);
    } else {
        free_remote_credit(ctx);
    }
exchange_credit_fail:
    if (ctx->remote_rjetty != NULL) {
        free_remote_rjetty(ctx, cfg);
    } else {
        free_remote_jetty(ctx);
    }
exchange_jetty_id_fail:
    if (ctx->remote_seg_duplex != NULL) {
        free_remote_seg_duplex(ctx, cfg);
    } else {
        free_remote_seg(ctx);
    }
    return -1;
}

static void destroy_connection_info(perftest_context_t *ctx, const perftest_config_t *cfg)
{
    free_remote_tp_info(ctx);
    free_tp_info(ctx);
    if (ctx->remote_notify_seg_duplex != NULL) {
        free_remote_notify_duplex(ctx, cfg);
    } else {
        free_remote_notify(ctx);
    }
    if (ctx->remote_credit_seg_duplex != NULL) {
        free_remote_credit_duplex(ctx, cfg);
    } else {
        free_remote_credit(ctx);
    }
    if (ctx->remote_seg_duplex != NULL) {
        free_remote_seg_duplex(ctx, cfg);
    } else {
        free_remote_seg(ctx);
    }
    if (ctx->remote_rjetty != NULL) {
        free_remote_rjetty(ctx, cfg);
    } else {
        free_remote_jetty(ctx);
    }
}

static inline void unimport_seg(perftest_context_t *ctx, const int idx)
{
    for (int k = 0; k < idx; k++) {
        (void)urma_unimport_seg(ctx->import_tseg[k]);
    }
    if (ctx->import_tseg != NULL) {
        free(ctx->import_tseg);
    }
    ctx->import_tseg = NULL;
}

static inline void unimport_credit(perftest_context_t *ctx, const int idx)
{
    for (int k = 0; k < idx; k++) {
        if (ctx->import_credit_seg[k] != NULL) {
            (void)urma_unimport_seg(ctx->import_credit_seg[k]);
        }
    }
    if (ctx->import_credit_seg != NULL) {
        free(ctx->import_credit_seg);
    }
    ctx->import_credit_seg = NULL;
}

static inline void unimport_notify(perftest_context_t *ctx, const int idx)
{
    for (int k = 0; k < idx; k++) {
        if (ctx->import_notify_seg[k] != NULL) {
            (void)urma_unimport_seg(ctx->import_notify_seg[k]);
        }
    }
    if (ctx->import_notify_seg != NULL) {
        free(ctx->import_notify_seg);
    }
    ctx->import_notify_seg = NULL;
}

static int import_seg_for_simplex(perftest_context_t *ctx, perftest_config_t *cfg)
{
    int i;

    urma_import_seg_flag_t flag = {
        .bs.cacheable = URMA_NON_CACHEABLE,
        .bs.access = URMA_ACCESS_READ | URMA_ACCESS_WRITE | URMA_ACCESS_ATOMIC,
        .bs.mapping = URMA_SEG_NOMAP,
        .bs.reserved = 0,
    };

    if (cfg->enable_credit == true) {
        ctx->import_credit_seg = calloc(1, sizeof(urma_target_seg_t *) * ctx->jetty_num);
        if (ctx->import_credit_seg == NULL) {
            return -ENOMEM;
        }
        for (i = 0; i < (int)ctx->jetty_num; i++) {
            ctx->import_credit_seg[i] = urma_import_seg(ctx->urma_ctx, &ctx->remote_credit_seg[i],
                                                        &g_perftest_token, 0, flag);
            if (ctx->import_credit_seg[i] == NULL) {
                PERFTEST_LOG_ERROR("Failed to import seg for simplex, loop: %d!\n", i);
                goto free_credit;
            }
        }
    }

    if (cfg->enable_notify == true) {
        ctx->import_notify_seg = calloc(1, sizeof(urma_target_seg_t *) * ctx->jetty_num);
        if (ctx->import_notify_seg == NULL) {
            goto free_credit;
        }
        for (i = 0; i < (int)ctx->jetty_num; i++) {
            ctx->import_notify_seg[i] = urma_import_seg(ctx->urma_ctx, &ctx->remote_notify_seg[i],
                                                        &g_perftest_token, 0, flag);
            if (ctx->import_notify_seg[i] == NULL) {
                PERFTEST_LOG_ERROR("Failed to import seg for simplex, loop: %d!\n", i);
                goto free_notify;
            }
        }
    }

    ctx->import_tseg = calloc(1, sizeof(urma_target_seg_t *) * ctx->jetty_num);
    if (ctx->import_tseg == NULL) {
        goto free_notify;
    }

    for (i = 0; i < (int)ctx->jetty_num; i++) {
        ctx->import_tseg[i] = urma_import_seg(ctx->urma_ctx, &ctx->remote_seg[i], &g_perftest_token, 0, flag);
        if (ctx->import_tseg[i] == NULL) {
            PERFTEST_LOG_ERROR("Failed to import seg, loop:%d!\n", i);
            goto unimp_simp_seg;
        }
    }

    return 0;
unimp_simp_seg:
    unimport_seg(ctx, i);
free_notify:
    if (cfg->enable_notify == true) {
        unimport_notify(ctx, ctx->jetty_num);
    }
free_credit:
    if (cfg->enable_credit == true) {
        unimport_credit(ctx, ctx->jetty_num);
    }
    return -1;
}

static int import_seg_for_duplex(perftest_context_t *ctx, perftest_config_t *cfg)
{
    int i;

    urma_import_seg_flag_t flag = {
        .bs.cacheable = URMA_NON_CACHEABLE,
        .bs.access = URMA_ACCESS_READ | URMA_ACCESS_WRITE | URMA_ACCESS_ATOMIC,
        .bs.mapping = URMA_SEG_NOMAP,
        .bs.reserved = 0,
    };

    if (cfg->enable_credit == true) {
        ctx->import_credit_seg = calloc(1, sizeof(urma_target_seg_t *) * ctx->jetty_num);
        if (ctx->import_credit_seg == NULL) {
            return -ENOMEM;
        }
        for (i = 0; i < (int)ctx->jetty_num; i++) {
            urma_seg_t *remote_credit_seg = (ctx->remote_credit_seg_duplex != NULL)
                                                ? ctx->remote_credit_seg_duplex[i]
                                                : &ctx->remote_credit_seg[i];
            ctx->import_credit_seg[i] = urma_import_seg(ctx->urma_ctx, remote_credit_seg,
                                                        &g_perftest_token, 0, flag);
            if (ctx->import_credit_seg[i] == NULL) {
                PERFTEST_LOG_ERROR("Failed to import seg, loop:%d!\n", i);
                goto free_credit;
            }
        }
    }

    if (cfg->enable_notify == true) {
        ctx->import_notify_seg = calloc(1, sizeof(urma_target_seg_t *) * ctx->jetty_num);
        if (ctx->import_notify_seg == NULL) {
            goto free_credit;
        }
        for (i = 0; i < (int)ctx->jetty_num; i++) {
            urma_seg_t *remote_notify_seg = (ctx->remote_notify_seg_duplex != NULL)
                                                ? ctx->remote_notify_seg_duplex[i]
                                                : &ctx->remote_notify_seg[i];
            ctx->import_notify_seg[i] = urma_import_seg(ctx->urma_ctx, remote_notify_seg,
                                                        &g_perftest_token, 0, flag);
            if (ctx->import_notify_seg[i] == NULL) {
                PERFTEST_LOG_ERROR("Failed to import seg for simplex, loop: %d!\n", i);
                goto free_notify;
            }
        }
    }

    ctx->import_tseg = calloc(1, sizeof(urma_target_seg_t *) * ctx->jetty_num);
    if (ctx->import_tseg == NULL) {
        goto free_notify;
    }

    for (i = 0; i < (int)ctx->jetty_num; i++) {
        urma_seg_t *remote_seg = (ctx->remote_seg_duplex != NULL)
                                     ? ctx->remote_seg_duplex[i]
                                     : &ctx->remote_seg[i];
        ctx->import_tseg[i] = urma_import_seg(ctx->urma_ctx, remote_seg, &g_perftest_token, 0, flag);
        if (ctx->import_tseg[i] == NULL) {
            PERFTEST_LOG_ERROR("Failed to import seg, loop:%d!\n", i);
            goto unimp_dup_seg;
        }
    }

    return 0;

unimp_dup_seg:
    unimport_seg(ctx, i);
free_notify:
    if (cfg->enable_notify == true) {
        unimport_notify(ctx, ctx->jetty_num);
    }
free_credit:
    if (cfg->enable_credit == true) {
        unimport_credit(ctx, ctx->jetty_num);
    }
    return -1;
}

typedef struct perftest_tp_pair_info {
    urma_get_tp_cfg_t get_tp_cfg;
    perftest_tp_info_t local;
    perftest_tp_info_t peer;
} perftest_tp_pair_info_t;

static void disconnect_jfr_default(perftest_context_t *ctx, const perftest_config_t *cfg)
{
    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        if (ctx->import_tjfr[i] == NULL) {
            continue;
        }
        if (cfg->trans_mode == URMA_TM_RM && ctx->urma_ctx->dev->type != URMA_TRANSPORT_UB) {
            (void)urma_unadvise_jfr(ctx->jfs[i], ctx->import_tjfr[i]);
        }
        (void)urma_unimport_jfr(ctx->import_tjfr[i]);
    }
}

static int connect_jfr_default(perftest_context_t *ctx, const perftest_config_t *cfg)
{
    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        urma_rjfr_t rjfr = {0};
        bondp_rjfr_t bondp_rjfr = {0};
        bool use_bondp_jfr = false;
        rjfr.jfr_id = ctx->remote_jetty_id[i];
        rjfr.trans_mode = cfg->trans_mode;
        if (cfg->use_ctp) {
            rjfr.tp_type = URMA_CTP;
        } else if (cfg->use_utp) {
            rjfr.tp_type = URMA_UTP;
        } else {
            rjfr.tp_type = URMA_RTP;
        }

        if (strncmp(ctx->urma_ctx->dev->name, "bonding", strlen("bonding")) == 0 &&
            cfg->trans_mode == URMA_TM_RM) {
            rjfr.flag.bs.has_drv_ext = 1;
            bondp_rjfr.base = rjfr;
            bondp_rjfr.jfs = ctx->jfs[i];
            use_bondp_jfr = true;
        }

        ctx->import_tjfr[i] = urma_import_jfr(ctx->urma_ctx, use_bondp_jfr ? &bondp_rjfr.base : &rjfr,
                                              &g_perftest_token);
        if (ctx->import_tjfr[i] == NULL) {
            PERFTEST_LOG_ERROR("Failed to import jfr, loop:%u!\n", i);
            goto disconnect_jfr;
        }

        if (cfg->trans_mode == URMA_TM_RM && ctx->urma_ctx->dev->type != URMA_TRANSPORT_UB) {
            urma_status_t ret = urma_advise_jfr(ctx->jfs[i], ctx->import_tjfr[i]);
            if (ret != URMA_SUCCESS && ret != URMA_EEXIST) {
                PERFTEST_LOG_ERROR("Failed to advise jfr, loop:%u!\n", i);
                (void)urma_unimport_jfr(ctx->import_tjfr[i]);
                ctx->import_tjfr[i] = NULL;
                goto disconnect_jfr;
            }
        }
    }
    return 0;

disconnect_jfr:
    disconnect_jfr_default(ctx, cfg);
    return -1;
}

static int connect_jfr_tp_aware(perftest_context_t *ctx, const perftest_config_t *cfg)
{
    if (ctx->urma_ctx->dev->type != URMA_TRANSPORT_UB) {
        PERFTEST_LOG_ERROR("TP aware connect only work on UB device!\n");
        return -1;
    }

    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        urma_import_jfr_ex_cfg_t active_cfg = {0};
        if (cfg->use_utp || cfg->use_ctp) {
            active_cfg.tp_handle = ctx->tp_info[i].tp_handle;
            active_cfg.tp_attr.tx_psn = (uint32_t)random();
        } else {
            active_cfg.tp_handle = ctx->local_tp_info[i].tp_handle;
            active_cfg.tp_attr.tx_psn = ctx->local_tp_info[i].psn;
            active_cfg.peer_tp_handle = ctx->remote_tp_info[i].tp_handle;
            active_cfg.tp_attr.rx_psn = ctx->remote_tp_info[i].psn;
        }

        urma_rjfr_t rjfr = {0};
        rjfr.jfr_id = ctx->remote_jetty_id[i];
        rjfr.trans_mode = cfg->trans_mode;
        if (cfg->use_ctp) {
            rjfr.tp_type = URMA_CTP;
        } else if (cfg->use_utp) {
            rjfr.tp_type = URMA_UTP;
        } else {
            rjfr.tp_type = URMA_RTP;
        }

        ctx->import_tjfr[i] = urma_import_jfr_ex(ctx->urma_ctx, &rjfr, &g_perftest_token, &active_cfg);
        if (ctx->import_tjfr[i] == NULL) {
            PERFTEST_LOG_ERROR("Failed to import jfr, loop:%u!\n", i);
            goto disconnect_jfr;
        }
    }

    for (uint32_t i = 0; i < cfg->pair_num; i++) {
        if (sync_time(cfg, i, "tp aware connect finished") != 0) {
            goto disconnect_jfr;
        }
    }
    return 0;

disconnect_jfr:
    disconnect_jfr_default(ctx, cfg);
    return -1;
}

static void disconnect_jfr(perftest_context_t *ctx, const perftest_config_t *cfg)
{
    if (ctx->import_tjfr == NULL) {
        return;
    }
    disconnect_jfr_default(ctx, cfg);
    free(ctx->import_tjfr);
    ctx->import_tjfr = NULL;
}

static int connect_jfr(perftest_context_t *ctx, const perftest_config_t *cfg)
{
    ctx->import_tjfr = calloc(ctx->jetty_num, sizeof(urma_target_jetty_t *));
    if (ctx->import_tjfr == NULL) {
        PERFTEST_LOG_ERROR("Failed to alloc tjfr!\n");
        return -1;
    }

    int ret;
    if (cfg->tp_aware) {
        ret = connect_jfr_tp_aware(ctx, cfg);
    } else {
        ret = connect_jfr_default(ctx, cfg);
    }
    if (ret != 0) {
        goto disconnect;
    }
    return 0;

disconnect:
    free(ctx->import_tjfr);
    ctx->import_tjfr = NULL;
    return -1;
}

static void disconnect_jetty_default(perftest_context_t *ctx, const perftest_config_t *cfg)
{
    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        if (ctx->import_tjetty[i] == NULL) {
            continue;
        }

        if (cfg->trans_mode == URMA_TM_RC) {
            (void)urma_unbind_jetty(ctx->jetty[i]);
        } else if (cfg->trans_mode == URMA_TM_RM && ctx->urma_ctx->dev->type != URMA_TRANSPORT_UB) {
            (void)urma_unadvise_jetty(ctx->jetty[i], ctx->import_tjetty[i]);
        }

        (void)urma_unimport_jetty(ctx->import_tjetty[i]);
    }
}

/* Return remote rjetty for jetty[i], or build a stack one from remote_jetty_id. */
static urma_rjetty_t *get_remote_rjetty(perftest_context_t *ctx, const perftest_config_t *cfg,
                                        uint32_t i, urma_rjetty_t *buf)
{
    if (ctx->remote_rjetty != NULL) {
        return ctx->remote_rjetty[i];
    }
    buf->jetty_id = ctx->remote_jetty_id[i];
    buf->trans_mode = cfg->trans_mode;
    buf->type = URMA_JETTY;
    buf->flag.bs.order_type = cfg->order_type;
    return buf;
}

static int connect_jetty_default(perftest_context_t *ctx, perftest_config_t *cfg)
{
    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        urma_rjetty_t rjetty_buf = {0};
        urma_rjetty_t *rjetty = get_remote_rjetty(ctx, cfg, i, &rjetty_buf);

        if (cfg->use_ctp) {
            rjetty->tp_type = URMA_CTP;
        } else if (cfg->use_utp) {
            rjetty->tp_type = URMA_UTP;
        } else {
            rjetty->tp_type = URMA_RTP;
        }
        if (rjetty->trans_mode == URMA_TM_RC &&
            (rjetty->flag.bs.order_type == URMA_OT)) {
            rjetty->flag.bs.share_tp = 1;
        }

        ctx->import_tjetty[i] = urma_import_jetty(ctx->urma_ctx, rjetty, &g_perftest_token);
        if (ctx->import_tjetty[i] == NULL) {
            PERFTEST_LOG_ERROR("Failed to import jetty: %u!\n", i);
            goto disconnect_jetty;
        }

        if (cfg->trans_mode == URMA_TM_RC) {
            urma_status_t ret = urma_bind_jetty(ctx->jetty[i], ctx->import_tjetty[i]);
            if (ret != URMA_SUCCESS && ret != URMA_EEXIST) {
                PERFTEST_LOG_ERROR("Failed to bind jetty: %u!\n", i);
                urma_unimport_jetty(ctx->import_tjetty[i]);
                ctx->import_tjetty[i] = NULL;
                goto disconnect_jetty;
            }
        } else if (cfg->trans_mode == URMA_TM_RM && ctx->urma_ctx->dev->type != URMA_TRANSPORT_UB) {
            urma_status_t ret = urma_advise_jetty(ctx->jetty[i], ctx->import_tjetty[i]);
            if (ret != URMA_SUCCESS && ret != URMA_EEXIST) {
                PERFTEST_LOG_ERROR("Failed to advise jetty: %u, trans_mode: %d.\n", i, (int)cfg->trans_mode);
                urma_unimport_jetty(ctx->import_tjetty[i]);
                ctx->import_tjetty[i] = NULL;
                goto disconnect_jetty;
            }
        }
        if (cfg->pair_flag) {
            sleep(1);
        }
    }
    return 0;

disconnect_jetty:
    disconnect_jetty_default(ctx, cfg);
    return -1;
}

static int connect_jetty_tp_aware(perftest_context_t *ctx, perftest_config_t *cfg)
{
    if (ctx->urma_ctx->dev->type != URMA_TRANSPORT_UB) {
        PERFTEST_LOG_ERROR("TP aware connect only work on UB device!\n");
        return -1;
    }

    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        urma_import_jfr_ex_cfg_t active_cfg = {0};
        if (cfg->use_utp || cfg->use_ctp) {
            active_cfg.tp_handle = ctx->tp_info[i].tp_handle;
            active_cfg.tp_attr.tx_psn = (uint32_t)random();
        } else {
            active_cfg.tp_handle = ctx->local_tp_info[i].tp_handle;
            active_cfg.tp_attr.tx_psn = ctx->local_tp_info[i].psn;
            active_cfg.peer_tp_handle = ctx->remote_tp_info[i].tp_handle;
            active_cfg.tp_attr.rx_psn = ctx->remote_tp_info[i].psn;
        }

        urma_rjetty_t rjetty_buf = {0};
        urma_rjetty_t *rjetty = get_remote_rjetty(ctx, cfg, i, &rjetty_buf);
        if (rjetty->trans_mode == URMA_TM_RC &&
            (rjetty->flag.bs.order_type == URMA_OT)) {
            rjetty->flag.bs.share_tp = 1;
        }
        if (cfg->use_ctp) {
            rjetty->tp_type = URMA_CTP;
        } else if (cfg->use_utp) {
            rjetty->tp_type = URMA_UTP;
        } else {
            rjetty->tp_type = URMA_RTP;
        }

        ctx->import_tjetty[i] = urma_import_jetty_ex(ctx->urma_ctx, rjetty, &g_perftest_token, &active_cfg);
        if (ctx->import_tjetty[i] == NULL) {
            PERFTEST_LOG_ERROR("Failed to import jetty: %u!\n", i);
            goto disconnect_jetty;
        }

        if (cfg->trans_mode == URMA_TM_RC) {
            urma_status_t ret = urma_bind_jetty_ex(ctx->jetty[i], ctx->import_tjetty[i], &active_cfg);
            if (ret != URMA_SUCCESS && ret != URMA_EEXIST) {
                PERFTEST_LOG_ERROR("Failed to bind jetty: %u!\n", i);
                urma_unimport_jetty(ctx->import_tjetty[i]);
                ctx->import_tjetty[i] = NULL;
                goto disconnect_jetty;
            }
        }
    }

    for (uint32_t i = 0; i < cfg->pair_num; i++) {
        if (sync_time(cfg, i, "tp aware connect finished") != 0) {
            goto disconnect_jetty;
        }
    }

    return 0;

disconnect_jetty:
    disconnect_jetty_default(ctx, cfg);
    return -1;
}

static int wait_jetty_async(perftest_context_t *ctx, urma_notifier_t *notifier, uint32_t expected)
{
    if (expected == 0) {
        return 0;
    }

    urma_notify_t *notify = calloc(expected, sizeof(urma_notify_t));
    if (notify == NULL) {
        return -1;
    }

    uint32_t current = 0;
    while (current < expected) {
        int ret = urma_wait_notify(notifier, expected - current, notify + current, 0);
        if (ret < 0) {
            PERFTEST_LOG_ERROR("Failed to wait notify, exit!\n");
        } else {
            current += (uint32_t)ret;
        }
    }
    urma_ack_notify(notifier->urma_ctx, expected, notify);

    int ret = 0;
    for (uint32_t i = 0; i < expected; i++) {
        if (notify[i].status != 0) {
            ret = -1;
            if (notify[i].type == URMA_IMPORT_JETTY_NOTIFY) {
                ctx->import_tjetty[notify[i].user_ctx] = NULL;
            }
        }
    }
    free(notify);
    return ret;
}

static void disconnect_jetty_async(perftest_context_t *ctx, const perftest_config_t *cfg)
{
    // Hope async ops finished
    const int async_duration = 3;

    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        if (cfg->trans_mode == URMA_TM_RC) {
            (void)urma_unbind_jetty_async(ctx->jetty[i]);
        } else if (cfg->trans_mode == URMA_TM_RM && ctx->urma_ctx->dev->type != URMA_TRANSPORT_UB) {
            (void)urma_unadvise_jetty(ctx->jetty[i], ctx->import_tjetty[i]);
        }
    }
    sleep(async_duration);

    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        (void)urma_unimport_jetty_async(ctx->import_tjetty[i]);
    }
    sleep(async_duration);
}

static int connect_jetty_async(perftest_context_t *ctx, perftest_config_t *cfg)
{
    urma_notifier_t *notifier = urma_create_notifier(ctx->urma_ctx);
    if (notifier == NULL) {
        return -1;
    }

    uint32_t expected;
    int waited;

    // Import jetty
    expected = 0;
    waited = 0;
    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        urma_rjetty_t rjetty_buf = {0};
        urma_rjetty_t *rjetty = get_remote_rjetty(ctx, cfg, i, &rjetty_buf);
        if (rjetty->trans_mode == URMA_TM_RC &&
            (rjetty->flag.bs.order_type == URMA_OT)) {
            rjetty->flag.bs.share_tp = 1;
        }

        ctx->import_tjetty[i] = urma_import_jetty_async(notifier, rjetty, &g_perftest_token, i, -1);
        if (ctx->import_tjetty[i] == NULL) {
            PERFTEST_LOG_ERROR("Failed to import jetty: %u!\n", i);
            break;
        }
        expected += 1;
    }

    // Import jetty wait
    waited = wait_jetty_async(ctx, notifier, expected);
    if (expected < ctx->jetty_num || waited < 0) {
        goto disconnect_jetty;
    }

    // Bind jetty
    expected = 0;
    waited = 0;
    for (uint32_t i = 0; i < ctx->jetty_num; i++) {
        if (cfg->trans_mode == URMA_TM_RC) {
            int ret = urma_bind_jetty_async(notifier, ctx->jetty[i], ctx->import_tjetty[i], i, 0);
            if (ret != URMA_SUCCESS && ret != URMA_EEXIST) {
                PERFTEST_LOG_ERROR("Failed to bind jetty: %u!\n", i);
                break;
            }
        } else if (cfg->trans_mode == URMA_TM_RM && ctx->urma_ctx->dev->type != URMA_TRANSPORT_UB) {
            int ret = urma_advise_jetty(ctx->jetty[i], ctx->import_tjetty[i]);
            if (ret != URMA_SUCCESS && ret != URMA_EEXIST) {
                PERFTEST_LOG_ERROR("Failed to advise jetty: %u, trans_mode: %d.\n", i, (int)cfg->trans_mode);
                break;
            }
        }
        expected += 1;
    }

    // Bind jetty wait
    if (cfg->trans_mode == URMA_TM_RC) {
        waited = wait_jetty_async(ctx, notifier, expected);
    }
    if (expected < ctx->jetty_num || waited < 0) {
        goto disconnect_jetty;
    }

    urma_delete_notifier(notifier);
    return 0;

disconnect_jetty:
    disconnect_jetty_async(ctx, cfg);
    urma_delete_notifier(notifier);
    return -1;
}

static void disconnect_jetty(perftest_context_t *ctx, const perftest_config_t *cfg)
{
    if (ctx->import_tjetty == NULL) {
        return;
    }
    if (cfg->enable_async_import) {
        disconnect_jetty_async(ctx, cfg);
    } else {
        disconnect_jetty_default(ctx, cfg);
    }
    free(ctx->import_tjetty);
    ctx->import_tjetty = NULL;
}

static int connect_jetty(perftest_context_t *ctx, perftest_config_t *cfg)
{
    ctx->import_tjetty = calloc(ctx->jetty_num, sizeof(urma_target_jetty_t *));
    if (ctx->import_tjetty == NULL) {
        return -1;
    }

    int ret;
    if (cfg->enable_async_import) {
        ret = connect_jetty_async(ctx, cfg);
    } else if (cfg->tp_aware) {
        ret = connect_jetty_tp_aware(ctx, cfg);
    } else {
        ret = connect_jetty_default(ctx, cfg);
    }
    if (ret != 0) {
        goto disconnect;
    }
    return 0;

disconnect:
    free(ctx->import_tjetty);
    ctx->import_tjetty = NULL;
    return -1;
}

static int modify_user_tp(perftest_context_t *ctx, perftest_config_t *cfg);

int recreate_jetty(perftest_context_t *ctx, perftest_config_t *cfg)
{
    bool is_bonding_duplex = (cfg->jetty_mode == PERFTEST_JETTY_DUPLEX) &&
                             perftest_is_bonding_dev(ctx->urma_ctx->dev->name);

    if (cfg->jetty_mode == PERFTEST_JETTY_SIMPLEX) {
        disconnect_jfr(ctx, cfg);
    } else {
        disconnect_jetty(ctx, cfg);
    }
    free_remote_tp_info(ctx);
    free_tp_info(ctx);
    if (ctx->remote_rjetty != NULL) {
        free_remote_rjetty(ctx, cfg);
    } else {
        free_remote_jetty(ctx);
    }

    for (uint32_t i = 0; i < cfg->pair_num; i++) {
        if (sync_time(cfg, i, "recreate_jetty_disconnect") != 0) {
            return -1;
        }
    }

    if (cfg->jetty_mode == PERFTEST_JETTY_SIMPLEX) {
        destroy_simplex_jettys(ctx, cfg);
        if (create_simplex_jettys(ctx, cfg) != 0) {
            return -1;
        }
    } else {
        destroy_duplex_jettys(ctx, cfg);
        if (create_duplex_jettys(ctx, cfg) != 0) {
            return -1;
        }
    }

    if (is_bonding_duplex) {
        if (exchange_rjetty(ctx, cfg) != 0) {
            PERFTEST_LOG_ERROR("Failed to exchange rjetty!\n");
            goto free_jetty_info;
        }
    } else {
        if (exchange_jetty_id(ctx, cfg) != 0) {
            PERFTEST_LOG_ERROR("Failed to exchange jetty id!\n");
            goto free_jetty_info;
        }
    }
    if (create_tp_info(ctx, cfg) != 0) {
        PERFTEST_LOG_ERROR("Failed to create tp info!\n");
        goto free_jetty_info;
    }
    if (exchange_tp_info(ctx, cfg) != 0) {
        PERFTEST_LOG_ERROR("Failed to exchange tp info!\n");
        goto free_tp;
    }
    if (cfg->jetty_mode == PERFTEST_JETTY_SIMPLEX) {
        if (connect_jfr(ctx, cfg) != 0) {
            goto free_remote_tp;
        }
    } else {
        if (connect_jetty(ctx, cfg) != 0) {
            goto free_remote_tp;
        }
        if (cfg->enable_user_tp && modify_user_tp(ctx, cfg)) {
            goto disconnect_jettys;
        }
    }

    if (sync_time(cfg, 0, "recreate_jetty_connect") != 0) {
        goto disconnect_jettys;
    }

    if (cfg->use_jfce == true) {
        if (rearm_jfc(ctx, cfg) != 0) {
            goto disconnect_jettys;
        }
    }
    return 0;

disconnect_jettys:
    if (cfg->jetty_mode == PERFTEST_JETTY_SIMPLEX) {
        disconnect_jfr(ctx, cfg);
    } else {
        disconnect_jetty(ctx, cfg);
    }
free_remote_tp:
    free_remote_tp_info(ctx);
free_tp:
    free_tp_info(ctx);
free_jetty_info:
    if (ctx->remote_rjetty != NULL) {
        free_remote_rjetty(ctx, cfg);
    } else {
        free_remote_jetty(ctx);
    }
    return -1;
}

static int create_run_ctx(perftest_context_t *ctx, perftest_config_t *cfg)
{
    uint64_t cycles_num;

    if (cfg->time_type.bs.duration == 1) {
        ctx->run_ctx.duration = cfg->duration;
        ctx->run_ctx.state = WARMUP_STATE;
    }
    ctx->run_ctx.rid = 0;

    cycles_num = cfg->no_peak == true ? 1 : cfg->iters * cfg->jettys;
    ctx->run_ctx.tposted = calloc(1, sizeof(uint64_t) * cycles_num);
    if (ctx->run_ctx.tposted == NULL) {
        return -1;
    }

    ctx->run_ctx.tcompleted = calloc(1, sizeof(uint64_t) * cycles_num);
    if (ctx->run_ctx.tcompleted == NULL) {
        goto free_tposted;
    }

    ctx->run_ctx.scnt = calloc(1, sizeof(uint64_t) * cfg->jettys);
    if (ctx->run_ctx.scnt == NULL) {
        goto free_tcompleted;
    }

    ctx->run_ctx.ccnt = calloc(1, sizeof(uint64_t) * cfg->jettys);
    if (ctx->run_ctx.ccnt == NULL) {
        goto free_scnt;
    }
    return 0;
free_scnt:
    free(ctx->run_ctx.scnt);
free_tcompleted:
    free(ctx->run_ctx.tcompleted);
free_tposted:
    free(ctx->run_ctx.tposted);
    return -1;
}

static inline void destroy_run_ctx(perftest_context_t *ctx)
{
    stop_duration_timer();

    free(ctx->run_ctx.ccnt);
    free(ctx->run_ctx.scnt);
    free(ctx->run_ctx.tcompleted);
    free(ctx->run_ctx.tposted);

    ctx->run_ctx.ccnt = NULL;
    ctx->run_ctx.scnt = NULL;
    ctx->run_ctx.tcompleted = NULL;
    ctx->run_ctx.tposted = NULL;

    ctx->run_ctx.duration = 0;
    ctx->run_ctx.state = WARMUP_STATE;
    ctx->run_ctx.rid = 0;
}

static void destroy_credit_ctx(perftest_context_t *ctx, perftest_config_t *cfg)
{
    uint32_t i = 0;

    for (i = 0; i < cfg->jettys; i++) {
        if (ctx->credit_seg[i] != NULL) {
            (void)urma_unregister_seg(ctx->credit_seg[i]);
        }
    }

    free(ctx->credit_seg);
    ctx->credit_seg = NULL;

    if (ctx->urma_ctx->dev->type == URMA_TRANSPORT_UB) {
        for (i = 0; i < cfg->jettys; i++) {
            if (ctx->credit_token_id[i] != NULL) {
                urma_free_token_id(ctx->credit_token_id[i]);
            }
        }
    }
    free(ctx->credit_token_id);
    for (i = 0; i < cfg->jettys; i++) {
        if (ctx->ctrl_buf[i] != NULL) {
            free(ctx->ctrl_buf[i]);
        }
    }
    free(ctx->ctrl_buf);
}

static int create_credit_ctx(perftest_context_t *ctx, perftest_config_t *cfg)
{
    int buf_size = 2 * sizeof(uint64_t);
    uint32_t i, j = 0;

    ctx->ctrl_buf = (uint64_t **)calloc(1, sizeof(uint64_t *) * cfg->jettys);
    if (ctx->ctrl_buf == NULL) {
        return -1;
    }
    for (i = 0; i < cfg->jettys; i++) {
        ctx->ctrl_buf[i] = (uint64_t *)memalign(ctx->page_size, buf_size);
        if (ctx->ctrl_buf[i] == NULL) {
            goto free_buf;
        }
    }

    urma_reg_seg_flag_t flag = {
        .bs.token_policy = cfg->token_policy,
        .bs.cacheable = URMA_NON_CACHEABLE,
        .bs.access = PERFTEST_DEF_ACCESS,
        .bs.token_id_valid = URMA_TOKEN_ID_VALID,
        .bs.reserved = 0,
    };
    urma_seg_cfg_t seg_cfg = {
        .va = 0,
        .len = buf_size,
        .token_value = g_perftest_token,
        .flag = flag,
        .user_ctx = (uintptr_t)NULL,
        .iova = 0,
    };

    if (ctx->urma_ctx->dev->type == URMA_TRANSPORT_UB) {
        ctx->credit_token_id = calloc(1, sizeof(urma_token_id_t *) * cfg->jettys);
        if (ctx->credit_token_id == NULL) {
            goto free_buf;
        }

        for (i = 0; i < cfg->jettys; i++) {
            ctx->credit_token_id[i] = urma_alloc_token_id(ctx->urma_ctx);
            if (ctx->credit_token_id[i] == NULL) {
                goto free_token_id;
            }
        }
    }

    ctx->credit_seg = calloc(1, sizeof(urma_target_seg_t *) * cfg->jettys);
    if (ctx->credit_seg == NULL) {
        goto free_token_id;
    }

    for (i = 0; i < cfg->jettys; i++) {
        seg_cfg.va = (uintptr_t)ctx->ctrl_buf[i];
        if (ctx->urma_ctx->dev->type == URMA_TRANSPORT_UB) {
            seg_cfg.token_id = ctx->credit_token_id[i];
        }
        ctx->credit_seg[i] = urma_register_seg(ctx->urma_ctx, &seg_cfg);
        if (ctx->credit_seg[i] == NULL) {
            goto free_credit_seg;
        }
    }
    return 0;

free_credit_seg:
    for (j = 0; j < i; j++) {
        if (ctx->credit_seg[j] != NULL) {
            (void)urma_unregister_seg(ctx->credit_seg[j]);
        }
    }
    free(ctx->credit_seg);
    i = cfg->jettys;
free_token_id:
    if (ctx->urma_ctx->dev->type == URMA_TRANSPORT_UB) {
        for (j = 0; j < i; j++) {
            if (ctx->credit_token_id[j] != NULL) {
                urma_free_token_id(ctx->credit_token_id[j]);
            }
        }
    }
    free(ctx->credit_token_id);
    i = cfg->jettys;
free_buf:
    for (j = 0; j < i; j++) {
        if (ctx->ctrl_buf[j] != NULL) {
            free(ctx->ctrl_buf[j]);
        }
    }
    free(ctx->ctrl_buf);
    return -1;
}

static void destroy_notify_ctx(perftest_context_t *ctx, perftest_config_t *cfg)
{
    (void)urma_unregister_seg(ctx->notify_seg);
    urma_free_token_id(ctx->notify_token_id);
    free(ctx->notify_buf);
    ctx->notify_buf = NULL;
}

static int create_notify_ctx(perftest_context_t *ctx, perftest_config_t *cfg)
{
    ctx->notify_buf = (uint64_t *)memalign(ctx->page_size, sizeof(uint64_t) * cfg->jettys);
    if (ctx->notify_buf == NULL) {
        return -1;
    }

    urma_reg_seg_flag_t flag = {
        .bs.token_policy = cfg->token_policy,
        .bs.cacheable = URMA_NON_CACHEABLE,
        .bs.access = PERFTEST_DEF_ACCESS,
        .bs.token_id_valid = URMA_TOKEN_ID_VALID,
        .bs.reserved = 0};
    urma_seg_cfg_t seg_cfg = {
        .va = (uintptr_t)ctx->notify_buf,
        .len = sizeof(uint64_t) * cfg->jettys,
        .token_value = g_perftest_token,
        .flag = flag,
        .user_ctx = (uintptr_t)NULL,
        .iova = 0};

    ctx->notify_token_id = urma_alloc_token_id(ctx->urma_ctx);
    if (ctx->notify_token_id == NULL) {
        goto free_buf;
    }
    seg_cfg.token_id = ctx->notify_token_id;

    ctx->notify_seg = urma_register_seg(ctx->urma_ctx, &seg_cfg);
    if (ctx->notify_seg == NULL) {
        goto free_token_id;
    }
    return 0;
free_token_id:
    urma_free_token_id(ctx->notify_token_id);
free_buf:
    free(ctx->notify_buf);
    return -1;
}

static int create_simplex_ctx(perftest_context_t *ctx, perftest_config_t *cfg)
{
    (void)memset(ctx, 0, sizeof(perftest_context_t));
    if (init_device(ctx, cfg) != 0) {
        return -1;
    }

    if (create_simplex_jettys(ctx, cfg) != 0) {
        goto uninit_dev;
    }

    if (register_mem(ctx, cfg) != 0) {
        goto delete_jettys;
    }

    if (cfg->enable_credit == true && create_credit_ctx(ctx, cfg) != 0) {
        goto unregister_mem;
    }

    if (cfg->enable_notify == true && create_notify_ctx(ctx, cfg) != 0) {
        goto delete_credit_ctx;
    }

    if (exchange_connection_info(ctx, cfg) != 0) {
        goto delete_notify_ctx;
    }

    if (import_seg_for_simplex(ctx, cfg) != 0) {
        goto destroy_remote_info;
    }

    if (connect_jfr(ctx, cfg) != 0) {
        goto unimport_seg;
    }

    if (create_run_ctx(ctx, cfg) != 0) {
        goto disconnect_jfr;
    }
    return 0;

disconnect_jfr:
    disconnect_jfr(ctx, cfg);
unimport_seg:
    unimport_seg(ctx, (int)ctx->jetty_num);
destroy_remote_info:
    destroy_connection_info(ctx, cfg);
delete_notify_ctx:
    if (cfg->enable_notify == true) {
        destroy_notify_ctx(ctx, cfg);
    }
delete_credit_ctx:
    if (cfg->enable_credit == true) {
        destroy_credit_ctx(ctx, cfg);
    }
unregister_mem:
    unregister_mem(ctx, cfg);
delete_jettys:
    destroy_simplex_jettys(ctx, cfg);
uninit_dev:
    uninit_device(ctx);
    return -1;
}

int find_net_addr_by_eid(urma_net_addr_info_t *net_addr_list, uint32_t net_addr_cnt,
                         urma_eid_t eid, urma_net_addr_info_t *addr_info)
{
    PERFTEST_LOG_VVERBOSE("eid: " EID_FMT ".\n", EID_ARGS(eid));
    for (uint32_t i = 0; i < net_addr_cnt; i++) {
        PERFTEST_LOG_VVERBOSE("netaddr: fam:%hu, ipv4:0x%x\n",
                              net_addr_list[i].netaddr.sin_family, net_addr_list[i].netaddr.in4.s_addr);
        if ((net_addr_list[i].netaddr.sin_family == AF_INET &&
             net_addr_list[i].netaddr.in4.s_addr == eid.in4.addr) ||
            (net_addr_list[i].netaddr.sin_family == AF_INET6 &&
             memcmp(net_addr_list[i].netaddr.in6.__in6_u.__u6_addr8, eid.raw, sizeof(eid.in6)) == 0)) {
            *addr_info = net_addr_list[i];
            return 0;
        }
    }
    PERFTEST_LOG_ERROR("Failed to find net_addr for eid " EID_FMT ", net_addr_cnt: %u.\n",
                       EID_ARGS(eid), net_addr_cnt);
    return -1;
}

static int fill_user_tp_info(perftest_context_t *ctx, perftest_config_t *cfg)
{
    urma_device_feature_t feature = ctx->dev_attr.dev_cap.feature;
    ctx->user_tp = calloc(1, sizeof(user_tp_ctx_t) * cfg->jettys);
    if (ctx->user_tp == NULL) {
        return -1;
    }
    ctx->remote_user_tp = calloc(1, sizeof(user_tp_ctx_t) * cfg->jettys);
    if (ctx->remote_user_tp == NULL) {
        goto free_user_tp;
    }

    ctx->user_tp->net_addr_list = urma_get_net_addr_list(ctx->urma_ctx, &ctx->user_tp->net_addr_cnt);
    if (ctx->user_tp->net_addr_list == NULL || ctx->user_tp->net_addr_cnt == 0) {
        PERFTEST_LOG_ERROR("Failed to get net_addr.\n");
        goto free_remote_user_tp;
    }

    urma_net_addr_info_t net_addr = {0};
    (void)find_net_addr_by_eid(ctx->user_tp->net_addr_list, ctx->user_tp->net_addr_cnt, ctx->eid, &net_addr);

    for (uint32_t i = 0; i < cfg->jettys; i++) {
        ctx->user_tp[i].cfg.flag.value = 0;
        ctx->user_tp[i].cfg.flag.bs.dca_enable = feature.bs.dca;
        ctx->user_tp[i].cfg.trans_mode = cfg->trans_mode;
        ctx->user_tp[i].cfg.retry_num = cfg->retry_num;
        ctx->user_tp[i].cfg.retry_factor = PERFTEST_DEF_RETRY_FACTOR;
        ctx->user_tp[i].cfg.ack_timeout = cfg->ack_timeout;
        ctx->user_tp[i].cfg.dscp = PERFTEST_DEF_DSCP;
        ctx->user_tp[i].cfg.oor_cnt = ctx->dev_attr.dev_cap.max_oor_cnt;

        ctx->user_tp[i].attr.flag.value = 0;
        ctx->user_tp[i].attr.flag.bs.oor_en = ((cfg->oor_en == true && feature.bs.oor == 1) ? 1 : 0);
        ctx->user_tp[i].attr.flag.bs.cc_en = (cfg->cc_en == true ? 1 : 0);
        ctx->user_tp[i].attr.flag.bs.spray_en = ((cfg->spray_en == true && feature.bs.spray_en == 1) ? 1 : 0);
        ctx->user_tp[i].attr.flag.bs.cc_alg = cfg->cc_alg;
        int peer_tpn = urma_get_tpn(ctx->jetty[i]);
        if (peer_tpn < 0) {
            PERFTEST_LOG_ERROR("Failed to get tpn: %u.\n", i);
            goto free_net_addr_list;
        }
        ctx->user_tp[i].attr.peer_tpn = (uint32_t)peer_tpn;
        ctx->user_tp[i].attr.state = URMA_TP_STATE_ACTIVE;
        ctx->user_tp[i].attr.tx_psn = PERFTEST_DEF_PSN;
        ctx->user_tp[i].attr.rx_psn = PERFTEST_DEF_PSN;
        ctx->user_tp[i].attr.mtu = ctx->dev_attr.port_attr[0].active_mtu;
        ctx->user_tp[i].attr.cc_pattern_idx = 0;
        ctx->user_tp[i].attr.oos_cnt = ctx->dev_attr.dev_cap.max_oor_cnt;
        ctx->user_tp[i].attr.local_net_addr_idx = net_addr.index;
        ctx->user_tp[i].attr.data_udp_start = rand();
        ctx->user_tp[i].attr.ack_udp_start = rand();
        ctx->user_tp[i].attr.udp_range = 0;
        ctx->user_tp[i].attr.hop_limit = PERFTEST_DEF_HOP_LIMIT;
        ctx->user_tp[i].attr.flow_label = net_addr.netaddr.sin_family == AF_INET ? 0 : (uint32_t)rand();
        ctx->user_tp[i].attr.port_id = 0;
        ctx->user_tp[i].attr.mn = ctx->dev_attr.dev_cap.mn;
        ctx->user_tp[i].attr.peer_trans_type = cfg->tp_type;
    }

    for (uint32_t i = 0; i < cfg->jettys; i++) {
        if (sync_data(cfg, i, sizeof(user_tp_ctx_t) * cfg->jettys, (char *)&ctx->user_tp[i],
                      (char *)&ctx->remote_user_tp[i]) != 0) {
            PERFTEST_LOG_ERROR("Failed to sync user tp info.\n");
            goto free_net_addr_list;
        }
        uint32_t net_addr_cnt = MIN(ctx->user_tp->net_addr_cnt, ctx->remote_user_tp[i].net_addr_cnt);
        if (net_addr_cnt == 0) {
            PERFTEST_LOG_ERROR("net_addr_cnt == 0, local:%u, remote:%u.\n",
                               ctx->user_tp[i].net_addr_cnt, ctx->remote_user_tp[i].net_addr_cnt);
            goto free_net_addr_list;
        }
        ctx->remote_user_tp[i].net_addr_list = calloc(1, sizeof(urma_net_addr_info_t) * net_addr_cnt);
        if (ctx->remote_user_tp[i].net_addr_list == NULL) {
            goto free_net_addr_list;
        }
        if (sync_data(cfg, i, sizeof(urma_net_addr_info_t) * net_addr_cnt,
                      (char *)ctx->user_tp[i].net_addr_list, (char *)ctx->remote_user_tp[i].net_addr_list) != 0) {
            PERFTEST_LOG_ERROR("Failed to sync user tp info.\n");
            goto free_remote_net_addr_list;
        }
    }
    return 0;

free_remote_net_addr_list:
    free(ctx->remote_user_tp->net_addr_list);
free_net_addr_list:
    urma_free_net_addr_list(ctx->user_tp->net_addr_list);
free_remote_user_tp:
    free(ctx->remote_user_tp);
    ctx->remote_user_tp = NULL;
free_user_tp:
    free(ctx->user_tp);
    ctx->user_tp = NULL;
    return -1;
}

static void destroy_user_tp_info(perftest_context_t *ctx)
{
    free(ctx->remote_user_tp->net_addr_list);
    urma_free_net_addr_list(ctx->user_tp->net_addr_list);
    free(ctx->remote_user_tp);
    ctx->remote_user_tp = NULL;
    free(ctx->user_tp);
    ctx->user_tp = NULL;
}

static void negotiated_cc_algorithm(perftest_context_t *ctx, perftest_config_t *cfg)
{
    uint32_t i;
    for (i = 0; i < cfg->jettys; i++) {
        ctx->user_tp[i].attr.local_net_addr_idx = 0;
    }
    return;
}

static int modify_user_tp(perftest_context_t *ctx, perftest_config_t *cfg)
{
    if (fill_user_tp_info(ctx, cfg) != 0) {
        return -1;
    }

    urma_tp_attr_mask_t mask = {0};
    mask.value = 0xffffffff;
    urma_net_addr_info_t net_addr = {0};
    urma_eid_t peer_eid = (ctx->remote_rjetty != NULL)
                              ? ctx->remote_rjetty[0]->jetty_id.eid
                              : ctx->remote_jetty_id[0].eid;
    (void)find_net_addr_by_eid(ctx->remote_user_tp->net_addr_list, ctx->remote_user_tp->net_addr_cnt,
                               peer_eid, &net_addr);

    for (uint32_t i = 0; i < cfg->jettys; i++) {
        uint32_t tpn = ctx->user_tp[i].attr.peer_tpn;
        ctx->user_tp[i].cfg.oor_cnt = MIN(ctx->remote_user_tp[i].cfg.oor_cnt, ctx->user_tp[i].cfg.oor_cnt);
        ctx->user_tp[i].attr.peer_tpn = ctx->remote_user_tp[i].attr.peer_tpn;
        ctx->user_tp[i].attr.mtu = MIN(ctx->remote_user_tp[i].attr.mtu, ctx->user_tp[i].attr.mtu);
        ctx->user_tp[i].attr.oos_cnt = MIN(ctx->remote_user_tp[i].attr.oos_cnt, ctx->user_tp[i].attr.oos_cnt);
        ctx->user_tp[i].attr.peer_net_addr = ctx->remote_user_tp[i].attr.peer_net_addr;
        ctx->user_tp[i].attr.mn = MIN(ctx->remote_user_tp[i].attr.mn, ctx->user_tp[i].attr.mn);
        ctx->user_tp[i].attr.peer_trans_type = ctx->remote_user_tp[i].attr.peer_trans_type;
        ctx->user_tp[i].attr.flag.bs.sr_en =
            ctx->remote_user_tp[i].attr.flag.bs.sr_en & ctx->user_tp[i].attr.flag.bs.sr_en;
        ctx->user_tp[i].attr.flag.bs.spray_en =
            ctx->remote_user_tp[i].attr.flag.bs.spray_en & ctx->user_tp[i].attr.flag.bs.spray_en;
        ctx->user_tp[i].attr.peer_net_addr = net_addr.netaddr;
        negotiated_cc_algorithm(ctx, cfg);

        if (urma_modify_tp(ctx->urma_ctx, tpn, &ctx->user_tp[i].cfg, &ctx->user_tp[i].attr, mask) != 0) {
            PERFTEST_LOG_ERROR("Failed to modify_tp: %u.\n", i);
            goto free_remote_user_tp;
        }
    }
    destroy_user_tp_info(ctx);
    return 0;

free_remote_user_tp:
    destroy_user_tp_info(ctx);
    return -1;
}

static int create_duplex_ctx(perftest_context_t *ctx, perftest_config_t *cfg)
{
    (void)memset(ctx, 0, sizeof(perftest_context_t));
    if (init_device(ctx, cfg) != 0) {
        return -1;
    }

    if (create_duplex_jettys(ctx, cfg) != 0) {
        goto uninit_dev;
    }

    if (register_mem(ctx, cfg) != 0) {
        goto delete_jettys;
    }

    if (cfg->enable_credit == true && create_credit_ctx(ctx, cfg) != 0) {
        goto unregister_mem;
    }

    if (cfg->enable_notify == true && create_notify_ctx(ctx, cfg) != 0) {
        goto delete_credit_ctx;
    }

    if (exchange_connection_info(ctx, cfg) != 0) {
        goto delete_notify_ctx;
    }

    if (import_seg_for_duplex(ctx, cfg) != 0) {
        goto delete_remote_info;
    }

    if (connect_jetty(ctx, cfg) != 0) {
        goto unimport_seg;
    }

    if (cfg->enable_user_tp && modify_user_tp(ctx, cfg)) {
        goto disconnect_jetty;
    }

    if (create_run_ctx(ctx, cfg) != 0) {
        goto destroy_user_tp;
    }

    return 0;

destroy_user_tp:
    if (cfg->enable_user_tp) {
        free(ctx->user_tp);
        free(ctx->remote_user_tp);
    }
disconnect_jetty:
    disconnect_jetty(ctx, cfg);
unimport_seg:
    unimport_seg(ctx, (int)ctx->jetty_num);
delete_remote_info:
    destroy_connection_info(ctx, cfg);
delete_notify_ctx:
    if (cfg->enable_notify == true) {
        destroy_notify_ctx(ctx, cfg);
    }
delete_credit_ctx:
    if (cfg->enable_credit == true) {
        destroy_credit_ctx(ctx, cfg);
    }
unregister_mem:
    unregister_mem(ctx, cfg);
delete_jettys:
    destroy_duplex_jettys(ctx, cfg);
uninit_dev:
    uninit_device(ctx);
    return -1;
}

int create_ctx(perftest_context_t *ctx, perftest_config_t *cfg)
{
    if (cfg->jetty_mode == PERFTEST_JETTY_SIMPLEX) {
        return create_simplex_ctx(ctx, cfg);
    }
    return create_duplex_ctx(ctx, cfg);
}

static void destroy_simplex_ctx(perftest_context_t *ctx, perftest_config_t *cfg)
{
    destroy_run_ctx(ctx);
    modify_jfs_to_error(ctx);
    modify_jfr_to_error(ctx, ctx->jetty_num);
    drain_inflight_wr(ctx, cfg);
    disconnect_jfr(ctx, cfg);
    unimport_seg(ctx, (int)ctx->jetty_num);
    if (cfg->enable_notify == true) {
        unimport_notify(ctx, ctx->jetty_num);
    }
    if (cfg->enable_credit == true) {
        unimport_credit(ctx, ctx->jetty_num);
    }
    destroy_connection_info(ctx, cfg);
    if (cfg->enable_notify == true) {
        destroy_notify_ctx(ctx, cfg);
    }
    if (cfg->enable_credit == true) {
        destroy_credit_ctx(ctx, cfg);
    }
    destroy_simplex_jettys(ctx, cfg);
    unregister_mem(ctx, cfg);
    ctx->jetty_num = 0;
    uninit_device(ctx);
    return;
}

static void destroy_duplex_ctx(perftest_context_t *ctx, perftest_config_t *cfg)
{
    destroy_run_ctx(ctx);
    if (cfg->enable_user_tp) {
        free(ctx->user_tp);
        free(ctx->remote_user_tp);
    }
    modify_jetty_to_error(ctx);
    if (cfg->share_jfr == true) {
        modify_jfr_to_error(ctx, cfg->jettys / cfg->jettys_pre_jfr);
    }
    drain_inflight_wr(ctx, cfg);
    disconnect_jetty(ctx, cfg);
    if (cfg->enable_notify == true) {
        unimport_notify(ctx, ctx->jetty_num);
    }
    if (cfg->enable_credit == true) {
        unimport_credit(ctx, ctx->jetty_num);
    }
    unimport_seg(ctx, (int)ctx->jetty_num);
    destroy_connection_info(ctx, cfg);
    if (cfg->enable_notify == true) {
        destroy_notify_ctx(ctx, cfg);
    }
    if (cfg->enable_credit == true) {
        destroy_credit_ctx(ctx, cfg);
    }
    destroy_duplex_jettys(ctx, cfg);
    unregister_mem(ctx, cfg);
    ctx->jetty_num = 0;
    uninit_device(ctx);
    return;
}

void destroy_ctx(perftest_context_t *ctx, perftest_config_t *cfg)
{
    if (cfg->jetty_mode == PERFTEST_JETTY_SIMPLEX) {
        destroy_simplex_ctx(ctx, cfg);
        return;
    }
    destroy_duplex_ctx(ctx, cfg);
}

static urma_status_t warm_up_post_send(perftest_context_t *ctx, uint32_t index, const perftest_config_t *cfg)
{
    urma_jfs_wr_t jfs_wr = ctx->run_ctx.jfs_wr[index * cfg->jfs_post_list];
    if (cfg->jetty_mode == PERFTEST_JETTY_SIMPLEX) {
        jfs_wr.tjetty = ctx->import_tjfr[index];
    } else {
        jfs_wr.tjetty = ctx->import_tjetty[index];
    }
    jfs_wr.flag.bs.complete_enable = 1;
    jfs_wr.next = NULL;

    urma_jfs_wr_t *bad_wr = NULL;
    if (cfg->jetty_mode == PERFTEST_JETTY_SIMPLEX) {
        return urma_post_jfs_wr(ctx->jfs[index], &jfs_wr, &bad_wr);
    }
    return urma_post_jetty_send_wr(ctx->jetty[index], &jfs_wr, &bad_wr);
}

int perform_warm_up(perftest_context_t *ctx, perftest_config_t *cfg)
{
    uint32_t warmupsession, warmindex;
    urma_cr_t cr;
    urma_status_t status;

    warmupsession = (cfg->jfs_post_list == 1) ? cfg->jfs_depth : cfg->jfs_post_list;
    urma_cr_t *cr_for_cleaning = (urma_cr_t *)calloc(1, sizeof(urma_cr_t) * cfg->jfs_depth);
    if (cr_for_cleaning == NULL) {
        return -1;
    }

    for (uint32_t i = 0; i < cfg->jettys; i++) {
        (void)urma_poll_jfc(ctx->jfc_s[i], (int)cfg->jfs_depth, cr_for_cleaning);
        for (warmindex = 0; warmindex < warmupsession; warmindex += cfg->jfs_post_list) {
            status = warm_up_post_send(ctx, i, cfg);
            if (status) {
                PERFTEST_LOG_ERROR("Failed to post send during warm up: index: %u, warmindex: %u, "
                                   "status: %d.\n",
                                   i, warmindex, (int)status);
                free(cr_for_cleaning);
                return -1;
            }
        }
        do {
            int poll_cnt = urma_poll_jfc(ctx->jfc_s[i], 1, &cr);
            if (poll_cnt > 0) {
                if (cr.status != URMA_CR_SUCCESS) {
                    PERFTEST_LOG_ERROR("Failed to poll jfc, status: %d.\n", (int)cr.status);
                    free(cr_for_cleaning);
                    return -1;
                }
                warmindex -= cfg->jfs_post_list;
            } else if (poll_cnt < 0) {
                free(cr_for_cleaning);
                return -1;
            }
        } while (warmindex);
    }
    free(cr_for_cleaning);
    return 0;
}
