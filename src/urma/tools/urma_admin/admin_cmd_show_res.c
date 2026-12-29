/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 * Description: eid sub-command source file for urma_admin
 * Author: Wang Hang
 * Create: 2025-12-31
 * Note:
 * History: 2025-12-31   create file
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "ub_util.h"

#include "admin_netlink.h"
#include "admin_parameters.h"

#include "admin_cmd.h"

static inline void admin_print_stats(const admin_stats_t *arg)
{
    (void)printf("tx_pkt              : %lu\n", arg->tx_pkt);
    (void)printf("rx_pkt              : %lu\n", arg->rx_pkt);
    (void)printf("tx_bytes            : %lu\n", arg->tx_bytes);
    (void)printf("rx_bytes            : %lu\n", arg->rx_bytes);
    (void)printf("tx_pkt_err          : %lu\n", arg->tx_pkt_err);
    (void)printf("rx_pkt_err          : %lu\n", arg->rx_pkt_err);
}

static int cmd_show_stats_cb(struct nl_msg *msg, void *arg)
{
    return admin_nl_get_binary(msg, UBCORE_ATTR_STATS, arg, sizeof(admin_stats_t));
}

static int admin_put_query_key(struct nl_msg *msg, const char *dev_name, uint32_t key, uint32_t type)
{
    int ret;

    if ((ret = admin_nl_put_string(msg, UBCORE_ATTR_DEV_NAME, dev_name)) != 0 ||
        (ret = admin_nl_put_u32(msg, UBCORE_ATTR_TOOL_QUERY_KEY, key)) != 0 ||
        (ret = admin_nl_put_u32(msg, UBCORE_ATTR_TOOL_QUERY_KEY_TYPE, type)) != 0) {
        return ret;
    }
    return 0;
}

static int admin_query_stats_prepare(struct nl_msg *msg, const void *data)
{
    const admin_config_t *cfg = data;
    return admin_put_query_key(msg, cfg->dev_name, cfg->key.key, cfg->key.type);
}

int admin_cmd_show_stats_legacy(admin_config_t *cfg)
{
    if (cfg->key.type < TOOL_STATS_KEY_VTP || cfg->key.type > TOOL_STATS_KEY_URMA_DEV) {
        (void)printf("Invalid type: %d.\n", (int)cfg->key.type);
        return -1;
    }
    if (cfg->key.type == TOOL_STATS_KEY_TPG || cfg->key.type == TOOL_STATS_KEY_JETTY_GROUP) {
        (void)printf("Type: %d currently not supported.\n", (int)cfg->key.type);
        return -1;
    }
    if (cfg->key.type >= TOOL_STATS_KEY_VTP && cfg->key.type <= TOOL_STATS_KEY_TPG) {
        (void)printf("urma_admin do not support query tp stats.\n");
        return -1;
    }

    admin_stats_t stats = {0};

    int ret = admin_nl_send_and_recv(UBCORE_GENL, URMA_CORE_CMD_QUERY_STATS, admin_query_stats_prepare, cfg,
                                     cmd_show_stats_cb, &stats);

    if (ret != 0) {
        printf("Failed to show_stats, ret: %d\n", ret);
        return ret;
    }

    admin_print_stats(&stats);
    return ret;
}

static const char *g_query_res_type[] = {
    [0] = NULL,
    [TOOL_RES_KEY_VTP] = "RES_VTP",
    [TOOL_RES_KEY_TP] = "RES_TP",
    [TOOL_RES_KEY_TPG] = "RES_TPG",
    [TOOL_RES_KEY_UTP] = "RES_UTP",
    [TOOL_RES_KEY_JFS] = "RES_JFS",
    [TOOL_RES_KEY_JFR] = "RES_JFR",
    [TOOL_RES_KEY_JETTY] = "RES_JETTY",
    [TOOL_RES_KEY_JETTY_GROUP] = "RES_JETTY_GRP",
    [TOOL_RES_KEY_JFC] = "RES_JFC",
    [TOOL_RES_KEY_RC] = "RES_RC",
    [TOOL_RES_KEY_SEG] = "RES_SEG",
    [TOOL_RES_KEY_DEV_TA] = "RES_DEV_TA",
    [TOOL_RES_KEY_DEV_TP] = "RES_DEV_TP",
};

static void admin_print_res_jfs(struct nlattr *head)
{
    int type = nla_type(head);
    if (type == UBCORE_RES_JFS_VAL) {
        tool_res_jfs_val_t *val = (tool_res_jfs_val_t *)nla_data(head);
        (void)printf("jfs_id              : %u\n", val->jfs_id);
        (void)printf("state               : %u [%s]\n", (uint32_t)val->state, urma_jetty_state_to_string(val->state));
        (void)printf("depth               : %u\n", val->depth);
        (void)printf("pri                 : %u\n", (uint32_t)val->pri);
        (void)printf("jfc_id              : %u\n", val->jfc_id);
    }
}

static void admin_print_res_jfr(struct nlattr *head)
{
    int type = nla_type(head);
    if (type == UBCORE_RES_JFR_VAL) {
        tool_res_jfr_val_t *val = (tool_res_jfr_val_t *)nla_data(head);
        (void)printf("jfr_id              : %u\n", val->jfr_id);
        (void)printf("state               : %u [%s]\n", (uint32_t)val->state, urma_jfr_state_to_string(val->state));
        (void)printf("depth               : %u\n", val->depth);
        (void)printf("jfc_id              : %u\n", val->jfc_id);
    }
}

static void admin_print_res_jetty(struct nlattr *head)
{
    int type = nla_type(head);
    if (type == UBCORE_RES_JETTY_VAL) {
        tool_res_jetty_val_t *val = (tool_res_jetty_val_t *)nla_data(head);
        (void)printf("jetty_id            : %u\n", val->jetty_id);
        (void)printf("send_jfc_id         : %u\n", val->send_jfc_id);
        (void)printf("recv_jfc_id         : %u\n", val->recv_jfc_id);
        (void)printf("jfr_id              : %u\n", val->jfr_id);
        (void)printf("jfs_depth           : %u\n", val->jfs_depth);
        (void)printf("state               : %u [%s]\n", (uint32_t)val->state, urma_jetty_state_to_string(val->state));
        (void)printf("pri                 : %u\n", (uint32_t)val->pri);
    }
}

static void admin_print_res_jetty_grp(struct nlattr *head, int len)
{
    struct nlattr *nla;
    int rem;

    nla_for_each_attr(nla, head, len, rem)
    {
        int type = nla_type(nla);
        if (type == UBCORE_RES_JTGRP_JETTY_CNT) {
            (void)printf("jetty_cnt           : %u\n", nla_get_u32(nla));
            (void)printf("jetty               : ");
        }

        if (type == UBCORE_RES_JTGRP_JETTY_VAL) {
            (void)printf("%u ", nla_get_u32(nla));
        }
    }
    (void)printf("\n");
}

static void admin_print_res_jfc(struct nlattr *head)
{
    int type = nla_type(head);
    if (type == UBCORE_RES_JFC_VAL) {
        tool_res_jfc_val_t *val = (tool_res_jfc_val_t *)nla_data(head);
        (void)printf("jfc_id              : %u\n", val->jfc_id);
        (void)printf("state               : %u [%s]\n", (uint32_t)val->state, urma_jfc_state_to_string(val->state));
        (void)printf("depth               : %u\n", val->depth);
    }
}

static void admin_print_res_rc(struct nlattr *head)
{
    int type = nla_type(head);
    if (type == UBCORE_RES_RC_VAL) {
        tool_res_rc_val_t *val = (tool_res_rc_val_t *)nla_data(head);
        (void)printf("type                : %u\n", val->type);
        (void)printf("rc_id               : %u\n", val->rc_id);
        (void)printf("depth               : %hu\n", val->depth);
        (void)printf("state               : %u\n", (uint32_t)val->state);
    }
}

static void admin_print_res_seg(struct nlattr *head, int len)
{
    struct nlattr *nla;
    int rem;
    uint32_t i = 0;

    nla_for_each_attr(nla, head, len, rem)
    {
        int type = nla_type(nla);
        if (type == UBCORE_RES_SEGVAL_SEG_CNT) {
            (void)printf("seg_cnt             : %u\n", nla_get_u32(nla));
            (void)printf("seg                 : \n");
        }

        if (type == UBCORE_RES_SEGVAL_SEG_VAL) {
            tool_seg_info_t val;
            memcpy(&val, nla_data(nla), sizeof(val));
            (void)printf("seg_list idx: %u\n", i);
            (void)printf("eid                 :" EID_FMT " \n", EID_ARGS(val.ubva.eid));
            (void)printf("va                  : %lu\n", val.ubva.va);
            (void)printf("len                 : %lu\n", val.len);
            (void)printf("token_id            : %u\n", val.token_id);
            (void)printf("\n");
            i++;
        }
    }
    (void)printf("\n");
}

static void admin_print_res_dev(struct nlattr *head, int len)
{
    int rem;
    struct nlattr *nla;

    nla_for_each_attr(nla, head, len, rem)
    {
        int type = nla_type(nla);
        switch (type) {
            case UBCORE_RES_DEV_SEG_CNT: {
                (void)printf("----------SEG----------\n");
                (void)printf("seg_cnt             :%u \n", nla_get_u32(nla));
                break;
            }
            case UBCORE_RES_DEV_JFS_CNT: {
                (void)printf("\n----------JFS----------\n");
                (void)printf("jfs_cnt             :%u \n", nla_get_u32(nla));
                break;
            }
            case UBCORE_RES_DEV_JFR_CNT: {
                (void)printf("\n----------JFR----------\n");
                (void)printf("jfr_cnt             :%u \n", nla_get_u32(nla));
                break;
            }
            case UBCORE_RES_DEV_JFC_CNT: {
                (void)printf("\n----------JFC----------\n");
                (void)printf("jfc_cnt             :%u \n", nla_get_u32(nla));
                break;
            }
            case UBCORE_RES_DEV_JETTY_CNT: {
                (void)printf("\n---------JETTY---------\n");
                (void)printf("jetty_cnt           :%u \n", nla_get_u32(nla));
                break;
            }
            case UBCORE_RES_DEV_JTGRP_CNT: {
                (void)printf("\n------JETTY_GROUP------\n");
                (void)printf("jetty_group_cnt     :%u \n", nla_get_u32(nla));
                break;
            }
            case UBCORE_RES_DEV_RC_CNT: {
                (void)printf("\n----------RC-----------\n");
                (void)printf("rc_cnt              :%u \n", nla_get_u32(nla));
                break;
            }
            case UBCORE_RES_DEV_VTP_CNT: {
                (void)printf("\n----------VTP----------\n");
                (void)printf("vtp_cnt             :%u \n", nla_get_u32(nla));
                break;
            }
            case UBCORE_RES_DEV_TP_CNT: {
                (void)printf("\n----------TP-----------\n");
                (void)printf("tp_cnt              :%u \n", nla_get_u32(nla));
                break;
            }
            case UBCORE_RES_DEV_TPG_CNT: {
                (void)printf("\n----------TPG----------\n");
                (void)printf("tpg_cnt             :%u \n", nla_get_u32(nla));
                break;
            }
            case UBCORE_RES_DEV_UTP_CNT: {
                (void)printf("\n----------UTP----------\n");
                (void)printf("utp_cnt             :%u \n", nla_get_u32(nla));
                break;
            }
            default:
                break;
        }
    }
    (void)printf("\n");
}

typedef struct admin_query_res_cb_arg {
    tool_res_key_type_t type;
    uint32_t idx;
    bool count_printed;
    bool header_printed;
    bool received;
} admin_query_res_cb_arg_t;

static void print_query_res(struct nlattr *attr_ptr, tool_res_key_type_t type, int len)
{
    (void)printf("**********%s**********\n", g_query_res_type[type]);
    switch (type) {
        case TOOL_RES_KEY_JETTY_GROUP:
            admin_print_res_jetty_grp(attr_ptr, len);
            break;
        case TOOL_RES_KEY_SEG:
            admin_print_res_seg(attr_ptr, len);
            break;
        case TOOL_RES_KEY_DEV_TA:
            admin_print_res_dev(attr_ptr, len);
            break;
        case TOOL_RES_KEY_JFS:
            admin_print_res_jfs(attr_ptr);
            break;
        case TOOL_RES_KEY_JFR:
            admin_print_res_jfr(attr_ptr);
            break;
        case TOOL_RES_KEY_JETTY:
            admin_print_res_jetty(attr_ptr);
            break;
        case TOOL_RES_KEY_JFC:
            admin_print_res_jfc(attr_ptr);
            break;
        case TOOL_RES_KEY_RC:
            admin_print_res_rc(attr_ptr);
            break;
        default:
            break;
    }
}

typedef struct admin_res_attrs {
    int count;
    int id;
    int detail;
    int detail_size;
} admin_res_attrs_t;

static const admin_res_attrs_t g_res_attrs[] = {
    [TOOL_RES_KEY_JFS] = {UBCORE_RES_DEV_JFS_CNT, UBCORE_RES_DEV_JFS_VAL,
                          UBCORE_RES_JFS_VAL, sizeof(tool_res_jfs_val_t)},
    [TOOL_RES_KEY_JFR] = {UBCORE_RES_DEV_JFR_CNT, UBCORE_RES_DEV_JFR_VAL,
                          UBCORE_RES_JFR_VAL, sizeof(tool_res_jfr_val_t)},
    [TOOL_RES_KEY_JETTY] = {UBCORE_RES_DEV_JETTY_CNT, UBCORE_RES_DEV_JETTY_VAL,
                          UBCORE_RES_JETTY_VAL, sizeof(tool_res_jetty_val_t)},
    [TOOL_RES_KEY_JFC] = {UBCORE_RES_DEV_JFC_CNT, UBCORE_RES_DEV_JFC_VAL,
                          UBCORE_RES_JFC_VAL, sizeof(tool_res_jfc_val_t)},
    [TOOL_RES_KEY_RC] = {UBCORE_RES_DEV_RC_CNT, UBCORE_RES_DEV_RC_VAL,
                          UBCORE_RES_RC_VAL, sizeof(tool_res_rc_val_t)},
};

static int admin_res_attr_size(tool_res_key_type_t type, bool list, int attr, bool *extensible)
{
    *extensible = false;
    if (type == TOOL_RES_KEY_SEG) {
        if (attr == UBCORE_RES_SEGVAL_SEG_VAL) {
            *extensible = true;
            return sizeof(tool_seg_info_t);
        }
        return attr == UBCORE_RES_SEGVAL_SEG_CNT ? sizeof(uint32_t) : 0;
    }
    if (type == TOOL_RES_KEY_JETTY_GROUP) {
        return attr == UBCORE_RES_JTGRP_JETTY_CNT || attr == UBCORE_RES_JTGRP_JETTY_VAL ? sizeof(uint32_t) : 0;
    }
    if (type == TOOL_RES_KEY_DEV_TA && !list) {
        switch (attr) {
            case UBCORE_RES_DEV_SEG_CNT:
            case UBCORE_RES_DEV_JFS_CNT:
            case UBCORE_RES_DEV_JFR_CNT:
            case UBCORE_RES_DEV_JFC_CNT:
            case UBCORE_RES_DEV_JETTY_CNT:
            case UBCORE_RES_DEV_JTGRP_CNT:
            case UBCORE_RES_DEV_RC_CNT:
            case UBCORE_RES_DEV_VTP_CNT:
            case UBCORE_RES_DEV_TP_CNT:
            case UBCORE_RES_DEV_TPG_CNT:
            case UBCORE_RES_DEV_UTP_CNT:
                return sizeof(uint32_t);
            default:
                return 0;
        }
    }
    if ((unsigned int)type >= ARRAY_SIZE(g_res_attrs) || g_res_attrs[type].detail_size == 0) {
        return 0;
    }
    const admin_res_attrs_t *attrs = &g_res_attrs[type];
    if (list) {
        return attr == attrs->count || attr == attrs->id ? sizeof(uint32_t) : 0;
    }
    *extensible = true;
    return attr == attrs->detail ? attrs->detail_size : 0;
}

/* Validate the whole record before printing. Skip unknown extensions, including leading ones. */
static int admin_res_get_attrs(struct nl_msg *msg, tool_res_key_type_t type, bool list, struct nlattr **first)
{
    struct nlattr *head;
    int len = admin_nl_get_attr_list(msg, &head);
    if (len <= 0) {
        return len;
    }

    struct nlattr *attr;
    int rem;
    int result = 0;
    nla_for_each_attr(attr, head, len, rem) {
        bool extensible;
        int size = admin_res_attr_size(type, list, nla_type(attr), &extensible);
        if (size == 0) {
            continue;
        }
        /* New kernels may append fields to resource structs, but IDs and counts are fixed-width. */
        if (extensible ? nla_len(attr) < size : nla_len(attr) != size) {
            return -EINVAL;
        }
        if (result == 0) {
            *first = attr;
            result = rem;
        }
    }
    return rem > 0 ? -EINVAL : result;
}

static int cb_handler(struct nl_msg *msg, void *arg)
{
    admin_query_res_cb_arg_t *cb_arg = arg;
    struct nlattr *attr_ptr;
    int len = admin_res_get_attrs(msg, cb_arg->type, false, &attr_ptr);
    if (len <= 0) {
        return len;
    }

    print_query_res(attr_ptr, cb_arg->type, len);
    cb_arg->received = true;
    return NL_OK;
}

static void admin_list_res_jfs(struct nlattr *head, int len)
{
    int rem;
    struct nlattr *nla;
    uint32_t i = 0;

    nla_for_each_attr(nla, head, len, rem)
    {
        int type = nla_type(nla);
        if (type == UBCORE_RES_DEV_JFS_CNT) {
            (void)printf("\n----------JFS----------\n");
            (void)printf("jfs_cnt             :%u \n", nla_get_u32(nla));
        }
        if (type == UBCORE_RES_DEV_JFS_VAL) {
            (void)printf("jfs_id[%u]          \t:%u\n", i, nla_get_u32(nla));
            i++;
        }
    }
}

static void admin_list_res_jfr(struct nlattr *head, int len)
{
    int rem;
    struct nlattr *nla;
    uint32_t i = 0;

    nla_for_each_attr(nla, head, len, rem)
    {
        int type = nla_type(nla);
        if (type == UBCORE_RES_DEV_JFR_CNT) {
            (void)printf("\n----------JFR----------\n");
            (void)printf("jfr_cnt             :%u \n", nla_get_u32(nla));
        }
        if (type == UBCORE_RES_DEV_JFR_VAL) {
            (void)printf("jfr_id[%u]          \t:%u\n", i, nla_get_u32(nla));
            i++;
        }
    }
}

static void admin_list_res_jetty(struct nlattr *head, int len)
{
    int rem;
    struct nlattr *nla;
    uint32_t i = 0;

    nla_for_each_attr(nla, head, len, rem)
    {
        int type = nla_type(nla);
        if (type == UBCORE_RES_DEV_JETTY_CNT) {
            (void)printf("\n---------JETTY---------\n");
            (void)printf("jetty_cnt             :%u \n", nla_get_u32(nla));
            i = 0;
        }
        if (type == UBCORE_RES_DEV_JETTY_VAL) {
            (void)printf("jetty_id[%u]          \t:%u\n", i, nla_get_u32(nla));
            i++;
        }
    }
}

static void admin_list_res_jetty_grp(struct nlattr *head, int len)
{
    struct nlattr *nla;
    int rem;
    uint32_t i = 0;

    nla_for_each_attr(nla, head, len, rem)
    {
        int type = nla_type(nla);
        if (type == UBCORE_RES_JTGRP_JETTY_CNT) {
            (void)printf("\n------JETTY_GROUP------\n");
            (void)printf("jetty_group_cnt     :%u \n", nla_get_u32(nla));
        }

        if (type == UBCORE_RES_JTGRP_JETTY_VAL) {
            (void)printf("jetty_group_id[%u]   \t:%u\n", i, nla_get_u32(nla));
            i++;
        }
    }
}

static void admin_list_res_jfc(struct nlattr *head, int len)
{
    int rem;
    struct nlattr *nla;
    uint32_t i = 0;

    nla_for_each_attr(nla, head, len, rem)
    {
        int type = nla_type(nla);
        if (type == UBCORE_RES_DEV_JFC_CNT) {
            (void)printf("\n----------JFC----------\n");
            (void)printf("jfc_cnt             :%u \n", nla_get_u32(nla));
        }
        if (type == UBCORE_RES_DEV_JFC_VAL) {
            (void)printf("jfc_id[%u]          \t:%u\n", i, nla_get_u32(nla));
            i++;
        }
    }
}

static void admin_list_res_rc(struct nlattr *head, int len)
{
    int rem;
    struct nlattr *nla;
    uint32_t i = 0;

    nla_for_each_attr(nla, head, len, rem)
    {
        int type = nla_type(nla);
        if (type == UBCORE_RES_DEV_RC_CNT) {
            (void)printf("\n----------RC-----------\n");
            (void)printf("rc_cnt              :%u \n", nla_get_u32(nla));
        }
        if (type == UBCORE_RES_DEV_RC_VAL) {
            (void)printf("rc_id[%u]           \t:%u\n", i, nla_get_u32(nla));
            i++;
        }
    }
}

static void admin_list_res_seg(struct nlattr *head, int len)
{
    int rem;
    uint32_t i = 0;
    struct nlattr *nla;

    nla_for_each_attr(nla, head, len, rem)
    {
        int type = nla_type(nla);
        if (type == UBCORE_RES_SEGVAL_SEG_CNT) {
            (void)printf("seg_cnt             : %u\n", nla_get_u32(nla));
        }

        if (type == UBCORE_RES_SEGVAL_SEG_VAL) {
            tool_seg_info_t val;
            memcpy(&val, nla_data(nla), sizeof(val));
            (void)printf("seg_list idx: %u\n", i);
            (void)printf("eid                 :" EID_FMT " \n", EID_ARGS(val.ubva.eid));
            (void)printf("va                  : %lu\n", val.ubva.va);
            (void)printf("len                 : %lu\n", val.len);
            (void)printf("token_id            : %u\n", val.token_id);
            (void)printf("\n");
            i++;
        }
    }
}

static void print_list_res(struct nlattr *attr_ptr, tool_res_key_type_t type, int len)
{
    (void)printf("**********%s**********\n", g_query_res_type[type]);
    switch (type) {
        case TOOL_RES_KEY_JETTY_GROUP:
            admin_list_res_jetty_grp(attr_ptr, len);
            break;
        case TOOL_RES_KEY_SEG:
            admin_list_res_seg(attr_ptr, len);
            break;
        case TOOL_RES_KEY_JFS:
            admin_list_res_jfs(attr_ptr, len);
            break;
        case TOOL_RES_KEY_JFR:
            admin_list_res_jfr(attr_ptr, len);
            break;
        case TOOL_RES_KEY_JETTY:
            admin_list_res_jetty(attr_ptr, len);
            break;
        case TOOL_RES_KEY_JFC:
            admin_list_res_jfc(attr_ptr, len);
            break;
        case TOOL_RES_KEY_RC:
            admin_list_res_rc(attr_ptr, len);
            break;
        default:
            break;
    }
}

static int cb_handler_list(struct nl_msg *msg, void *arg)
{
    admin_query_res_cb_arg_t *cb_arg = arg;
    struct nlattr *attr_ptr;
    int len = admin_res_get_attrs(msg, cb_arg->type, true, &attr_ptr);
    if (len <= 0) {
        return len;
    }

    print_list_res(attr_ptr, cb_arg->type, len);
    cb_arg->received = true;
    return NL_OK;
}

static void admin_h2d_list_res_cnt(tool_res_key_type_t type, uint32_t cnt)
{
    switch (type) {
        case TOOL_RES_KEY_JFC:
            (void)printf("\n----------JFC----------\n");
            (void)printf("jfc_cnt             :%u \n", cnt);
            break;
        case TOOL_RES_KEY_JFS:
            (void)printf("\n----------JFS----------\n");
            (void)printf("jfs_cnt             :%u \n", cnt);
            break;
        case TOOL_RES_KEY_JFR:
            (void)printf("\n----------JFR----------\n");
            (void)printf("jfr_cnt             :%u \n", cnt);
            break;
        case TOOL_RES_KEY_JETTY:
            (void)printf("\n---------JETTY---------\n");
            (void)printf("jetty_cnt             :%u \n", cnt);
            break;
        case TOOL_RES_KEY_RC:
            (void)printf("\n----------RC-----------\n");
            (void)printf("rc_cnt              :%u \n", cnt);
            break;
        default:
            break;
    }
}

static void admin_h2d_list_res_val(tool_res_key_type_t type, uint32_t idx, uint32_t id)
{
    switch (type) {
        case TOOL_RES_KEY_JFC:
            (void)printf("jfc_id[%u]          \t:%u\n", idx, id);
            break;
        case TOOL_RES_KEY_JFS:
            (void)printf("jfs_id[%u]          \t:%u\n", idx, id);
            break;
        case TOOL_RES_KEY_JFR:
            (void)printf("jfr_id[%u]          \t:%u\n", idx, id);
            break;
        case TOOL_RES_KEY_JETTY:
            (void)printf("jetty_id[%u]          \t:%u\n", idx, id);
            break;
        case TOOL_RES_KEY_RC:
            (void)printf("rc_id[%u]           \t:%u\n", idx, id);
            break;
        default:
            break;
    }
}

static int admin_h2d_query_res_list_cb(struct nl_msg *msg, void *arg)
{
    admin_query_res_cb_arg_t *cb_arg = arg;
    struct nlattr *attr_ptr;
    if ((unsigned int)cb_arg->type >= ARRAY_SIZE(g_res_attrs) || g_res_attrs[cb_arg->type].detail_size == 0) {
        return -EINVAL;
    }
    int len = admin_res_get_attrs(msg, cb_arg->type, true, &attr_ptr);
    if (len <= 0) {
        return len;
    }

    if (!cb_arg->header_printed) {
        (void)printf("**********%s**********\n", g_query_res_type[cb_arg->type]);
        cb_arg->header_printed = true;
    }

    const admin_res_attrs_t *attrs = &g_res_attrs[cb_arg->type];
    struct nlattr *nla;
    int rem;
    nla_for_each_attr(nla, attr_ptr, len, rem) {
        if (nla_type(nla) == attrs->count && !cb_arg->count_printed) {
            admin_h2d_list_res_cnt(cb_arg->type, nla_get_u32(nla));
            cb_arg->count_printed = true;
        } else if (nla_type(nla) == attrs->id) {
            admin_h2d_list_res_val(cb_arg->type, cb_arg->idx++, nla_get_u32(nla));
        }
    }
    cb_arg->received = true;
    return NL_OK;
}

typedef struct admin_res_query {
    const char *dev_name;
    const uint32_t *npu_id;
    tool_res_key_type_t type;
    uint32_t key;
    uint32_t key_ext;
    uint32_t key_cnt;
} admin_res_query_t;

static int admin_query_res_prepare(struct nl_msg *msg, const void *data)
{
    const admin_res_query_t *arg = data;
    int ret;

    if ((arg->npu_id != NULL && (ret = admin_nl_put_u32(msg, UBCORE_ATTR_NPU_ID, *arg->npu_id)) != 0) ||
        (ret = admin_put_query_key(msg, arg->dev_name, arg->key, arg->type)) != 0 ||
        (ret = admin_nl_put_u32(msg, UBCORE_ATTR_TOOL_QUERY_KEY_EXT, arg->key_ext)) != 0 ||
        (ret = admin_nl_put_u32(msg, UBCORE_ATTR_TOOL_QUERY_KEY_CNT, arg->key_cnt)) != 0) {
        return ret;
    }
    return 0;
}

static int admin_query_res(const admin_res_query_t *arg)
{
    bool h2d = arg->npu_id != NULL;
    uint8_t cmd = h2d ? URMA_CORE_H2D_QUERY_RES : URMA_CORE_CMD_QUERY_RES;
    nl_recvmsg_msg_cb_t cb = cb_handler;
    if (arg->key_cnt == 0) {
        cb = h2d ? admin_h2d_query_res_list_cb : cb_handler_list;
    }
    admin_query_res_cb_arg_t cb_arg = {.type = arg->type};
    int ret = admin_nl_send_and_dump(UBCORE_GENL, cmd, admin_query_res_prepare, arg, cb, &cb_arg);
    if (ret != 0) {
        return ret;
    }
    if (h2d && !cb_arg.received) {
        return -ENODATA;
    }
    return 0;
}

int admin_cmd_npu_query_res(uint32_t npu_id, const char *dev_name,
                            tool_res_key_type_t type, uint32_t key,
                            uint32_t key_cnt)
{
    const admin_res_query_t arg = {
        .dev_name = dev_name, .npu_id = &npu_id, .type = type, .key = key, .key_cnt = key_cnt,
    };
    return admin_query_res(&arg);
}

static int admin_cmd_show_res(const char *dev_name, tool_res_key_type_t type, uint32_t key,
                              uint32_t key_ext, uint32_t key_cnt)
{
    const admin_res_query_t arg = {
        .dev_name = dev_name, .type = type, .key = key, .key_ext = key_ext, .key_cnt = key_cnt,
    };
    return admin_query_res(&arg);
}

static int admin_cmd_list_res(const char *dev_name, tool_res_key_type_t type, uint32_t key,
                              uint32_t key_ext)
{
    const admin_res_query_t arg = {.dev_name = dev_name, .type = type, .key = key, .key_ext = key_ext};
    return admin_query_res(&arg);
}

static int cmd_show_dev_res(admin_config_t *cfg, tool_res_key_type_t type, const char *id_name)
{
    uint32_t id;
    char *arg = pop_arg(cfg);

    if (arg == NULL) {
        return admin_cmd_list_res(cfg->dev_name, type, 0, 0);
    }

    if (ub_str_to_u32(arg, &id) != 0) {
        (void)printf("Invalid %s '%s'.\n", id_name, arg);
        return -EINVAL;
    }
    return admin_cmd_show_res(cfg->dev_name, type, id, 0, 1);
}

int admin_cmd_show_dev_jfc(admin_config_t *cfg)
{
    return cmd_show_dev_res(cfg, TOOL_RES_KEY_JFC, "JFC_ID");
}

int admin_cmd_show_dev_jfs(admin_config_t *cfg)
{
    return cmd_show_dev_res(cfg, TOOL_RES_KEY_JFS, "JFS_ID");
}

int admin_cmd_show_dev_jfr(admin_config_t *cfg)
{
    return cmd_show_dev_res(cfg, TOOL_RES_KEY_JFR, "JFR_ID");
}

int admin_cmd_show_dev_jetty(admin_config_t *cfg)
{
    return cmd_show_dev_res(cfg, TOOL_RES_KEY_JETTY, "JETTY_ID");
}

int admin_cmd_show_dev_jetty_group(admin_config_t *cfg)
{
    return cmd_show_dev_res(cfg, TOOL_RES_KEY_JETTY_GROUP, "JETTY_GROUP_ID");
}

int admin_cmd_show_dev_rc(admin_config_t *cfg)
{
    return cmd_show_dev_res(cfg, TOOL_RES_KEY_RC, "RC_ID");
}

int admin_cmd_show_dev_seg(admin_config_t *cfg)
{
    return cmd_show_dev_res(cfg, TOOL_RES_KEY_SEG, "TOKEN_ID");
}

int admin_cmd_show_res_legacy(admin_config_t *cfg)
{
    tool_res_key_type_t type = cfg->key.type;
    uint32_t key_cnt = cfg->key.key_cnt;

    if (type < TOOL_RES_KEY_JFS || type > TOOL_RES_KEY_DEV_TA) {
        (void)printf("Invalid type: %d.\n", (int)type);
        return -1;
    }
    if (key_cnt == 0 && type != TOOL_RES_KEY_DEV_TA) {
        (void)printf("key_cnt in show_res cannot be 0 when type is not dev.\n");
        return -1;
    }
    if (key_cnt == 0 && type == TOOL_RES_KEY_DEV_TA) {
        key_cnt = 1;
    }

    return admin_cmd_show_res(cfg->dev_name, type, cfg->key.key, cfg->key.key_ext, key_cnt);
}

int admin_cmd_list_res_legacy(admin_config_t *cfg)
{
    tool_res_key_type_t type = cfg->key.type;

    if (type < TOOL_RES_KEY_JFS || type > TOOL_RES_KEY_SEG) {
        (void)printf("urma_admin do not support query tp and dev stats.\n");
        return -1;
    }
    if (cfg->key.key_cnt != 0) {
        (void)printf("key_cnt in list_res should equal 0.\n");
        return -1;
    }
    return admin_cmd_list_res(cfg->dev_name, type, cfg->key.key, cfg->key.key_ext);
}
