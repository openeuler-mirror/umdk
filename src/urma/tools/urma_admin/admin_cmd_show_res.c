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
#include <netlink/genl/genl.h>
#include <stdio.h>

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
    struct nlmsghdr *hdr = nlmsg_hdr(msg);
    struct genlmsghdr *genlhdr = genlmsg_hdr(hdr);
    struct nlattr *attrs[UBCORE_ATTR_AFTER_LAST] = {0};
    admin_stats_show_ctx_t *ctx = (admin_stats_show_ctx_t *)arg;
    struct nlattr *attr;
    int ret;
 
    ret = nla_parse(attrs, UBCORE_ATTR_AFTER_LAST - 1,
                    genlmsg_attrdata(genlhdr, 0),
                    genlmsg_attrlen(genlhdr, 0), NULL);
    if (ret != 0) {
        ctx->ret = ret;
        return NL_STOP;
    }

    attr = attrs[UBCORE_ATTR_STATS];
    if (attr == NULL || nla_len(attr) != sizeof(ctx->stats)) {
        ctx->ret = -EINVAL;
        return NL_STOP;
    }
    (void)memcpy(&ctx->stats, nla_data(attr), sizeof(ctx->stats));
    ctx->received = true;
 
    return NL_STOP;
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

    admin_stats_show_ctx_t ctx = {0};

    struct nl_msg *msg = admin_nl_alloc_msg(URMA_CORE_CMD_QUERY_STATS, 0, UBCORE_GENL);
    if (msg == NULL) {
        return -ENOMEM;
    }
    admin_nl_put_string(msg, UBCORE_ATTR_DEV_NAME, cfg->dev_name);
    admin_nl_put_u32(msg, UBCORE_ATTR_TOOL_QUERY_KEY, cfg->key.key);
    admin_nl_put_u32(msg, UBCORE_ATTR_TOOL_QUERY_KEY_TYPE, cfg->key.type);

    int ret = admin_nl_send_recv_msg(msg, cmd_show_stats_cb, &ctx, UBCORE_GENL);
    admin_nl_free_msg(msg);

    if (ret != 0 || ctx.ret != 0 || !ctx.received) {
        ret = (ret != 0) ? ret : (ctx.ret != 0 ? ctx.ret : -ENODATA);
        printf("Failed to show_stats, ret: %d\n", ret);
        return ret;
    }

    admin_print_stats(&ctx.stats);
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
            tool_seg_info_t *val = (tool_seg_info_t *)nla_data(nla);
            (void)printf("seg_list idx: %u\n", i);
            (void)printf("eid                 :" EID_FMT " \n", EID_ARGS(val->ubva.eid));
            (void)printf("va                  : %lu\n", val->ubva.va);
            (void)printf("len                 : %lu\n", val->len);
            (void)printf("token_id            : %u\n", val->token_id);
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
                (void)printf("jetty_cnt             :%u \n", nla_get_u32(nla));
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

static int cb_handler(struct nl_msg *msg, void *arg)
{
    struct nlmsghdr *hdr = nlmsg_hdr(msg);
    struct genlmsghdr *genlhdr = genlmsg_hdr(hdr);
    struct nlattr *attr_ptr = genlmsg_data(genlhdr);
    int len = genlmsg_attrlen(genlhdr, 0);

    const admin_query_res_cb_arg_t *cb_arg = (const admin_query_res_cb_arg_t *)arg;
    print_query_res(attr_ptr, cb_arg->type, len);

    return 0;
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
            tool_seg_info_t *val = (tool_seg_info_t *)nla_data(nla);
            (void)printf("seg_list idx: %u\n", i);
            (void)printf("eid                 :" EID_FMT " \n", EID_ARGS(val->ubva.eid));
            (void)printf("va                  : %lu\n", val->ubva.va);
            (void)printf("len                 : %lu\n", val->len);
            (void)printf("token_id            : %u\n", val->token_id);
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
    struct nlmsghdr *hdr = nlmsg_hdr(msg);
    struct genlmsghdr *genlhdr = genlmsg_hdr(hdr);
    struct nlattr *attr_ptr = genlmsg_data(genlhdr);
    int len = genlmsg_attrlen(genlhdr, 0);

    const admin_query_res_cb_arg_t *cb_arg = (const admin_query_res_cb_arg_t *)arg;
    print_list_res(attr_ptr, cb_arg->type, len);

    return 0;
}

static int admin_nl_query_res(const admin_cmd_query_res_t *arg, int (*cb)(struct nl_msg *msg, void *arg), void *cb_arg)
{
    struct nl_msg *msg = admin_nl_alloc_msg(URMA_CORE_CMD_QUERY_RES, NLM_F_DUMP, UBCORE_GENL);
    if (msg == NULL) {
        return -ENOMEM;
    }

    admin_nl_put_string(msg, UBCORE_ATTR_DEV_NAME, arg->in.dev_name);
    admin_nl_put_u32(msg, UBCORE_ATTR_TOOL_QUERY_KEY, arg->in.key);
    admin_nl_put_u32(msg, UBCORE_ATTR_TOOL_QUERY_KEY_TYPE, arg->in.type);
    admin_nl_put_u32(msg, UBCORE_ATTR_TOOL_QUERY_KEY_EXT, arg->in.key_ext);
    admin_nl_put_u32(msg, UBCORE_ATTR_TOOL_QUERY_KEY_CNT, arg->in.key_cnt);

    int ret = admin_nl_send_recv_msg(msg, cb, cb_arg, UBCORE_GENL);
    admin_nl_free_msg(msg);
    return ret;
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
    struct nlmsghdr *hdr = nlmsg_hdr(msg);
    struct genlmsghdr *genlhdr = genlmsg_hdr(hdr);
    struct nlattr *attr_ptr = genlmsg_data(genlhdr);
    int len = genlmsg_attrlen(genlhdr, 0);
    admin_query_res_cb_arg_t *cb_arg = (admin_query_res_cb_arg_t *)arg;
    struct nlattr *nla;
    int rem;

    if (!cb_arg->header_printed) {
        (void)printf("**********%s**********\n", g_query_res_type[cb_arg->type]);
        cb_arg->header_printed = true;
    }

    for (nla = attr_ptr, rem = len; nla_ok(nla, rem) != 0; nla = nla_next(nla, &rem)) {
        int attr = nla_type(nla);

        switch (cb_arg->type) {
            case TOOL_RES_KEY_JFC:
                if (attr == UBCORE_RES_DEV_JFC_CNT && !cb_arg->count_printed) {
                    admin_h2d_list_res_cnt(cb_arg->type, nla_get_u32(nla));
                    cb_arg->count_printed = true;
                } else if (attr == UBCORE_RES_DEV_JFC_VAL) {
                    admin_h2d_list_res_val(cb_arg->type, cb_arg->idx++, nla_get_u32(nla));
                }
                break;
            case TOOL_RES_KEY_JFS:
                if (attr == UBCORE_RES_DEV_JFS_CNT && !cb_arg->count_printed) {
                    admin_h2d_list_res_cnt(cb_arg->type, nla_get_u32(nla));
                    cb_arg->count_printed = true;
                } else if (attr == UBCORE_RES_DEV_JFS_VAL) {
                    admin_h2d_list_res_val(cb_arg->type, cb_arg->idx++, nla_get_u32(nla));
                }
                break;
            case TOOL_RES_KEY_JFR:
                if (attr == UBCORE_RES_DEV_JFR_CNT && !cb_arg->count_printed) {
                    admin_h2d_list_res_cnt(cb_arg->type, nla_get_u32(nla));
                    cb_arg->count_printed = true;
                } else if (attr == UBCORE_RES_DEV_JFR_VAL) {
                    admin_h2d_list_res_val(cb_arg->type, cb_arg->idx++, nla_get_u32(nla));
                }
                break;
            case TOOL_RES_KEY_JETTY:
                if (attr == UBCORE_RES_DEV_JETTY_CNT && !cb_arg->count_printed) {
                    admin_h2d_list_res_cnt(cb_arg->type, nla_get_u32(nla));
                    cb_arg->count_printed = true;
                } else if (attr == UBCORE_RES_DEV_JETTY_VAL) {
                    admin_h2d_list_res_val(cb_arg->type, cb_arg->idx++, nla_get_u32(nla));
                }
                break;
            case TOOL_RES_KEY_RC:
                if (attr == UBCORE_RES_DEV_RC_CNT && !cb_arg->count_printed) {
                    admin_h2d_list_res_cnt(cb_arg->type, nla_get_u32(nla));
                    cb_arg->count_printed = true;
                } else if (attr == UBCORE_RES_DEV_RC_VAL) {
                    admin_h2d_list_res_val(cb_arg->type, cb_arg->idx++, nla_get_u32(nla));
                }
                break;
            default:
                break;
        }
    }

    if (len > 0) {
        cb_arg->received = true;
    }
    return 0;
}

/* H2D variant of cb_handler: arg is always a genuine admin_query_res_cb_arg_t, so it may
 * be written (cb_arg->received). cb_handler must stay read-only because it is also passed
 * an admin_config_t * at the v2p call sites. */
static int cb_handler_h2d(struct nl_msg *msg, void *arg)
{
    struct nlmsghdr *hdr = nlmsg_hdr(msg);
    struct genlmsghdr *genlhdr = genlmsg_hdr(hdr);
    struct nlattr *attr_ptr = genlmsg_data(genlhdr);
    int len = genlmsg_attrlen(genlhdr, 0);
    admin_query_res_cb_arg_t *cb_arg = (admin_query_res_cb_arg_t *)arg;

    print_query_res(attr_ptr, cb_arg->type, len);
    if (len > 0) {
        cb_arg->received = true;
    }

    return 0;
}

static int admin_nl_h2d_query_res(uint32_t npu_id, const char *dev_name,
                                  tool_res_key_type_t type, uint32_t key,
                                  uint32_t key_cnt)
{
    admin_query_res_cb_arg_t cb_arg = {.type = type};
    struct nl_msg *msg = admin_nl_alloc_msg(URMA_CORE_H2D_QUERY_RES, NLM_F_DUMP, UBCORE_GENL);
    if (msg == NULL) {
        return -ENOMEM;
    }

    admin_nl_put_u32(msg, UBCORE_ATTR_NPU_ID, npu_id);
    admin_nl_put_string(msg, UBCORE_ATTR_DEV_NAME, dev_name);
    admin_nl_put_u32(msg, UBCORE_ATTR_TOOL_QUERY_KEY, key);
    admin_nl_put_u32(msg, UBCORE_ATTR_TOOL_QUERY_KEY_TYPE, (uint32_t)type);
    admin_nl_put_u32(msg, UBCORE_ATTR_TOOL_QUERY_KEY_EXT, 0);
    admin_nl_put_u32(msg, UBCORE_ATTR_TOOL_QUERY_KEY_CNT, key_cnt);

    int ret = admin_nl_send_recv_msg(msg,
        key_cnt == 0 ? admin_h2d_query_res_list_cb : cb_handler_h2d,
        &cb_arg, UBCORE_GENL);
    admin_nl_free_msg(msg);
    if (ret != 0) {
        return ret;
    }
    if (!cb_arg.received) {
        return -ENODATA;
    }

    return 0;
}

int admin_cmd_npu_query_res(uint32_t npu_id, const char *dev_name,
                            tool_res_key_type_t type, uint32_t key,
                            uint32_t key_cnt)
{
    return admin_nl_h2d_query_res(npu_id, dev_name, type, key, key_cnt);
}

static int admin_cmd_show_res(const char *dev_name, tool_res_key_type_t type, uint32_t key,
                              uint32_t key_ext, uint32_t key_cnt)
{
    admin_cmd_query_res_t arg = {0};
    admin_query_res_cb_arg_t cb_arg = {.type = type};
    arg.in.key = key;
    arg.in.type = type;
    arg.in.key_ext = key_ext;
    arg.in.key_cnt = key_cnt;
    (void)memcpy(arg.in.dev_name, dev_name, strlen(dev_name));
    return admin_nl_query_res(&arg, cb_handler, &cb_arg);
}

static int admin_cmd_list_res(const char *dev_name, tool_res_key_type_t type, uint32_t key,
                              uint32_t key_ext)
{
    admin_cmd_query_res_t arg = {0};
    admin_query_res_cb_arg_t cb_arg = {.type = type};
    arg.in.key = key;
    arg.in.type = type;
    arg.in.key_ext = key_ext;
    arg.in.key_cnt = 0;
    (void)memcpy(arg.in.dev_name, dev_name, strlen(dev_name));
    return admin_nl_query_res(&arg, cb_handler_list, &cb_arg);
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

int admin_cmd_show_v2p_res(admin_config_t *cfg)
{
    if (cfg->key.type < TOOL_RES_KEY_VTP || cfg->key.type > TOOL_RES_KEY_DEV_TA) {
        (void)printf("Invalid type: %d.\n", (int)cfg->key.type);
        return -1;
    }
    if ((cfg->key.type >= TOOL_RES_KEY_VTP && cfg->key.type <= TOOL_RES_KEY_UTP) ||
        cfg->key.type == TOOL_RES_KEY_DEV_TP) {
        (void)printf("urma_admin do not support query tp stats.\n");
        return -1;
    }
    if (cfg->key.key_cnt == 0 && cfg->key.type != TOOL_RES_KEY_DEV_TA) {
        (void)printf("key_cnt in show_res cannot be 0 when type is not dev.\n");
        return -1;
    }

    admin_cmd_query_res_t arg = {0};
    arg.in.key = cfg->key.key;
    arg.in.type = cfg->key.type;
    arg.in.key_ext = cfg->key.key_ext;
    if (arg.in.type == TOOL_RES_KEY_DEV_TA && cfg->key.key_cnt == 0) {
        arg.in.key_cnt = 1;
    } else {
        arg.in.key_cnt = cfg->key.key_cnt;
    }
    (void)memcpy(arg.in.dev_name, cfg->dev_name, strlen(cfg->dev_name));

    struct nl_msg *msg = admin_nl_alloc_msg(UBAGG_NL_CMD_GET_V2P_RES, 0, UBAGG_GENL);
    if (msg == NULL) {
        return -ENOMEM;
    }

    admin_nl_put_u32(msg, UBCORE_HDR_ARGS_LEN, (uint32_t)sizeof(admin_cmd_query_res_t));
    admin_nl_put_u64(msg, UBCORE_HDR_ARGS_ADDR, (uint64_t)(uintptr_t)&arg);

    int ret = admin_nl_send_recv_msg(msg, cb_handler, cfg, UBAGG_GENL);
    admin_nl_free_msg(msg);
    return ret;
}

int admin_cmd_list_v2p_res(admin_config_t *cfg)
{
    if ((cfg->key.type >= TOOL_RES_KEY_VTP && cfg->key.type <= TOOL_RES_KEY_UTP) ||
        cfg->key.type >= TOOL_RES_KEY_DEV_TA) {
        (void)printf("urma_admin do not support query tp and dev stats.\n");
        return -1;
    }
    if (cfg->key.key_cnt != 0) {
        (void)printf("key_cnt in list_res should equal 0.\n");
        return -1;
    }

    admin_cmd_query_res_t arg = {0};
    arg.in.key = cfg->key.key;
    arg.in.type = cfg->key.type;
    arg.in.key_ext = cfg->key.key_ext;
    arg.in.key_cnt = cfg->key.key_cnt;
    (void)memcpy(arg.in.dev_name, cfg->dev_name, strlen(cfg->dev_name));

    struct nl_msg *msg = admin_nl_alloc_msg(UBAGG_NL_CMD_GET_V2P_RES, 0, UBAGG_GENL);
    if (msg == NULL) {
        return -ENOMEM;
    }

    admin_nl_put_u32(msg, UBCORE_HDR_ARGS_LEN, (uint32_t)sizeof(admin_cmd_query_res_t));
    admin_nl_put_u64(msg, UBCORE_HDR_ARGS_ADDR, (uint64_t)(uintptr_t)&arg);

    int ret = admin_nl_send_recv_msg(msg, cb_handler_list, cfg, UBAGG_GENL);
    admin_nl_free_msg(msg);
    return ret;
}
