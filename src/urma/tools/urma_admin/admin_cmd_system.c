/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 * Description: system sub-command source file for urma_admin
 * Author: Wang Hang
 * Create: 2026-06-10
 * Note:
 * History: 2026-06-10   create file
 */

#include <errno.h>
#include <stdio.h>

#include "ub_util.h"

#include "admin_netlink.h"

#include "admin_cmd.h"

static int admin_show_system_reply_cb(struct nl_msg *msg, void *arg)
{
    struct nlattr *attrs[UBCORE_ATTR_AFTER_LAST] = {0};
    admin_show_system_ctx_t *ctx = arg;
    struct nlattr *attr;
    int ret;

    ret = admin_nl_parse_attr_table(msg, attrs, UBCORE_ATTR_AFTER_LAST - 1);
    if (ret != 0) {
        return ret;
    }

    attr = attrs[UBCORE_ATTR_DEV_NS_MODE];
    if (attr != NULL) {
        if (nla_len(attr) != sizeof(ctx->dev_ns_mode)) {
            return -EINVAL;
        }
        ctx->dev_ns_mode = nla_get_u8(attr);
        ctx->has_dev_ns_mode = true;
    }

    attr = attrs[UBCORE_ATTR_EID_NS_MODE];
    if (attr != NULL) {
        if (nla_len(attr) != sizeof(ctx->eid_ns_mode)) {
            return -EINVAL;
        }
        ctx->eid_ns_mode = nla_get_u8(attr);
        ctx->has_eid_ns_mode = true;
    }

    return NL_OK;
}

static int admin_dev_sharing_prepare(struct nl_msg *msg, const void *data)
{
    return admin_nl_put_u8(msg, UBCORE_ATTR_DEV_NS_MODE, *(const bool *)data);
}

int admin_nl_set_dev_sharing(bool enabled)
{
    return admin_nl_send_and_wait_ack(UBCORE_GENL, URMA_CORE_SET_DEV_NS_MODE, admin_dev_sharing_prepare, &enabled);
}

static int admin_eid_sharing_prepare(struct nl_msg *msg, const void *data)
{
    return admin_nl_put_u8(msg, UBCORE_ATTR_EID_NS_MODE, *(const bool *)data);
}

static int admin_nl_set_eid_sharing(bool enabled)
{
    return admin_nl_send_and_wait_ack(UBCORE_GENL, URMA_CORE_SET_EID_NS_MODE, admin_eid_sharing_prepare, &enabled);
}

static int cmd_system_usage(admin_config_t *cfg)
{
    (void)cfg;
    printf("Usage:\n"
           "  urma_admin system show\n"
           "  urma_admin system set dev_sharing {on|off}\n"
           "  urma_admin system set eid_sharing {on|off}\n"
           "\n"
           "Options:\n"
           "  dev_sharing  Device namespace sharing mode\n"
           "  eid_sharing  EID namespace sharing mode\n");
    return 0;
}

int admin_nl_get_system_info(admin_show_system_ctx_t *ctx)
{
    if (ctx == NULL) {
        return -EINVAL;
    }
    *ctx = (admin_show_system_ctx_t){0};
    return admin_nl_send_and_recv(UBCORE_GENL, URMA_CORE_SHOW_SYSTEM, NULL, NULL, admin_show_system_reply_cb, ctx);
}

static int cmd_system_show(admin_config_t *cfg)
{
    (void)cfg;
    admin_show_system_ctx_t ctx = {0};

    int ret = admin_nl_get_system_info(&ctx);
    if (ret != 0) {
        return ret;
    }
    if (!ctx.has_dev_ns_mode && !ctx.has_eid_ns_mode) {
        printf("Failed to get system info, no valid reply\n");
        return -ENOENT;
    }

    if (ctx.has_dev_ns_mode) {
        printf("DEV_NS_SHARED: %s\n", ctx.dev_ns_mode ? "on" : "off");
    } else {
        printf("DEV_NS_SHARED: unknown\n");
    }

    if (ctx.has_eid_ns_mode) {
        printf("EID_NS_SHARED: %s\n", ctx.eid_ns_mode ? "on" : "off");
    } else {
        printf("EID_NS_SHARED: unknown\n");
    }

    return 0;
}

static int cmd_system_set_dev_sharing(admin_config_t *cfg)
{
    int ret;

    if ((ret = pop_arg_sharing(cfg)) != 0) {
        return ret;
    }

    return admin_nl_set_dev_sharing(cfg->sharing_on);
}

static int cmd_system_set_eid_sharing(admin_config_t *cfg)
{
    int ret;

    if ((ret = pop_arg_sharing(cfg)) != 0) {
        return ret;
    }

    return admin_nl_set_eid_sharing(cfg->sharing_on);
}

static int cmd_system_set(admin_config_t *cfg)
{
    static const admin_cmd_t cmds[] = {
        {NULL, cmd_system_usage},
        {"dev_sharing", cmd_system_set_dev_sharing},
        {"eid_sharing", cmd_system_set_eid_sharing},
    };
    return exec_cmd(cfg, cmds, ARRAY_SIZE(cmds));
}

int admin_cmd_system(admin_config_t *cfg)
{
    if (cfg->help) {
        return cmd_system_usage(cfg);
    }
    static const admin_cmd_t cmds[] = {
        {NULL, cmd_system_usage},
        {"show", cmd_system_show},
        {"set", cmd_system_set},
    };
    return exec_cmd(cfg, cmds, ARRAY_SIZE(cmds));
}
