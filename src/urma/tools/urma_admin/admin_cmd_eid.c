/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 * Description: eid sub-command source file for urma_admin
 * Author: Wang Hang
 * Create: 2025-12-26
 * Note:
 * History: 2025-12-26   create file
 */

#include <stdio.h>
#include <unistd.h>

#include "ub_util.h"

#include "admin_netlink.h"

#include "admin_cmd.h"

static int admin_eid_put_args(struct nl_msg *msg, const void *data, uint32_t len)
{
    int ret;

    if ((ret = admin_nl_put_u32(msg, UBCORE_HDR_ARGS_LEN, len)) != 0 ||
        (ret = admin_nl_put_u64(msg, UBCORE_HDR_ARGS_ADDR, (uint64_t)(uintptr_t)data)) != 0) {
        return ret;
    }
    return 0;
}

static int admin_eid_mode_prepare(struct nl_msg *msg, const void *data)
{
    return admin_eid_put_args(msg, data, sizeof(admin_core_cmd_set_eid_mode_t));
}

static int admin_nl_set_eid_mode(const char *dev_name, bool is_dynamic)
{
    admin_core_cmd_set_eid_mode_t arg = {0};
    (void)memcpy(arg.in.dev_name, dev_name, URMA_ADMIN_MAX_DEV_NAME);
    arg.in.eid_mode = is_dynamic;

    return admin_nl_send_and_wait_ack(UBCORE_GENL, URMA_CORE_CMD_SET_EID_MODE, admin_eid_mode_prepare, &arg);
}

typedef struct admin_eid_ns_args {
    const char *dev_name;
    uint16_t eid_idx;
    int ns_fd;
} admin_eid_ns_args_t;

static int admin_eid_ns_prepare(struct nl_msg *msg, const void *data)
{
    const admin_eid_ns_args_t *arg = data;
    int ret;

    if ((ret = admin_nl_put_string(msg, UBCORE_ATTR_DEV_NAME, arg->dev_name)) != 0 ||
        (ret = admin_nl_put_u16(msg, UBCORE_ATTR_EID_IDX, arg->eid_idx)) != 0 ||
        (ret = admin_nl_put_u32(msg, UBCORE_ATTR_NS_FD, (uint32_t)arg->ns_fd)) != 0) {
        return ret;
    }
    return 0;
}

int admin_nl_set_eid_ns(const char *dev_name, uint32_t eid_idx, int ns_fd)
{
    if (eid_idx > UINT16_MAX) {
        return -EINVAL;
    }
    const admin_eid_ns_args_t arg = { .dev_name = dev_name, .eid_idx = (uint16_t)eid_idx, .ns_fd = ns_fd };
    return admin_nl_send_and_wait_ack(UBCORE_GENL, URMA_CORE_SET_DEV_EID_NS, admin_eid_ns_prepare, &arg);
}

typedef struct admin_eid_reply {
    uint8_t cmd;
    int32_t result;
} admin_eid_reply_t;

static int cb_update_eid_handler(struct nl_msg *msg, void *arg)
{
    admin_eid_reply_t *reply = arg;
    struct nlattr *head;
    int len = admin_nl_get_attr_list(msg, &head);
    if (len <= 0) {
        return -EINVAL;
    }

    struct nlattr *attr = nla_find(head, len, UBCORE_UPDATE_EID_RET);
    if (attr == NULL) {
        /* Older kernels return the result first under a different attribute ID. */
        attr = head;
    }
    if (nla_len(attr) != sizeof(reply->result)) {
        return -EINVAL;
    }

    reply->result = nla_get_s32(attr);
    if (reply->result == 1) {
        /* The kernel will emit another record before NLMSG_DONE. */
        reply->result = -EINPROGRESS;
        (void)usleep(1);
    } else if (reply->result != 0) {
        (void)printf("Failed to %s, ret:%d.\n",
                     reply->cmd == URMA_CORE_CMD_ADD_EID ? "add eid" : "del eid", reply->result);
    }

    return NL_OK;
}

static int admin_eid_update_prepare(struct nl_msg *msg, const void *data)
{
    return admin_eid_put_args(msg, data, sizeof(admin_core_cmd_update_eid_t));
}

static int nl_update_eid(uint8_t cmd, const admin_core_cmd_update_eid_t *arg)
{
    admin_eid_reply_t reply = { .cmd = cmd, .result = -ENODATA };
    int ret = admin_nl_send_and_dump(UBCORE_GENL, cmd, admin_eid_update_prepare, arg, cb_update_eid_handler, &reply);
    return ret != 0 ? ret : reply.result;
}

static int nl_add_eid(const admin_config_t *cfg)
{
    admin_core_cmd_update_eid_t arg = {0};
    (void)memcpy(arg.in.dev_name, cfg->dev_name, URMA_ADMIN_MAX_DEV_NAME);
    arg.in.eid_index = cfg->idx;
    arg.in.ns_fd = -1;
    bool has_ns = strlen(cfg->ns) > 0;
    if (has_ns && (arg.in.ns_fd = admin_get_ns_fd(cfg->ns)) < 0) {
        (void)printf("set ns failed, ns %s.\n", cfg->ns);
        return -1;
    }

    int ret = nl_update_eid(URMA_CORE_CMD_ADD_EID, &arg);
    if (has_ns) {
        close(arg.in.ns_fd);
    }
    return ret;
}

static int nl_del_eid(const admin_config_t *cfg)
{
    admin_core_cmd_update_eid_t arg = {0};
    (void)memcpy(arg.in.dev_name, cfg->dev_name, URMA_ADMIN_MAX_DEV_NAME);
    arg.in.eid_index = cfg->idx;
    arg.in.ns_fd = -1;

    return nl_update_eid(URMA_CORE_CMD_DEL_EID, &arg);
}

static int cmd_eid_usage(admin_config_t *cfg)
{
    printf("Usage:\n"
           "  urma_admin eid add <dev> <eid_idx> <eid> [--ns <netns>] [--mode <eid_mode>]\n"
           "  urma_admin eid del <dev> <eid_idx>\n"
           "  urma_admin eid set <dev> <eid_idx> ns <netns>\n"
           "  urma_admin eid set <dev> <eid_idx> mode {static|dynamic}\n"
           "\n"
           "Options:\n"
           "  <dev>      Device name (e.g., udma1)\n"
           "  <eid-idx>  EID index\n"
           "  <eid>      EID value\n"
           "  <netns>    Network namespace path (e.g., /proc/$pid/ns/net)\n");
    return 0;
}

static int cmd_eid_add(admin_config_t *cfg)
{
    int ret;
    if ((ret = pop_arg_dev(cfg)) != 0) {
        return ret;
    }
    if (has_bonding_dev_prefix(cfg->dev_name) || is_ubc(cfg->dev_name)) {
        (void)printf("This operation is not supported on ubc/bonding dev.\n");
        return -1;
    }
    if ((ret = pop_arg_eid_idx(cfg)) != 0) {
        return ret;
    }
    if ((ret = pop_arg_eid(cfg)) != 0) {
        return ret;
    }

    /* Automatically switch to static mode */
    if ((ret = admin_nl_set_eid_mode(cfg->dev_name, false)) != 0) {
        printf("Failed to set eid mode, ret:%d\n", ret);
        return ret;
    }
    if ((ret = nl_add_eid(cfg)) != 0) {
        printf("Failed to add eid, ret:%d\n", ret);
        return ret;
    }
    return 0;
}

static int cmd_eid_del(admin_config_t *cfg)
{
    int ret;
    if ((ret = pop_arg_dev(cfg)) != 0) {
        return ret;
    }
    if (has_bonding_dev_prefix(cfg->dev_name) || is_ubc(cfg->dev_name)) {
        (void)printf("This operation is not supported on ubc/bonding dev.\n");
        return -1;
    }
    if ((ret = pop_arg_eid_idx(cfg)) != 0) {
        return ret;
    }

    /* Automatically switch to static mode */
    if ((ret = admin_nl_set_eid_mode(cfg->dev_name, false)) < 0) {
        printf("Failed to set eid mode, ret:%d\n", ret);
        return ret;
    }
    if ((ret = nl_del_eid(cfg)) != 0) {
        printf("Failed to delete eid, ret:%d\n", ret);
        return ret;
    }
    return 0;
}

static int cmd_eid_set_mode(admin_config_t *cfg)
{
    int ret;
    if (has_bonding_dev_prefix(cfg->dev_name) || is_ubc(cfg->dev_name)) {
        (void)printf("This operation is not supported on ubc/bonding dev.\n");
        return -1;
    }
    if ((ret = pop_arg_eid_mode(cfg)) != 0) {
        return ret;
    }
    if ((ret = admin_nl_set_eid_mode(cfg->dev_name, cfg->dynamic_eid_mode)) != 0) {
        return ret;
    }
    return 0;
}

static int cmd_eid_set_ns(admin_config_t *cfg)
{
    int ret;
    
    /* Validate EID index validity */
    if (!admin_is_eid_idx_valid(cfg->dev_name, cfg->idx)) {
        (void)printf("EID index %u is invalid or not configured\n", cfg->idx);
        return -EINVAL;
    }
    
    if ((ret = pop_arg_ns(cfg)) != 0) {
        return ret;
    }

    int ns_fd = admin_get_ns_fd(cfg->ns);
    if (ns_fd < 0) {
        (void)printf("Failed to get ns fd, ns %s.\n", cfg->ns);
        return ns_fd;
    }

    if ((ret = admin_nl_set_eid_ns(cfg->dev_name, cfg->idx, ns_fd)) != 0) {
        close(ns_fd);
        return ret;
    }

    close(ns_fd);
    return 0;
}

static int cmd_eid_set(admin_config_t *cfg)
{
    int ret;
    if ((ret = pop_arg_dev(cfg)) != 0) {
        return ret;
    }
    if ((ret = pop_arg_eid_idx(cfg)) != 0) {
        return ret;
    }

    static const admin_cmd_t cmds[] = {
        {NULL, cmd_eid_usage},
        {"mode", cmd_eid_set_mode},
        {"ns", cmd_eid_set_ns},
    };
    return exec_cmd(cfg, cmds, ARRAY_SIZE(cmds));
}

int admin_cmd_eid(admin_config_t *cfg)
{
    if (cfg->help) {
        return cmd_eid_usage(cfg);
    }
    static const admin_cmd_t cmds[] = {
        {NULL, cmd_eid_usage},
        {"add", cmd_eid_add},
        {"del", cmd_eid_del},
        {"set", cmd_eid_set},
    };
    return exec_cmd(cfg, cmds, ARRAY_SIZE(cmds));
}

// Legacy cmd
int admin_cmd_add_eid_legacy(admin_config_t *cfg)
{
    if (*cfg->dev_name != '\0' && is_ubc(cfg->dev_name)) {
        (void)printf("This operation is not supported on ubc dev.\n");
        return -1;
    }

    int ret;

    /* Automatically switch to static mode */
    if ((ret = admin_nl_set_eid_mode(cfg->dev_name, false)) != 0) {
        printf("Failed to set eid mode, ret:%d\n", ret);
        return ret;
    }
    if ((ret = nl_add_eid(cfg)) != 0) {
        printf("Failed to add eid, ret:%d\n", ret);
        return ret;
    }

    return 0;
}

int admin_cmd_del_eid_legacy(admin_config_t *cfg)
{
    if (*cfg->dev_name != '\0' && is_ubc(cfg->dev_name)) {
        (void)printf("This operation is not supported on ubc dev.\n");
        return -1;
    }

    int ret;

    /* Automatically switch to static mode */
    if ((ret = admin_nl_set_eid_mode(cfg->dev_name, false)) < 0) {
        printf("Failed to set eid mode, ret:%d\n", ret);
        return ret;
    }
    if ((ret = nl_del_eid(cfg)) != 0) {
        printf("Failed to delete eid, ret:%d\n", ret);
        return ret;
    }

    return 0;
}

int admin_cmd_set_eid_mode_legacy(admin_config_t *cfg)
{
    if (*cfg->dev_name != '\0' && is_ubc(cfg->dev_name)) {
        (void)printf("This operation is not supported on ubc dev.\n");
        return -1;
    }
    return admin_nl_set_eid_mode(cfg->dev_name, cfg->dynamic_eid_mode);
}
