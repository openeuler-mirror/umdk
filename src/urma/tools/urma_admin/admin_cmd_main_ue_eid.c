/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 * Description: main_ue_eid sub-command source file for urma_admin
 * Author: Weijie Li
 * Create: 2026-05-30
 * Note:
 * History: 2026-05-30   create file
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <netlink/errno.h>

#include "ub_util.h"

#include "admin_cmd.h"
#include "admin_netlink.h"

static bool admin_main_ue_eid_is_zero(const urma_eid_t *eid)
{
    for (uint32_t i = 0; i < sizeof(eid->raw); i++) {
        if (eid->raw[i] != 0) {
            return false;
        }
    }
    return true;
}

static int admin_main_ue_eid_pop_eid(admin_config_t *cfg, const char *name,
                                     urma_eid_t *eid)
{
    char *arg = pop_arg(cfg);
    int ret;

    if (arg == NULL) {
        printf("No %s specified.\n", name);
        return -EINVAL;
    }

    ret = urma_str_to_eid(arg, eid);
    if (ret != 0) {
        printf("Invalid %s: %s.\n", name, arg);
        return ret;
    }
    if (admin_main_ue_eid_is_zero(eid)) {
        printf("Invalid %s: zero EID is not allowed.\n", name);
        return -EINVAL;
    }
    return 0;
}

static bool admin_main_ue_eid_is_not_found(int ret)
{
    return ret == -ENOENT || ret == -NLE_OBJ_NOTFOUND;
}

static int admin_main_ue_eid_put_eid(struct nl_msg *msg, int attr,
                                     const urma_eid_t *eid)
{
    return admin_nl_put_binary(msg, attr, eid->raw, sizeof(*eid));
}

static int admin_main_ue_eid_prepare(struct nl_msg *msg, const void *eid)
{
    return admin_main_ue_eid_put_eid(msg, UBCORE_ATTR_EID, eid);
}

static int admin_main_ue_eid_send_eid_cmd(uint8_t cmd, const urma_eid_t *eid)
{
    return admin_nl_send_and_wait_ack(UBCORE_GENL, cmd, admin_main_ue_eid_prepare, eid);
}

typedef struct admin_main_ue_eid_pair {
    const urma_eid_t *eid;
    const urma_eid_t *main_ue_eid;
} admin_main_ue_eid_pair_t;

static int admin_main_ue_eid_insert_prepare(struct nl_msg *msg, const void *data)
{
    const admin_main_ue_eid_pair_t *pair = data;
    int ret;

    if ((ret = admin_main_ue_eid_put_eid(msg, UBCORE_ATTR_EID, pair->eid)) != 0 ||
        (ret = admin_main_ue_eid_put_eid(msg, UBCORE_ATTR_MAIN_UE_EID, pair->main_ue_eid)) != 0) {
        return ret;
    }
    return 0;
}

static int admin_main_ue_eid_insert(const urma_eid_t *eid,
                                    const urma_eid_t *main_ue_eid)
{
    const admin_main_ue_eid_pair_t pair = { .eid = eid, .main_ue_eid = main_ue_eid };
    return admin_nl_send_and_wait_ack(UBCORE_GENL, URMA_CORE_ADMIN_INSERT_MAIN_UE_EID,
                                      admin_main_ue_eid_insert_prepare, &pair);
}

static int admin_main_ue_eid_lookup_cb(struct nl_msg *msg, void *arg)
{
    return admin_nl_get_binary(msg, UBCORE_ATTR_MAIN_UE_EID, arg, sizeof(urma_eid_t));
}

static int admin_main_ue_eid_lookup(const urma_eid_t *eid, urma_eid_t *main_ue_eid)
{
    return admin_nl_send_and_recv(UBCORE_GENL, URMA_CORE_ADMIN_LOOKUP_MAIN_UE_EID, admin_main_ue_eid_prepare, eid,
                                  admin_main_ue_eid_lookup_cb, main_ue_eid);
}

static int admin_main_ue_eid_flush_cb(struct nl_msg *msg, void *arg)
{
    return admin_nl_get_binary(msg, UBCORE_ATTR_STATUS, arg, sizeof(int32_t));
}

static int admin_main_ue_eid_flush(void)
{
    int32_t status = 0;
    int ret = admin_nl_send_and_recv(UBCORE_GENL, URMA_CORE_ADMIN_FLUSH_MAIN_UE_EID, NULL, NULL,
                                     admin_main_ue_eid_flush_cb, &status);
    return ret != 0 ? ret : status;
}

static int cmd_main_ue_eid_usage(admin_config_t *cfg)
{
    (void)cfg;
    printf("Usage:\n"
           "  urma_admin main_ue_eid insert <eid> <main_ue_eid>\n"
           "  urma_admin main_ue_eid delete <eid>\n"
           "  urma_admin main_ue_eid lookup <eid>\n"
           "  urma_admin main_ue_eid flush\n"
           "\n"
           "Options:\n"
           "  <eid>          EID key stored in the main UE EID table\n"
           "  <main_ue_eid>  Main UE EID mapped from one or more EIDs\n");
    return 0;
}

static int cmd_main_ue_eid_insert(admin_config_t *cfg)
{
    urma_eid_t eid = {0};
    urma_eid_t main_ue_eid = {0};
    int ret;

    ret = admin_main_ue_eid_pop_eid(cfg, "eid", &eid);
    if (ret != 0) {
        return ret;
    }
    ret = admin_main_ue_eid_pop_eid(cfg, "main_ue_eid", &main_ue_eid);
    if (ret != 0) {
        return ret;
    }

    ret = admin_main_ue_eid_insert(&eid, &main_ue_eid);
    if (ret != 0) {
        printf("Failed to insert main_ue_eid entry, ret:%d\n", ret);
    }
    return ret;
}

static int cmd_main_ue_eid_delete(admin_config_t *cfg)
{
    urma_eid_t eid = {0};
    int ret;

    ret = admin_main_ue_eid_pop_eid(cfg, "eid", &eid);
    if (ret != 0) {
        return ret;
    }

    ret = admin_main_ue_eid_send_eid_cmd(URMA_CORE_ADMIN_DELETE_MAIN_UE_EID,
                                         &eid);
    if (ret != 0) {
        if (admin_main_ue_eid_is_not_found(ret)) {
            printf("main_ue_eid entry not found for " EID_FMT "\n",
                   EID_ARGS(eid));
            return ret;
        }
        printf("Failed to delete main_ue_eid entry, ret:%d\n", ret);
    }
    return ret;
}

static int cmd_main_ue_eid_lookup(admin_config_t *cfg)
{
    urma_eid_t main_ue_eid = {0};
    urma_eid_t eid = {0};
    int ret;

    ret = admin_main_ue_eid_pop_eid(cfg, "eid", &eid);
    if (ret != 0) {
        return ret;
    }

    ret = admin_main_ue_eid_lookup(&eid, &main_ue_eid);
    if (ret != 0) {
        if (admin_main_ue_eid_is_not_found(ret)) {
            printf("main_ue_eid entry not found for " EID_FMT "\n",
                   EID_ARGS(eid));
            return ret;
        }
        printf("Failed to lookup main_ue_eid, ret:%d\n", ret);
        return ret;
    }

    printf(EID_FMT "\n", EID_ARGS(main_ue_eid));
    return 0;
}

static int cmd_main_ue_eid_flush(admin_config_t *cfg)
{
    int ret;

    (void)cfg;
    ret = admin_main_ue_eid_flush();
    if (ret != 0) {
        printf("Failed to flush main_ue_eid table, ret:%d\n", ret);
    }
    return ret;
}

int admin_cmd_main_ue_eid(admin_config_t *cfg)
{
    if (cfg->help) {
        return cmd_main_ue_eid_usage(cfg);
    }

    static const admin_cmd_t cmds[] = {
        {NULL, cmd_main_ue_eid_usage},
        {"insert", cmd_main_ue_eid_insert},
        {"delete", cmd_main_ue_eid_delete},
        {"lookup", cmd_main_ue_eid_lookup},
        {"flush", cmd_main_ue_eid_flush},
    };
    return exec_cmd(cfg, cmds, ARRAY_SIZE(cmds));
}
