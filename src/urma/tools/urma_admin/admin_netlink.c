/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2023-2025. All rights reserved.
 * Description: netlink implementation for urma_admin
 * Author: Yan Fangfang
 * Create: 2023-12-07
 * Note:
 * History: 2023-12-07   create file
 */

#include <errno.h>
#include <netlink/genl/ctrl.h>
#include <netlink/genl/genl.h>
#include <netlink/netlink.h>
#include <netlink/socket.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "admin_netlink.h"

#define UBCORE_GENL_FAMILY_NAME "UBCORE_GENL"
#define UBAGG_GENL_FAMILY_NAME  "UBAGG_GENL"
#define GENL_FAMILY_VERSION     1

typedef struct admin_nl_ctx {
    const char *family_name;
    struct nl_sock *sock;
    int genl_id;
} admin_nl_ctx_t;

static admin_nl_ctx_t g_nl_ctx[GENL_FAMILY_COUNT] = {
    [UBCORE_GENL] = {.family_name = UBCORE_GENL_FAMILY_NAME},
    [UBAGG_GENL] = {.family_name = UBAGG_GENL_FAMILY_NAME},
};

static int admin_nl_open(admin_nl_ctx_t *ctx)
{
    struct nl_sock *new_sock = nl_socket_alloc();
    if (new_sock == NULL) {
        printf("Failed to allocate netlink socket\n");
        return -ENOMEM;
    }

    int ret = genl_connect(new_sock);
    if (ret < 0) {
        printf("Failed to connect netlink socket for \"%s\", ret=%d\n", ctx->family_name, ret);
        nl_socket_free(new_sock);
        return ret;
    }

    ret = genl_ctrl_resolve(new_sock, ctx->family_name);
    if (ret <= 0) {
        printf("Resolving of \"%s\" failed, ret=%d\n", ctx->family_name, ret);
        nl_socket_free(new_sock);
        if (ret == -NLE_OBJ_NOTFOUND) {
            return -EAFNOSUPPORT;
        }
        return ret < 0 ? ret : -EINVAL;
    }
    ctx->genl_id = ret;
    ctx->sock = new_sock;
    return 0;
}

static int admin_nl_get_ctx(genl_family_t family, admin_nl_ctx_t **ctx)
{
    if (family >= GENL_FAMILY_COUNT || family < 0) {
        printf("Invalid family\n");
        return -EINVAL;
    }
    *ctx = &g_nl_ctx[family];
    return (*ctx)->sock == NULL ? admin_nl_open(*ctx) : 0;
}

static struct nl_msg *admin_nl_new_msg(int genl_id, uint8_t cmd)
{
    struct nl_msg *msg = nlmsg_alloc();
    if (msg == NULL) {
        printf("Failed to allocate netlink message\n");
        return NULL;
    }
    if (genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, genl_id, 0, 0, cmd, GENL_FAMILY_VERSION) == NULL) {
        printf("Failed to put genl header\n");
        nlmsg_free(msg);
        return NULL;
    }
    return msg;
}

int admin_nl_parse_attr_table(struct nl_msg *msg, struct nlattr **attrs, int max_attr)
{
    return genlmsg_parse(nlmsg_hdr(msg), 0, attrs, max_attr, NULL);
}

int admin_nl_get_attr_list(struct nl_msg *msg, struct nlattr **head)
{
    struct genlmsghdr *hdr = genlmsg_hdr(nlmsg_hdr(msg));
    int len = genlmsg_attrlen(hdr, 0);

    *head = genlmsg_attrdata(hdr, 0);
    if (len != 0 && !nla_ok(*head, len)) {
        return -EINVAL;
    }
    return len;
}

int admin_nl_get_binary(struct nl_msg *msg, int attr, void *out, size_t len)
{
    struct nlattr *value = nlmsg_find_attr(nlmsg_hdr(msg), GENL_HDRLEN, attr);
    if (value == NULL || (size_t)nla_len(value) != len) {
        return -EINVAL;
    }
    memcpy(out, nla_data(value), len);
    return NL_OK;
}

typedef enum admin_nl_mode {
    ADMIN_NL_ACK,
    ADMIN_NL_REPLY,
    ADMIN_NL_DUMP,
} admin_nl_mode_t;

typedef struct admin_nl_request {
    admin_nl_mode_t mode;
    int genl_id;
    nl_recvmsg_msg_cb_t cb;
    void *arg;
    bool received;
    bool done;
} admin_nl_request_t;

static int admin_nl_valid(struct nl_msg *msg, void *arg)
{
    admin_nl_request_t *req = arg;
    struct nlmsghdr *hdr = nlmsg_hdr(msg);

    if (req->cb == NULL) {
        return NL_OK;
    }
    if (hdr->nlmsg_type != req->genl_id) {
        return -NLE_MSGTYPE_NOSUPPORT;
    }
    if (!genlmsg_valid_hdr(hdr, 0)) {
        return -NLE_MSG_TOOSHORT;
    }
    req->received = true;
    int ret = req->cb(msg, req->arg);
    /* Stop delivering data, but drain the ACK or DONE even in the same datagram. */
    if (req->mode == ADMIN_NL_REPLY || ret == NL_STOP) {
        req->cb = NULL;
    }
    return ret == NL_STOP ? NL_OK : ret;
}

static int admin_nl_ack(struct nl_msg *msg, void *arg)
{
    admin_nl_request_t *req = arg;
    if (req->mode != ADMIN_NL_DUMP) {
        req->done = true;
    }
    return NL_OK;
}

static int admin_nl_finish(struct nl_msg *msg, void *arg)
{
    admin_nl_request_t *req = arg;
    struct nlmsghdr *hdr = nlmsg_hdr(msg);
    int status;

    if (req->mode != ADMIN_NL_DUMP) {
        return -NLE_INVAL;
    }
    /* NLMSG_DONE may carry a negative errno followed by extended ACK attributes. */
    if (nlmsg_datalen(hdr) != 0) {
        if (nlmsg_datalen(hdr) < (int)sizeof(status)) {
            return -NLE_MSG_TOOSHORT;
        }
        memcpy(&status, nlmsg_data(hdr), sizeof(status));
        if (status < 0) {
            return status;
        }
    }
    req->done = true;
    return NL_OK;
}

static int admin_nl_exchange(admin_nl_ctx_t *ctx, struct nl_msg *msg, admin_nl_mode_t mode,
                             nl_recvmsg_msg_cb_t cb, void *arg)
{
    admin_nl_request_t req = {
        .mode = mode,
        .genl_id = ctx->genl_id,
        .cb = cb,
        .arg = arg,
    };
    struct nl_cb *callbacks = nl_cb_alloc(NL_CB_DEFAULT);
    if (callbacks == NULL) {
        return -ENOMEM;
    }
    int ret;
    if ((ret = nl_cb_set(callbacks, NL_CB_VALID, NL_CB_CUSTOM, admin_nl_valid, &req)) < 0 ||
        (ret = nl_cb_set(callbacks, NL_CB_ACK, NL_CB_CUSTOM, admin_nl_ack, &req)) < 0 ||
        (ret = nl_cb_set(callbacks, NL_CB_FINISH, NL_CB_CUSTOM, admin_nl_finish, &req)) < 0) {
        printf("Failed to set netlink callback, ret:%d\n", ret);
        goto out;
    }
    if (mode == ADMIN_NL_DUMP) {
        nlmsg_hdr(msg)->nlmsg_flags |= NLM_F_DUMP;
        nl_socket_disable_auto_ack(ctx->sock);
    }
    ret = nl_send_auto(ctx->sock, msg);
    if (mode == ADMIN_NL_DUMP) {
        nl_socket_enable_auto_ack(ctx->sock);
    }
    if (ret < 0) {
        printf("Failed to send netlink msg, ret:%d\n", ret);
        goto reset;
    }
    /* libnl checks the sequence and translates NLMSG_ERROR and interrupted dumps. */
    while (!req.done) {
        ret = nl_recvmsgs(ctx->sock, callbacks);
        if (ret < 0) {
            printf("Failed to recv netlink msg, ret:%d\n", ret);
            goto reset;
        }
    }
    ret = mode == ADMIN_NL_REPLY && !req.received ? -ENODATA : 0;
    goto out;

reset:
    /* A failed exchange may leave unread records or an unmatched sequence. */
    nl_socket_free(ctx->sock);
    ctx->sock = NULL;
out:
    nl_cb_put(callbacks);
    return ret;
}

static int admin_nl_request(genl_family_t family, uint8_t cmd, admin_nl_mode_t mode,
                            admin_nl_prepare_cb_t prepare, const void *data, nl_recvmsg_msg_cb_t cb, void *arg)
{
    admin_nl_ctx_t *ctx;
    if (mode != ADMIN_NL_ACK && cb == NULL) {
        return -EINVAL;
    }
    int ret = admin_nl_get_ctx(family, &ctx);
    if (ret != 0) {
        return ret;
    }

    struct nl_msg *msg = admin_nl_new_msg(ctx->genl_id, cmd);
    if (msg == NULL) {
        return -ENOMEM;
    }
    if (prepare != NULL) {
        ret = prepare(msg, data);
    }
    if (ret == 0) {
        ret = admin_nl_exchange(ctx, msg, mode, cb, arg);
    }
    nlmsg_free(msg);
    return ret;
}

int admin_nl_send_and_wait_ack(genl_family_t family, uint8_t cmd, admin_nl_prepare_cb_t prepare, const void *data)
{
    return admin_nl_request(family, cmd, ADMIN_NL_ACK, prepare, data, NULL, NULL);
}

int admin_nl_send_and_recv(genl_family_t family, uint8_t cmd, admin_nl_prepare_cb_t prepare, const void *data,
                           nl_recvmsg_msg_cb_t cb, void *arg)
{
    return admin_nl_request(family, cmd, ADMIN_NL_REPLY, prepare, data, cb, arg);
}

int admin_nl_send_and_dump(genl_family_t family, uint8_t cmd, admin_nl_prepare_cb_t prepare, const void *data,
                           nl_recvmsg_msg_cb_t cb, void *arg)
{
    return admin_nl_request(family, cmd, ADMIN_NL_DUMP, prepare, data, cb, arg);
}
