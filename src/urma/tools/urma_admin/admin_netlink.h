/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2023-2025. All rights reserved.
 * Description: netlink header file for urma_admin
 * Author: Yan Fangfang
 * Create: 2023-12-07
 * Note:
 * History: 2023-12-07   create file
 */

#ifndef ADMIN_NETLINK
#define ADMIN_NETLINK

#include <errno.h>
#include <netlink/attr.h>
#include <netlink/handlers.h>
#include <netlink/msg.h>
#include <stdint.h>
#include <stdio.h>

typedef enum genl_family_enum {
    UBCORE_GENL,
    UBAGG_GENL,
    GENL_FAMILY_COUNT
} genl_family_t;

/*
 * Requests are synchronous and reuse one socket per family. Do not issue concurrent
 * or nested requests for the same family. Callbacks borrow msg for the call only.
 * Optional prepare builds attributes and returns zero on success; errors prevent sending.
 * Reply callbacks return NL_OK, NL_STOP to stop delivery while draining ACK/DONE,
 * or a negative error to abort the exchange and discard the socket.
 */
typedef int (*admin_nl_prepare_cb_t)(struct nl_msg *msg, const void *data);

/* Ignore data records and wait for the ACK. */
int admin_nl_send_and_wait_ack(genl_family_t family, uint8_t cmd, admin_nl_prepare_cb_t prepare, const void *data);

/* Deliver only the first data reply to cb and wait for ACK. ACK alone returns -ENODATA. */
int admin_nl_send_and_recv(genl_family_t family, uint8_t cmd, admin_nl_prepare_cb_t prepare, const void *data,
                           nl_recvmsg_msg_cb_t cb, void *arg);

/* Deliver records until NLMSG_DONE. An empty dump is valid; check business results separately. */
int admin_nl_send_and_dump(genl_family_t family, uint8_t cmd, admin_nl_prepare_cb_t prepare, const void *data,
                           nl_recvmsg_msg_cb_t cb, void *arg);

/* Indexed replies need max_attr + 1 slots. Use the list form for repeated attributes. */
int admin_nl_parse_attr_table(struct nl_msg *msg, struct nlattr **attrs, int max_attr);

/* Return the byte length of the borrowed attribute list, zero if empty, or a negative error. */
int admin_nl_get_attr_list(struct nl_msg *msg, struct nlattr **head);

/* Copy a required fixed-size reply attribute; missing or mismatched payloads return -EINVAL. */
int admin_nl_get_binary(struct nl_msg *msg, int attr, void *out, size_t len);

static inline int admin_nl_put_binary(struct nl_msg *msg, int attr, const void *data, size_t len)
{
    /* The 16-bit nla_len includes the attribute header. */
    if (len > UINT16_MAX - NLA_HDRLEN) {
        printf("Binary attribute %d is too long, len: %zu\n", attr, len);
        return -EINVAL;
    }

    int ret = nla_put(msg, attr, (int)len, data);
    if (ret != 0) {
        printf("Failed to put binary attribute %d, ret: %d\n", attr, ret);
    }
    return ret;
}

static inline int admin_nl_put_string(struct nl_msg *msg, int attr, const char *str)
{
    int ret = nla_put_string(msg, attr, str);
    if (ret != 0) {
        printf("Failed to put string attribute %d, ret: %d\n", attr, ret);
    }
    return ret;
}

static inline int admin_nl_put_u8(struct nl_msg *msg, int attr, uint8_t value)
{
    int ret = nla_put_u8(msg, attr, value);
    if (ret != 0) {
        printf("Failed to put u8 attribute %d, ret: %d\n", attr, ret);
    }
    return ret;
}

static inline int admin_nl_put_u16(struct nl_msg *msg, int attr, uint16_t value)
{
    int ret = nla_put_u16(msg, attr, value);
    if (ret != 0) {
        printf("Failed to put u16 attribute %d, ret: %d\n", attr, ret);
    }
    return ret;
}

static inline int admin_nl_put_u32(struct nl_msg *msg, int attr, uint32_t value)
{
    int ret = nla_put_u32(msg, attr, value);
    if (ret != 0) {
        printf("Failed to put u32 attribute %d, ret: %d\n", attr, ret);
    }
    return ret;
}

static inline int admin_nl_put_u64(struct nl_msg *msg, int attr, uint64_t value)
{
    int ret = nla_put_u64(msg, attr, value);
    if (ret != 0) {
        printf("Failed to put u64 attribute %d, ret: %d\n", attr, ret);
    }
    return ret;
}

#endif
