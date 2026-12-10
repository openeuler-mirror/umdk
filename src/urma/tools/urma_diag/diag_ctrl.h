/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Description: urma_diag TCP control plane (handshake / config exchange / sync)
 * Author: qianguoxin
 * Create: 2026-12-07
 * Note:
 * History: 2026-12-07   create file
 */

#ifndef DIAG_CTRL_H
#define DIAG_CTRL_H

#include <stdint.h>
#include <sys/types.h>

#include "diag_params.h"

#define DIAG_MAGIC          (0x44494147u) /* "DIAG" */
#define DIAG_VER_MAJOR      (1)
#define DIAG_VER_MINOR      (0)

/* control-plane recv timeout: normal exchange uses a finite timeout; the read
 * tail sync waits indefinitely for the client to finish all rounds. */
#define DIAG_SYNC_TIMEOUT_MS (300000)
#define DIAG_SYNC_TIMEOUT_INF (-1)
/* bounded wait for the TCP connect() to the peer (a blocking connect to an
 * unreachable peer otherwise sits in the kernel SYN retry for minutes) */
#define DIAG_CONNECT_TIMEOUT_MS (10000)

/* capability bitmap */
#define DIAG_CAP_PATTERN_STR (1u << 0)
#define DIAG_CAP_PAIR_NUM    (1u << 1)

/* Wire structs are sent as-is over TCP: packed (no ABI dependent padding) and
 * fixed-width fields; both ends are assumed to share the byte order. */
typedef struct diag_hello {
    uint32_t magic;
    uint16_t ver_major;
    uint16_t ver_minor;
    uint32_t capability;
} __attribute__((packed)) diag_hello_t;

/* Hard fields exchanged and compared verbatim. */
typedef struct diag_cfg_exchange {
    uint32_t op;
    uint32_t size;
    uint32_t l;
    uint32_t jettys;
    uint32_t pair_flag; /* 1: this end runs in pair mode (see exchange_cfg) */
    uint32_t cq_mod;
    uint32_t trans_mode;
    uint32_t pattern_index;
    uint64_t pattern_seed;
    uint64_t iters; /* soft: client wins */
} __attribute__((packed)) diag_cfg_exchange_t;

int diag_ctrl_establish(const diag_config_t *cfg);
void diag_ctrl_close(void);

int diag_ctrl_handshake(const diag_config_t *cfg);
int diag_ctrl_exchange_cfg(diag_config_t *cfg);

int diag_sync_data(const diag_config_t *cfg, uint32_t index, int size, char *local, char *remote);
int diag_sync_time(const diag_config_t *cfg, uint32_t index, const char *tag);
int diag_sync_data_timeout(const diag_config_t *cfg, uint32_t index, int size,
                           char *local, char *remote, int timeout_ms);
int diag_sync_time_timeout(const diag_config_t *cfg, uint32_t index, const char *tag,
                           int timeout_ms);
ssize_t diag_comm_send(const diag_config_t *cfg, uint32_t index, const void *buf, size_t size);
ssize_t diag_comm_recv(const diag_config_t *cfg, uint32_t index, void *buf, size_t size);
ssize_t diag_comm_peek(const diag_config_t *cfg, uint32_t index, void *buf, size_t size);
int diag_comm_poll(const diag_config_t *cfg, uint32_t index, int timeout_ms);

#endif
