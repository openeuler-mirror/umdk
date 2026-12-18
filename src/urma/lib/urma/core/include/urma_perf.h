/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2021-2025. All rights reserved.
 * Description: Performance monitoring and profiling for URMA
 * Author: Tang Zhedong
 * Create: 2026-04-08
 * Note:
 * History: 2026-04-08 create file
 */

#ifndef URMA_PERF_H
#define URMA_PERF_H

#include <stdint.h>
#include "urma_opcode.h"

#ifdef __cplusplus
extern "C" {
#endif

#define URMA_PERF_THREAD_MAX_NUM        (128u)

typedef enum urma_perf_type {
    UB_JETTY_POST_SEND,
    BOND_JETTY_POST_SEND,
    UB_JFS_POST_SEND,
    BOND_JFS_POST_SEND,
    UB_JETTY_POST_RECV,
    BOND_JETTY_POST_RECV,
    UB_POST_JFR_RECV,
    BOND_POST_JFR_RECV,
    UB_POLL_JFC,
    BOND_POLL_JFC,
    UB_WAIT_JFC,
    BOND_WAIT_JFC,
    UB_ACK_JFC,
    UB_REARM_JFC,
    BOND_REARM_JFC,
    URMA_PERF_RECORD_TYPE_MAX,
} urma_perf_record_type_t;

/* Interval number for post_send_wr per-1ms-window counting: [1,2),[2,4)...[1024,2048),[2048,INF) */
#define URMA_POST_SEND_CNT_INTERVAL_NUM 12

typedef struct urma_perf_stats {
    uint64_t retry_count;
    struct {
        urma_perf_record_type_t type;
        uint64_t sample_num;
        uint64_t average;
        uint64_t mininum;
        uint64_t maxinum;
        uint64_t p90;
        uint64_t p99;
        uint64_t p9999;
    } type_record[URMA_PERF_RECORD_TYPE_MAX];
    /* post_send_wr calls per 1ms window, counted per power-of-two interval */
    uint64_t post_send_cnt_sample_num; /* total number of closed 1ms windows */
    uint64_t post_send_cnt_max;        /* max post_send_wr calls in a single 1ms window */
    struct {
        uint64_t lower;      /* interval lower bound (inclusive): [lower, lower * 2) */
        uint64_t sample_num; /* number of 1ms windows whose post_send count falls in the interval */
    } post_send_cnt_interval[URMA_POST_SEND_CNT_INTERVAL_NUM];
} urma_perf_stats_t;

/**
 * Start performance monitoring for urma devices.
 * Reference-counted; only the first start resets statistics.
 * Return: 0 on success, other value on error
 */
urma_status_t urma_start_perf(void);

/**
 * Stop performance monitoring for urma devices.
 * Pair with start; only the last stop disables sampling.
 * If no references remain, stop succeeds without changing state.
 * Return: 0 on success, other value on error
 */
urma_status_t urma_stop_perf(void);

/**
 * Get performance statistics information.
 * @param[in] perf_buf: Buffer to store performance information, user needs to allocate the memory;
 * @param[in] length: Pointer to buffer length, input as buffer size, output as actual data length;
 * Return: 0 on success, other value on error
 */
urma_status_t urma_get_perf_info(char *perf_buf, uint32_t *length);

#ifdef __cplusplus
}
#endif

#endif
