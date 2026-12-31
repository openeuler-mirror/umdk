/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 * Description: urma_perftest log head file
 * Author: Wang Hang
 * Create: 2026-05-29
 * Note:
 * History: 2026-05-29 Create file
 */

#ifndef PERFTEST_LOG_H
#define PERFTEST_LOG_H

#include <stdio.h>

typedef enum perftest_vlog_level {
    VLOG_LEVEL_QUIET = 0,
    VLOG_LEVEL_INFO = 1,
    VLOG_LEVEL_VERBOSE = 2,
    VLOG_LEVEL_VVERBOSE = 3,
} perftest_vlog_level_t;

extern perftest_vlog_level_t verbose_level;

static inline void verbose_set_level(perftest_vlog_level_t level)
{
    verbose_level = level;
}

static inline perftest_vlog_level_t verbose_get_level(void)
{
    return verbose_level;
}

#define PERFTEST_LOG_AT_LEVEL(stream, level, ...)  \
    do {                                           \
        if (verbose_get_level() >= (level)) {      \
            (void)fprintf(stream, __VA_ARGS__);    \
        }                                          \
    } while (0)

#define PERFTEST_LOG_ALWAYS(...)   ((void)fprintf(stdout, __VA_ARGS__))
#define PERFTEST_LOG_INFO(...)     PERFTEST_LOG_AT_LEVEL(stdout, VLOG_LEVEL_INFO, __VA_ARGS__)
#define PERFTEST_LOG_VERBOSE(...)  PERFTEST_LOG_AT_LEVEL(stderr, VLOG_LEVEL_VERBOSE, __VA_ARGS__)
#define PERFTEST_LOG_VVERBOSE(...) PERFTEST_LOG_AT_LEVEL(stderr, VLOG_LEVEL_VVERBOSE, __VA_ARGS__)
#define PERFTEST_LOG_WARN(...)     ((void)fprintf(stderr, __VA_ARGS__))
#define PERFTEST_LOG_ERROR(...)    ((void)fprintf(stderr, __VA_ARGS__))

#endif
