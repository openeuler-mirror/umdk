/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Description: urma_diag common definitions and log macros
 * Author: qianguoxin
 * Create: 2026-12-07
 * Note:
 * History: 2026-12-07   create file
 */

#ifndef DIAG_H
#define DIAG_H

#include <stdarg.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>

/* ------------------------------------------------------------------ */
/* log                                                                 */
/* ------------------------------------------------------------------ */
typedef enum diag_vlog_level {
    DIAG_VLOG_QUIET = 0,
    DIAG_VLOG_INFO = 1,
    DIAG_VLOG_VERBOSE = 2,
    DIAG_VLOG_VVERBOSE = 3,
} diag_vlog_level_t;

extern diag_vlog_level_t g_diag_vlog;

/* stop flag set by the SIGINT handler. Checked at round boundaries, inside the
 * data-path poll loops and in the control-plane EINTR paths, so Ctrl-C always
 * ends the run instead of being swallowed by a blocking wait. */
extern volatile sig_atomic_t g_diag_stop;

static inline void diag_vlog_set(diag_vlog_level_t level)
{
    g_diag_vlog = level;
}

static inline void diag_vlog(FILE *stream, diag_vlog_level_t level, const char *fmt, ...)
{
    va_list va;

    if (g_diag_vlog < level) {
        return;
    }
    va_start(va, fmt);
    (void)vfprintf(stream, fmt, va);
    va_end(va);
    /* stdout is block-buffered once redirected to a file or pipe: flush every
     * line so the server's listen banner and the per-round results of a long
     * run are visible immediately (tail -f, test scripts). */
    if (stream == stdout) {
        (void)fflush(stream);
    }
}

#define DIAG_QUIET(...)    diag_vlog(stdout, DIAG_VLOG_QUIET, __VA_ARGS__)
#define DIAG_INFO(...)     diag_vlog(stdout, DIAG_VLOG_INFO, __VA_ARGS__)
#define DIAG_VERBOSE(...)  diag_vlog(stdout, DIAG_VLOG_VERBOSE, __VA_ARGS__)
#define DIAG_VVERBOSE(...) diag_vlog(stdout, DIAG_VLOG_VVERBOSE, __VA_ARGS__)
#define DIAG_ERROR(...)    diag_vlog(stderr, DIAG_VLOG_QUIET, __VA_ARGS__)

/* ------------------------------------------------------------------ */
/* common constants                                                    */
/* ------------------------------------------------------------------ */

typedef enum diag_op {
    DIAG_OP_WRITE = 0,
    DIAG_OP_READ = 1,
} diag_op_t;

/* max bit errors printed per round (requirement 5) */
#define DIAG_MAX_BIT_ERRORS (50)
/* bit/byte/word geometry */
#define DIAG_BITS_PER_BYTE  (8)
#define DIAG_BYTES_PER_WORD (sizeof(uint32_t))
/* time / bandwidth unit conversions */
#define DIAG_DEFAULT_CPU_MHZ (1000.0)        /* fallback CPU clock (1 GHz) */
#define DIAG_US_PER_MS       (1000.0)        /* microseconds per millisecond */
#define DIAG_HZ_PER_MHZ      (1000000.0)     /* Hz per MHz */
#define DIAG_BPS_PER_GBPS    (1000000000.0)  /* bits/s per Gbit/s */
/* pattern period in bytes: 4 KiB = 1024 x 32-bit words */
#define DIAG_PATTERN_PERIOD (4096)
#define DIAG_PATTERN_WORDS  (DIAG_PATTERN_PERIOD / DIAG_BYTES_PER_WORD)

/* recv queue (jfr) depth for WRITE_IMM. Align with perftest send/write
 * default (512) to absorb the client pipeline; RNR otherwise stalls both ends. */
#define DIAG_JFR_DEPTH_FACTOR (4)
#define DIAG_JFR_DEPTH_MIN    (512)
#define DIAG_JFR_DEPTH(l) \
    (((l) * DIAG_JFR_DEPTH_FACTOR < DIAG_JFR_DEPTH_MIN) ? \
     DIAG_JFR_DEPTH_MIN : ((l) * DIAG_JFR_DEPTH_FACTOR))

/* per-jetty pre-posted recv WR count. The jfr depth is shared by all jetties
 * (share_jfr), so each jetty pre-posts depth/jettys, at least l. */
#define DIAG_RECV_PER_JETTY(l, njetty) \
    ((DIAG_JFR_DEPTH(l) / (njetty) < (l)) ? (l) : (DIAG_JFR_DEPTH(l) / (njetty)))

#endif
