/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Description: urma_diag bandwidth statistics
 * Author: qianguoxin
 * Create: 2026-12-07
 * Note:
 * History: 2026-12-07   create file
 */

#ifndef DIAG_STATS_H
#define DIAG_STATS_H

#include "diag_params.h"

/* one round timing (cycles), accumulated over rounds */
typedef struct diag_stats {
    uint64_t cycles_transfer; /* sum of (t_done - t_post) */
    uint64_t min_round_cycles;/* min single-round cycles, for peak */
    uint64_t total_wr;        /* total completed WRs */
} diag_stats_t;

/* CPU clock in MHz measured once and cached (get_cpu_mhz costs >200 ms on x86,
 * so it must never run inside the timed data path). Returns 0.0 when the
 * frequency cannot be determined; callers apply their own fallback. */
double diag_cpu_mhz(void);

/* reset counters and warm the cpu_mhz cache before the first timed round */
void diag_stats_init(diag_stats_t *st);
void diag_stats_add_round(diag_stats_t *st, uint64_t t_post, uint64_t t_done, uint64_t wr_num);
void diag_stats_report(const diag_stats_t *st, const diag_config_t *cfg);

#endif
