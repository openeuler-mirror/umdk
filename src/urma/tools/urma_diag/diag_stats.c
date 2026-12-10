/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Description: urma_diag bandwidth statistics
 * Author: qianguoxin
 * Create: 2026-12-07
 * Note:
 * History: 2026-12-07   create file
 */

#include "ub_get_clock.h"

#include "diag.h"
#include "diag_stats.h"

static const diag_bw_unit_desc_t g_diag_bw_units[DIAG_BW_UNIT_NUM] = {
    [DIAG_BW_KIB] = { "KiB", 1024 },
    [DIAG_BW_MIB] = { "MiB", 1048576 },
    [DIAG_BW_GIB] = { "GiB", 1073741824 },
    [DIAG_BW_KB] = { "KB", 1000 },
    [DIAG_BW_MB] = { "MB", 1000000 },
    [DIAG_BW_GB] = { "GB", 1000000000 },
};

const diag_bw_unit_desc_t *diag_get_bw_unit(diag_bw_unit_t unit)
{
    if ((unsigned int)unit >= DIAG_BW_UNIT_NUM) {
        return &g_diag_bw_units[DIAG_BW_MIB];
    }
    return &g_diag_bw_units[unit];
}

static double g_diag_cpu_mhz;
static bool g_diag_cpu_mhz_cached;

double diag_cpu_mhz(void)
{
    if (!g_diag_cpu_mhz_cached) {
        g_diag_cpu_mhz = get_cpu_mhz(false);
        g_diag_cpu_mhz_cached = true;
    }
    return g_diag_cpu_mhz;
}

void diag_stats_init(diag_stats_t *st)
{
    /* measured before the first timed round, never inside it */
    (void)diag_cpu_mhz();
    st->cycles_transfer = 0;
    st->min_round_cycles = UINT64_MAX;
    st->total_wr = 0;
}

void diag_stats_add_round(diag_stats_t *st, uint64_t t_post, uint64_t t_done, uint64_t wr_num)
{
    uint64_t cycles;

    cycles = (t_done > t_post) ? (t_done - t_post) : 0;
    st->cycles_transfer += cycles;
    if (cycles < st->min_round_cycles) {
        st->min_round_cycles = cycles;
    }
    st->total_wr += wr_num;
}

void diag_stats_report(const diag_stats_t *st, const diag_config_t *cfg)
{
    const diag_bw_unit_desc_t *unit;
    double cpu_mhz;
    uint64_t iterations;
    uint64_t total_bytes;
    double bw_avg;
    double bw_peak;
    double msg_rate;

    cpu_mhz = diag_cpu_mhz();
    if (cpu_mhz <= 0.0 || st->cycles_transfer == 0) {
        DIAG_ERROR("urma_diag: cannot produce bandwidth report\n");
        return;
    }

    unit = diag_get_bw_unit(cfg->bw_unit);
    iterations = st->total_wr;
    total_bytes = (uint64_t)cfg->size * iterations;

    /* aligned with perftest print_bw_report */
    bw_avg = (double)total_bytes * cpu_mhz * DIAG_HZ_PER_MHZ /
             ((double)st->cycles_transfer * (double)unit->bytes_per_unit);
    bw_peak = (st->min_round_cycles != 0 && st->min_round_cycles != UINT64_MAX)
                  ? (double)cfg->size * cfg->l * cfg->jettys * cpu_mhz * DIAG_HZ_PER_MHZ /
                        ((double)st->min_round_cycles * (double)unit->bytes_per_unit)
                  : 0.0;
    msg_rate = (double)iterations * cpu_mhz / (double)st->cycles_transfer;

    DIAG_QUIET(" bytes      iterations  BW peak[%s/sec]  BW average[%s/sec]  MsgRate[Mpps]\n",
               unit->name, unit->name);
    DIAG_QUIET(" %-9u  %-10lu  %-14.2f  %-16.2f  %-12.6f\n", cfg->size,
               (unsigned long)iterations, bw_peak, bw_avg, msg_rate);
}
