/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Description: urma_diag data path (WR post / CQE poll)
 * Author: qianguoxin
 * Create: 2026-12-07
 * Note:
 * History: 2026-12-07   create file
 */

#include <stdlib.h>
#include <string.h>

#include "ub_get_clock.h"

#include "diag.h"
#include "diag_data.h"
#include "diag_stats.h"

static uint64_t g_gap_deadline;

/* Wait for the next completion event of one jfc. The round deadline remains the
 * authority: a wait timeout or a signal interruption (ERESTARTSYS) only falls
 * back to polling instead of aborting the run.
 * Returns 0 (event consumed, jfc re-armed), 1 (timeout / interrupted), -1 (error). */
static int wait_jfc_event(urma_jfce_t *jfce, int timeout)
{
    urma_jfc_t *jfc = NULL;
    uint32_t ack = 1;

    if (urma_wait_jfc(jfce, 1, timeout, &jfc) != 1) {
        return 1;
    }
    (void)urma_ack_jfc(&jfc, &ack, 1);
    if (urma_rearm_jfc(jfc, false) != URMA_SUCCESS) {
        return -1;
    }
    return 0;
}

/* per-wait timeout: never longer than the round poll timeout, so the deadline
 * is honoured even with --wait_jfc_timeout -1 (infinite) */
static int jfce_wait_ms(const diag_config_t *cfg)
{
    if (cfg->wait_jfc_timeout < 0 || cfg->wait_jfc_timeout > DIAG_POLL_TIMEOUT_MS) {
        return DIAG_POLL_TIMEOUT_MS;
    }
    return cfg->wait_jfc_timeout;
}

/* milliseconds left before @deadline (0 once passed) */
static int remaining_ms(uint64_t deadline)
{
    double mhz = diag_cpu_mhz();
    uint64_t now = get_cycles();

    if (mhz <= 0.0) {
        mhz = DIAG_DEFAULT_CPU_MHZ;
    }
    if (now >= deadline) {
        return 0;
    }
    return (int)((double)(deadline - now) / (mhz * DIAG_US_PER_MS));
}

/* wait for a jfce event, bounded by both the configured timeout and the round
 * deadline. Returns 0 (event), 1 (timeout, keep polling), -1 (error). */
static int wait_jfce_round(urma_jfce_t *jfce, const diag_config_t *cfg, uint64_t deadline)
{
    int wait_ms = jfce_wait_ms(cfg);
    int left = remaining_ms(deadline);

    if (left <= 0) {
        return 1;
    }
    if (wait_ms > left) {
        wait_ms = left;
    }
    return wait_jfc_event(jfce, wait_ms);
}

static uint64_t poll_deadline_cycles(const diag_config_t *cfg)
{
    /* cached once before the timed rounds: get_cpu_mhz() costs >200 ms on x86
     * and must never run inside the t_post..t_done measurement window */
    double mhz = diag_cpu_mhz();
    uint64_t base;

    if (mhz <= 0.0) {
        mhz = DIAG_DEFAULT_CPU_MHZ;
    }
    base = (uint64_t)(DIAG_POLL_TIMEOUT_MS * DIAG_US_PER_MS * mhz);
    /* a low rate limit makes one round far longer than the default 10s */
    if (cfg->is_rate_limit && cfg->gap_cycles > 0) {
        base += cfg->gap_cycles * cfg->jettys;
    }
    return get_cycles() + base;
}

/* client: poll jfc_s per jetty until expect_per_jetty CQEs are collected.
 * CQEs left outstanding by an earlier timed-out round are collected first, so
 * the per-round CQE accounting stays aligned. */
static int poll_send(diag_res_t *res, const diag_config_t *cfg, uint32_t expect_per_jetty,
                     uint32_t round, uint32_t *bad)
{
    urma_cr_t cr[DIAG_POLL_BATCH_MAX];

    *bad = 0;
    for (uint32_t j = 0; j < cfg->jettys; j++) {
        uint64_t deadline = poll_deadline_cycles(cfg);
        uint32_t expect = expect_per_jetty + res->send_deficit[j];
        uint32_t got = 0;

        while (got < expect) {
            int want = (int)(expect - got);
            if (want > DIAG_POLL_BATCH_MAX) {
                want = DIAG_POLL_BATCH_MAX;
            }
            int n = urma_poll_jfc(res->jfc_s[j], want, cr);

            if (n < 0) {
                DIAG_ERROR("urma_diag: poll jfc_s[%u] failed ret=%d\n", j, n);
                return -1;
            }
            if (n > 0) {
                for (int i = 0; i < n; i++) {
                    if (cr[i].status != URMA_CR_SUCCESS) {
                        DIAG_ERROR("urma_diag: CR error status=%d\n", (int)cr[i].status);
                        (*bad)++;
                    }
                }
                got += (uint32_t)n;
                if (*bad > 0 && !cfg->enable_err_continue) {
                    /* default policy: the round fails at the first error CQE;
                     * --enable_err_continue keeps polling the remaining ones */
                    res->send_deficit[j] = expect - got;
                    return DIAG_ROUND_FAIL;
                }
                continue;
            }
            if (g_diag_stop) {
                res->send_deficit[j] = expect - got;
                return DIAG_ROUND_STOPPED;
            }
            if (cfg->use_jfce && wait_jfce_round(res->jfce_s[j], cfg, deadline) < 0) {
                DIAG_ERROR("urma_diag: wait jfce_s[%u] failed\n", j);
                return -1;
            }
            if (get_cycles() > deadline) {
                DIAG_ERROR("urma_diag: round %u poll send timeout, jetty %u got %u/%u\n",
                           round, j, got, expect);
                res->send_deficit[j] = expect - got;
                return DIAG_ROUND_FAIL;
            }
        }
        res->send_deficit[j] = 0;
    }
    return 0;
}

int diag_data_send_round(diag_res_t *res, const diag_config_t *cfg, uint32_t round,
                         uint32_t *bad_cqe)
{
    urma_jfs_wr_t *bad = NULL;
    uint32_t expect_per_jetty = cfg->l / cfg->cq_mod;
    uint32_t bad_cnt = 0;
    int ret;

    if (bad_cqe != NULL) {
        *bad_cqe = 0;
    }

    for (uint32_t j = 0; j < cfg->jettys; j++) {
        if (g_diag_stop) {
            return DIAG_ROUND_STOPPED;
        }
        /* rate limiter: wait until gap deadline before posting */
        if (cfg->is_rate_limit && cfg->gap_cycles > 0) {
            while (get_cycles() < g_gap_deadline && !g_diag_stop) {
                /* spin */
            }
            g_gap_deadline = get_cycles() + cfg->gap_cycles;
        }

        if (cfg->op == DIAG_OP_WRITE) {
            for (uint32_t i = 0; i < cfg->l; i++) {
                res->jfs_wr[j * cfg->l + i].rw.notify_data = round;
            }
        }
        if (urma_post_jetty_send_wr(res->jetty[j], &res->jfs_wr[j * cfg->l], &bad) != URMA_SUCCESS) {
            DIAG_ERROR("urma_diag: post send jetty[%u] failed\n", j);
            return -1;
        }
    }
    ret = poll_send(res, cfg, expect_per_jetty, round, &bad_cnt);

    if (bad_cqe != NULL) {
        *bad_cqe = bad_cnt;
    }
    return ret;
}

/* refill the recv WR that produced a CQE (the WR only carries the imm, so it
 * is never busy with landed data) */
static int refill_recv(diag_res_t *res, uint32_t jetty, uint32_t per_jetty)
{
    uint32_t idx = (uint32_t)(res->recv_ccnt[jetty] % per_jetty);
    urma_jfr_wr_t *wr = &res->jfr_wr[jetty * per_jetty + idx];
    urma_jfr_wr_t *bad = NULL;

    if (urma_post_jetty_recv_wr(res->jetty[jetty], wr, &bad) != URMA_SUCCESS) {
        DIAG_ERROR("urma_diag: post recv[%u] failed\n", jetty);
        return -1;
    }
    res->recv_ccnt[jetty]++;
    return 0;
}

/* classify one recv CQE of round @round and refill its recv WR.
 * Returns 0: fresh CQE of this round (counts), 1: stale CQE carrying the imm of
 * an earlier round that timed out (drained, not counted), 2: CQE with an error
 * status, -1: fatal (jetty id out of range, refill failed, imm from a later round). */
static int recv_cqe_handle(diag_res_t *res, const diag_config_t *cfg, const urma_cr_t *cqe,
                           uint32_t round, uint32_t per_jetty)
{
    uint32_t jetty = (uint32_t)cqe->user_ctx;

    if (jetty >= cfg->jettys) {
        DIAG_ERROR("urma_diag: recv CQE jetty %u out of range\n", jetty);
        return -1;
    }
    if (refill_recv(res, jetty, per_jetty) != 0) {
        return -1;
    }
    if (cqe->status != URMA_CR_SUCCESS) {
        DIAG_ERROR("urma_diag: CR error status=%d\n", (int)cqe->status);
        return 2;
    }
    if (cqe->imm_data < round) {
        return 1;
    }
    if (cqe->imm_data > round) {
        DIAG_ERROR("urma_diag: imm mismatch round=%u got=%u\n", round, (uint32_t)cqe->imm_data);
        return -1;
    }
    return 0;
}

static void diag_log_stale(uint32_t round, uint32_t stale)
{
    if (stale > 0) {
        DIAG_VERBOSE("urma_diag: round %u drained %u stale recv CQE(s) from an earlier round\n",
                     round, stale);
    }
}

/*
 * server (write mode): poll jfc_r for l recv CQEs per jetty, verify imm=round,
 * then refill recv WRs. CQEs left over from an earlier timed-out round are
 * drained (and refilled) without counting, so the imm check stays meaningful.
 */
int diag_data_recv_round(diag_res_t *res, const diag_config_t *cfg, uint32_t round,
                         uint32_t *bad_cqe)
{
    urma_cr_t cr[DIAG_POLL_BATCH_MAX];
    uint32_t per_jetty = DIAG_RECV_PER_JETTY(cfg->l, cfg->jettys);
    uint32_t stale = 0;

    *bad_cqe = 0;

    if (res->share_jfr) {
        /* share_jfr: jfc_r[g] covers jetty group [g*jettys_pre_jfr, (g+1)*jettys_pre_jfr) */
        uint32_t *got = res->recv_got;
        uint32_t total_got = 0;
        uint32_t total_expect = cfg->l * cfg->jettys;
        uint32_t per_group = cfg->jettys_pre_jfr;

        if (got == NULL) {
            return -1;
        }
        memset(got, 0, cfg->jettys * sizeof(uint32_t));
        for (uint32_t g = 0; g < res->recv_jfc_num; g++) {
            uint64_t deadline = poll_deadline_cycles(cfg);
            uint32_t group_expect = cfg->l * per_group;
            uint32_t group_got = 0;

            while (group_got < group_expect) {
                int want = (int)(group_expect - group_got);
                if (want > DIAG_POLL_BATCH_MAX) {
                    want = DIAG_POLL_BATCH_MAX;
                }
                int n = urma_poll_jfc(res->jfc_r[g], want, cr);

                if (n < 0) {
                    DIAG_ERROR("urma_diag: poll jfc_r[%u] failed ret=%d\n", g, n);
                    return -1;
                }
                if (n > 0) {
                    for (int i = 0; i < n; i++) {
                        int cls = recv_cqe_handle(res, cfg, &cr[i], round, per_jetty);
                        uint32_t jetty = (uint32_t)cr[i].user_ctx;

                        if (cls < 0) {
                            return -1;
                        }
                        if (cls == 2) {
                            (*bad_cqe)++;
                            if (!cfg->enable_err_continue) {
                                return DIAG_ROUND_FAIL;
                            }
                            continue;
                        }
                        if (cls == 1) {
                            stale++;
                            continue;
                        }
                        got[jetty]++;
                        group_got++;
                        total_got++;
                    }
                    continue;
                }
                if (g_diag_stop) {
                    return DIAG_ROUND_STOPPED;
                }
                if (cfg->use_jfce && wait_jfce_round(res->jfce_r[g], cfg, deadline) < 0) {
                    DIAG_ERROR("urma_diag: wait jfce_r[%u] failed\n", g);
                    return -1;
                }
                if (get_cycles() > deadline) {
                    DIAG_ERROR("urma_diag: round %u poll recv timeout, got %u/%u\n",
                               round, total_got, total_expect);
                    return DIAG_ROUND_FAIL;
                }
            }
        }
        diag_log_stale(round, stale);
        return 0;
    }

    /* non-share: each jetty polls its own jfc_r[j] */
    for (uint32_t j = 0; j < cfg->jettys; j++) {
        uint64_t deadline = poll_deadline_cycles(cfg);
        uint32_t got = 0;

        while (got < cfg->l) {
            int want = (int)(cfg->l - got);
            if (want > DIAG_POLL_BATCH_MAX) {
                want = DIAG_POLL_BATCH_MAX;
            }
            int n = urma_poll_jfc(res->jfc_r[j], want, cr);

            if (n < 0) {
                DIAG_ERROR("urma_diag: poll jfc_r[%u] failed ret=%d\n", j, n);
                return -1;
            }
            if (n > 0) {
                for (int i = 0; i < n; i++) {
                    int cls = recv_cqe_handle(res, cfg, &cr[i], round, per_jetty);

                    if (cls < 0) {
                        return -1;
                    }
                    if (cls == 2) {
                        (*bad_cqe)++;
                        if (!cfg->enable_err_continue) {
                            return DIAG_ROUND_FAIL;
                        }
                        continue;
                    }
                    if (cls == 1) {
                        stale++;
                        continue;
                    }
                    got++;
                }
                continue;
            }
            if (g_diag_stop) {
                return DIAG_ROUND_STOPPED;
            }
            if (cfg->use_jfce && wait_jfce_round(res->jfce_r[j], cfg, deadline) < 0) {
                DIAG_ERROR("urma_diag: wait jfce_r[%u] failed\n", j);
                return -1;
            }
            if (get_cycles() > deadline) {
                DIAG_ERROR("urma_diag: round %u poll recv timeout, jetty %u got %u/%u\n",
                           round, j, got, cfg->l);
                return DIAG_ROUND_FAIL;
            }
        }
    }
    diag_log_stale(round, stale);
    return 0;
}
