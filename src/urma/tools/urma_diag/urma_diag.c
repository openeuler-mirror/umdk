/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Description: urma_diag main entry
 * Author: qianguoxin
 * Create: 2026-12-07
 * Note:
 * History: 2026-12-07   create file
 */

#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ub_get_clock.h"

#include "diag.h"
#include "diag_params.h"
#include "diag_ctrl.h"
#include "diag_res.h"
#include "diag_data.h"
#include "diag_check.h"
#include "diag_stats.h"

#define DIAG_EXIT_CMD 'Q'

/* exit codes (§7.3) */
#define DIAG_EXIT_OK       (0)
#define DIAG_EXIT_FATAL    (1)
#define DIAG_EXIT_DATA_ERR (2)

/* stop flag shared with the data path and the control plane (see diag.h) */
volatile sig_atomic_t g_diag_stop = 0;

/* signal handler: only set the stop flag; the main loop performs any
 * control-plane send at a safe point (never from signal context). */
static void catch_sigint(int sig)
{
    (void)sig;
    g_diag_stop = 1;
}

/* verify the data-landing buffer and fill status / err_cnt / truncated / bit_pos.
 * round, cqe_err and reason belong to the caller and are left untouched. */
static void diag_check_landing(diag_res_t *res, const diag_config_t *cfg, uint32_t round,
                               diag_verify_result_t *result)
{
    diag_bit_error_t errs[DIAG_MAX_BIT_ERRORS];
    uint32_t trunc = 0;
    uint32_t total_err = 0;
    uint32_t collected = 0;

#ifndef DIAG_ENABLE_INJECT
    /* round is read only by the fault-injection block below; keep non-inject
     * builds warning-free under -Wextra (the RPM build compiles with -Werror) */
    (void)round;
#endif

#ifdef DIAG_ENABLE_INJECT
    /* fault injection: flip the specified bit only on its round (inject once) */
    for (uint32_t k = 0; k < cfg->inject_cnt; k++) {
        if (cfg->inject_round[k] != round) {
            continue;
        }
        uint64_t per_jetty_bit = (uint64_t)cfg->l * cfg->size * DIAG_BITS_PER_BYTE;
        uint64_t bitpos = cfg->inject_bitpos[k];
        uint32_t jetty = (uint32_t)(bitpos / per_jetty_bit);
        uint64_t jetty_bit = bitpos % per_jetty_bit;
        uint64_t byte_offset = jetty_bit / DIAG_BITS_PER_BYTE;
        uint32_t bit = (uint32_t)(jetty_bit % DIAG_BITS_PER_BYTE);

        if (jetty < cfg->jettys && byte_offset < (uint64_t)cfg->l * cfg->size) {
            diag_inject_bit_error(res->local_buf[jetty], byte_offset, bit);
        }
    }
#endif

    for (uint32_t j = 0; j < cfg->jettys && collected < DIAG_MAX_BIT_ERRORS; j++) {
        uint64_t base_bit = (uint64_t)j * cfg->l * cfg->size * DIAG_BITS_PER_BYTE;
        int n = diag_check_buf(&cfg->pattern, res->local_buf[j],
                               (uint64_t)cfg->l * cfg->size, base_bit,
                               &errs[collected], DIAG_MAX_BIT_ERRORS - collected, &trunc);
        total_err += (uint32_t)n;
        collected += (uint32_t)n;
        if (trunc) {
            break;
        }
    }

    result->status = (total_err == 0) ? DIAG_ROUND_OK : DIAG_ROUND_BIT_ERR;
    result->err_cnt = total_err;
    result->truncated = trunc;
    for (uint32_t i = 0; i < collected; i++) {
        result->bit_pos[i] = errs[i].bit_pos;
    }
}

static void diag_set_failed(diag_verify_result_t *result, uint32_t reason)
{
    result->status = DIAG_ROUND_FAILED;
    result->reason = reason;
}

static const char *diag_fail_text(uint32_t reason)
{
    switch (reason) {
        case DIAG_FAIL_POLL_TIMEOUT:
            return "poll timeout";
        case DIAG_FAIL_FATAL:
            return "fatal error";
        case DIAG_FAIL_STOPPED:
            return "interrupted";
        default:
            return "unknown";
    }
}

static void diag_print_cqe_err(uint32_t round, uint32_t cnt, const char *side)
{
    if (cnt > 0) {
        DIAG_QUIET("%u: %u %s CQE error(s)\n", round, cnt, side);
    }
}

/* print one side's round result on the client (§7.1 / §7.2). @side names the
 * data path the result belongs to: "recv" (write, server side), "send" (write,
 * client side) or "read" (read, client side). */
static void diag_print_result(const diag_verify_result_t *result, const char *side)
{
    switch (result->status) {
        case DIAG_ROUND_OK:
            DIAG_QUIET("%u: success!\n", result->round);
            break;
        case DIAG_ROUND_BIT_ERR:
            /* Defensive: status != 0 but no error bits recorded (corrupt wire). */
            if (result->err_cnt == 0) {
                DIAG_QUIET("%u: 0\n", result->round);
                break;
            }
            /* 第 1 行：轮次:bit翻转位置列表 */
            DIAG_QUIET("%u:%" PRIu64, result->round, result->bit_pos[0]);
            for (uint32_t i = 1; i < result->err_cnt; i++) {
                DIAG_QUIET(" %" PRIu64, result->bit_pos[i]);
            }
            DIAG_QUIET("\n");
            /* 第 2 行：轮次:bit翻转总数 */
            DIAG_QUIET("%u:%u", result->round, result->err_cnt);
            if (result->truncated) {
                DIAG_QUIET(" (truncated)");
            }
            DIAG_QUIET("\n");
            break;
        default:
            /* data path of this side did not complete: no verification was done */
            DIAG_QUIET("%u: failed (%s %s)\n", result->round, side,
                       diag_fail_text(result->reason));
            break;
    }
    diag_print_cqe_err(result->round, result->cqe_err, side);
}

/* fill each jetty's local buffer with the configured pattern */
static int diag_fill_pattern(diag_res_t *res, const diag_config_t *cfg)
{
    for (uint32_t j = 0; j < cfg->jettys; j++) {
        if (diag_pattern_fill(&cfg->pattern, res->local_buf[j],
                              (uint64_t)cfg->l * cfg->size) != 0) {
            DIAG_ERROR("urma_diag: pattern fill failed\n");
            return -1;
        }
        /* self-check: the freshly-filled buffer must verify cleanly */
        diag_bit_error_t errs[DIAG_MAX_BIT_ERRORS];
        uint32_t trunc = 0;
        int n = diag_check_buf(&cfg->pattern, res->local_buf[j],
                               (uint64_t)cfg->l * cfg->size, 0,
                               errs, DIAG_MAX_BIT_ERRORS, &trunc);
        if (n != 0) {
            DIAG_ERROR("urma_diag: pattern self-check failed (%d bits)\n", n);
            return -1;
        }
    }
    return 0;
}

/* write mode: server pre-posts recv WRs to receive WRITE_IMM */
static int diag_prepost_recv(diag_res_t *res, const diag_config_t *cfg, bool is_client)
{
    if (is_client || cfg->op != DIAG_OP_WRITE) {
        return 0;
    }
    for (uint32_t j = 0; j < cfg->jettys; j++) {
        if (diag_res_post_recv(res, cfg, j, (int)DIAG_RECV_PER_JETTY(cfg->l, cfg->jettys)) != 0) {
            return -1;
        }
    }
    return 0;
}

/* rate limiter: precompute per-WR gap in cycles */
static void diag_setup_rate_limit(diag_config_t *cfg)
{
    if (!cfg->is_rate_limit || cfg->rate_limit <= 0.0) {
        return;
    }
    double mhz = diag_cpu_mhz(); /* cached once, before the timed rounds */

    if (mhz <= 0.0) {
        mhz = DIAG_DEFAULT_CPU_MHZ;
    }
    /* one gap covers one full post (l WRs per jetty), not a single WR */
    cfg->gap_cycles = (uint64_t)(mhz * DIAG_HZ_PER_MHZ * (uint64_t)cfg->l * cfg->size *
                                 DIAG_BITS_PER_BYTE / (cfg->rate_limit * DIAG_BPS_PER_GBPS));
}

/* exchange a sync tag on all pair links */
static int diag_sync_all(const diag_config_t *cfg, const char *tag, int timeout_ms)
{
    for (uint32_t i = 0; i < cfg->pair_num; i++) {
        if (diag_sync_time_timeout(cfg, i, tag, timeout_ms) != 0) {
            return -1;
        }
    }
    return 0;
}

/* warmup round: post + collect, no verify / no stats */
static int diag_warmup(diag_res_t *res, const diag_config_t *cfg, bool is_client)
{
    uint32_t bad = 0;

    if (is_client) {
        return diag_data_send_round(res, cfg, 0, &bad);
    }
    if (cfg->op == DIAG_OP_WRITE) {
        return diag_data_recv_round(res, cfg, 0, &bad);
    }
    return 0;
}

/* return true when the peer sent an exit signal or closed its connection */
static bool diag_peer_wants_exit(const diag_config_t *cfg)
{
    for (uint32_t p = 0; p < cfg->pair_num; p++) {
        int pr = diag_comm_poll(cfg, p, 0);

        if (pr < 0) {
            DIAG_ERROR("urma_diag: poll pair[%u] failed\n", p);
            return true;
        }
        if (pr == 0) {
            continue;
        }
        char buf[1];
        /* Peek, don't consume: other control-plane bytes (e.g. the "end" sync
         * tag sent by a read-mode server) must reach diag_sync_data intact. */
        ssize_t n = diag_comm_peek(cfg, p, buf, sizeof(buf));

        if (n == 0) {
            DIAG_ERROR("urma_diag: peer closed connection\n");
            return true;
        }
        if (n > 0 && buf[0] == DIAG_EXIT_CMD) {
            (void)diag_comm_recv(cfg, p, buf, sizeof(buf)); /* consume the exit byte */
            return true;
        }
    }
    return false;
}

/* post/collect one round of the data path; report send-side CQE errors */
static int diag_transfer_round(diag_res_t *res, const diag_config_t *cfg, bool is_client,
                               uint32_t round, uint32_t *send_bad)
{
    *send_bad = 0;

    if (is_client) {
        return diag_data_send_round(res, cfg, round, send_bad);
    }
    if (cfg->op == DIAG_OP_WRITE) {
        /* recv-side CQE errors are reported like send-side ones (M1) */
        return diag_data_recv_round(res, cfg, round, send_bad);
    }
    return 0;
}

/* Ctrl-C / abnormal exit notification (design §11, aligned with the perftest
 * notify_peer_exit): one 'Q' per control connection. The peer honours it at
 * its next round boundary; a peer still inside a round sees EOF right after
 * (the sockets are closed by the caller) instead of waiting for a result. */
static void diag_notify_peer_exit(const diag_config_t *cfg)
{
    char cmd = DIAG_EXIT_CMD;

    for (uint32_t i = 0; i < cfg->pair_num; i++) {
        (void)diag_comm_send(cfg, i, &cmd, sizeof(cmd));
    }
}

/* drive one full round: transfer + (write) result exchange + verify + stats.
 *
 * Every write-mode round ends with exactly one result exchange, also when the
 * data path failed or was interrupted: the peers therefore stay in lockstep
 * (no 300 s barrier stall after a poll timeout) and each side learns why the
 * other one failed or stopped.
 *
 * Returns 0: round done, continue with the next round;
 *         1: the peer reported a fatal error / that it stopped -> stop too;
 *        -1: local fatal error or control plane lost.
 */
static int diag_run_round(diag_res_t *res, const diag_config_t *cfg, diag_stats_t *stats,
                          bool is_client, uint32_t round, uint64_t *has_err,
                          uint64_t *total_bit_errors, uint64_t *done_rounds)
{
    diag_verify_result_t local, peer;
    uint64_t t_post = get_cycles();
    uint64_t t_done;
    uint32_t send_bad = 0;
    bool local_fatal = false;
    bool round_failed = false;
    int tr;

    memset(&local, 0, sizeof(local));
    /* peer is only filled by the write-mode result exchange below; read mode
     * has no exchange, so it must start zeroed (peer.status stays OK). */
    memset(&peer, 0, sizeof(peer));
    local.round = round;

    tr = diag_transfer_round(res, cfg, is_client, round, &send_bad);
    t_done = get_cycles();

    local.cqe_err = send_bad;
    if (tr == DIAG_ROUND_STOPPED) {
        diag_set_failed(&local, DIAG_FAIL_STOPPED);
    } else if (tr == DIAG_ROUND_FAIL) {
        if (send_bad > 0 && !cfg->enable_err_continue) {
            /* default CR error policy (aligned with perftest): fail this round
             * and stop the test once the peer has been told */
            diag_set_failed(&local, DIAG_FAIL_FATAL);
            local_fatal = true;
        } else {
            diag_set_failed(&local, DIAG_FAIL_POLL_TIMEOUT);
        }
    } else if (tr != 0) {
        diag_set_failed(&local, DIAG_FAIL_FATAL);
        local_fatal = true;
    }

    if (cfg->op == DIAG_OP_WRITE) {
        /* the landing side verifies only when its own data path completed */
        if (!is_client && local.status != DIAG_ROUND_FAILED) {
            diag_check_landing(res, cfg, round, &local);
        }
        for (uint32_t i = 0; i < cfg->pair_num; i++) {
            if (diag_sync_data(cfg, i, (int)sizeof(local), (char *)&local, (char *)&peer) != 0) {
                return -1;
            }
        }
        if (is_client) {
            diag_print_result(&peer, "recv");
            *total_bit_errors += peer.err_cnt;
            if (local.status == DIAG_ROUND_FAILED) {
                diag_print_result(&local, "send");
            } else {
                diag_print_cqe_err(round, local.cqe_err, "send");
            }
        }
        round_failed = (local.status != DIAG_ROUND_OK) || (peer.status != DIAG_ROUND_OK) ||
                       local.cqe_err > 0 || peer.cqe_err > 0;
    } else if (is_client) {
        /* read: no per-round exchange, the client verifies locally */
        if (local.status != DIAG_ROUND_FAILED) {
            diag_check_landing(res, cfg, round, &local);
        }
        diag_print_result(&local, "read");
        *total_bit_errors += local.err_cnt;
        round_failed = (local.status != DIAG_ROUND_OK) || local.cqe_err > 0;
    }

    if (round_failed) {
        (*has_err)++;
    }
    /* counted together with has_err so done_rounds >= has_err always holds */
    (*done_rounds)++;
    /* only a completed data path contributes to the bandwidth statistics */
    if (is_client && tr == 0) {
        diag_stats_add_round(stats, t_post, t_done, (uint64_t)cfg->l * cfg->jettys);
    }
    if (peer.status == DIAG_ROUND_FAILED &&
        (peer.reason == DIAG_FAIL_FATAL || peer.reason == DIAG_FAIL_STOPPED)) {
        return 1;
    }
    if (local_fatal) {
        return -1;
    }
    return 0;
}

/* print bandwidth report and the per-round pass/fail summary (client only) */
static void diag_report(const diag_stats_t *stats, const diag_config_t *cfg, bool is_client,
                        uint64_t has_err, uint64_t total_bit_errors, uint64_t done_rounds)
{
    if (!is_client) {
        return;
    }
    diag_stats_report(stats, cfg);
    if (has_err > 0) {
        DIAG_QUIET("urma_diag: %llu/%llu rounds passed, %llu failed round(s), %llu bit error(s)\n",
                   (unsigned long long)(done_rounds - has_err),
                   (unsigned long long)done_rounds,
                   (unsigned long long)has_err,
                   (unsigned long long)total_bit_errors);
    }
}

/* run head sync, warmup, the data-plane rounds, tail sync, and report */
static int diag_run(diag_config_t *cfg, diag_res_t *res, diag_stats_t *stats, bool is_client,
                    uint64_t *has_err, uint64_t *total_bit_errors, uint64_t *done_rounds)
{
    int ret = DIAG_EXIT_OK;
    bool peer_stopped = false;

    if (diag_sync_all(cfg, "start", DIAG_SYNC_TIMEOUT_MS) != 0) {
        return 1;
    }
    /* also measures/caches cpu_mhz here, before the first timed round */
    diag_setup_rate_limit(cfg);

    if (cfg->warm_up) {
        if (diag_warmup(res, cfg, is_client) != 0) {
            ret = 1;
            goto out;
        }
        /* barrier: both sides must finish the warmup before the timed rounds */
        if (diag_sync_all(cfg, "warm", DIAG_SYNC_TIMEOUT_MS) != 0) {
            ret = 1;
            goto out;
        }
    }

    for (uint64_t round = 0; round < cfg->iters && !g_diag_stop; round++) {
        /* read mode server has no data path, only head/tail sync */
        if (!is_client && cfg->op == DIAG_OP_READ) {
            break;
        }
        if (diag_peer_wants_exit(cfg)) {
            peer_stopped = true;
            break;
        }
        int r = diag_run_round(res, cfg, stats, is_client, (uint32_t)round, has_err,
                               total_bit_errors, done_rounds);

        if (r == 1) {
            peer_stopped = true;
            break;
        }
        if (r == -1) {
            ret = 1;
            break;
        }
    }

out:
    if (g_diag_stop) {
        DIAG_QUIET("urma_diag: interrupted, exiting\n");
        ret = 1;
    } else if (peer_stopped) {
        DIAG_QUIET("urma_diag: peer stopped the test, exiting\n");
        ret = 1;
    } else if (ret == DIAG_EXIT_OK) {
        /* normal completion: only now the tail sync (a peer that left early
         * would otherwise be waited for forever) */
        if (diag_sync_all(cfg, "end", DIAG_SYNC_TIMEOUT_INF) != 0) {
            ret = 1;
        }
    }

    /* leaving before the peer: say so explicitly (design §11). At a round
     * boundary the single 'Q' is unambiguous because the per-round result
     * exchange keeps the stream empty in between. */
    if ((g_diag_stop || ret != DIAG_EXIT_OK) && cfg->op == DIAG_OP_WRITE) {
        diag_notify_peer_exit(cfg);
    }
    diag_report(stats, cfg, is_client, *has_err, *total_bit_errors, *done_rounds);
    return ret;
}

int main(int argc, char *argv[])
{
    diag_config_t cfg;
    diag_res_t res;
    diag_stats_t stats;
    bool is_client;
    int ret = DIAG_EXIT_OK;
    uint64_t has_err = 0;
    uint64_t total_bit_errors = 0;
    uint64_t done_rounds = 0;

    if (diag_parse_args(argc, argv, &cfg) != 0) {
        return 1;
    }
    is_client = (cfg.server_ip != NULL);
    /* install the handler before the lengthy setup (1 GiB allocations, memory
     * registration, TCP handshake) so an early Ctrl-C still reaches cleanup */
    (void)signal(SIGINT, catch_sigint);
    memset(&res, 0, sizeof(res));

    if (diag_ctrl_establish(&cfg) != 0) {
        ret = 1;
        goto clean_cfg;
    }
    if (diag_ctrl_handshake(&cfg) != 0 || diag_check_remote_cfg(&cfg) != 0) {
        ret = 1;
        goto close_ctrl;
    }
    if (diag_res_create(&res, &cfg) != 0) {
        ret = 1;
        goto close_ctrl;
    }
    if (diag_fill_pattern(&res, &cfg) != 0 || diag_prepost_recv(&res, &cfg, is_client) != 0) {
        ret = 1;
        goto destroy_res;
    }

    diag_stats_init(&stats);

    ret = diag_run(&cfg, &res, &stats, is_client, &has_err, &total_bit_errors, &done_rounds);
    (void)signal(SIGINT, SIG_DFL);

destroy_res:
    diag_res_destroy(&res, &cfg);
close_ctrl:
    diag_ctrl_close();
clean_cfg:
    diag_destroy_cfg(&cfg);
    if (ret == DIAG_EXIT_OK && has_err > 0) {
        ret = DIAG_EXIT_DATA_ERR;
    }
    return ret;
}
