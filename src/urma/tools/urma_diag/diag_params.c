/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Description: urma_diag parameter parsing and local validation
 * Author: qianguoxin
 * Create: 2026-12-07
 * Note:
 * History: 2026-12-07   create file
 */

#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "diag.h"
#include "diag_ctrl.h"
#include "diag_params.h"

/* transport mode index range: 0=RM 1=RC 2=UM (mapped to URMA_TM_* via 1<<idx) */
#define DIAG_TRANS_MODE_MAX_IDX (2)
/* size suffix byte multipliers (1024-based) */
#define DIAG_SIZE_KIB (1ULL << 10)
#define DIAG_SIZE_MIB (1ULL << 20)
#define DIAG_SIZE_GIB (1ULL << 30)
/* long-option enum base (avoid colliding with single-char options) */
#define DIAG_OPT_BASE (1000)

static const char *g_bw_unit_names[DIAG_BW_UNIT_NUM] = {
    [DIAG_BW_KIB] = "KiB",
    [DIAG_BW_MIB] = "MiB",
    [DIAG_BW_GIB] = "GiB",
    [DIAG_BW_KB] = "KB",
    [DIAG_BW_MB] = "MB",
    [DIAG_BW_GB] = "GB",
};

static int parse_bw_unit(const char *name, diag_bw_unit_t *unit)
{
    for (uint32_t i = 0; i < DIAG_BW_UNIT_NUM; i++) {
        if (strcmp(name, g_bw_unit_names[i]) == 0) {
            *unit = (diag_bw_unit_t)i;
            return 0;
        }
    }
    return -1;
}

static int parse_op(const char *name, diag_op_t *op)
{
    if (strcmp(name, "write") == 0) {
        *op = DIAG_OP_WRITE;
        return 0;
    }
    if (strcmp(name, "read") == 0) {
        *op = DIAG_OP_READ;
        return 0;
    }
    return -1;
}

/* parse an IPv4 address into the IPv6-mapped raw form (aligned with perftest) */
static int str_to_ip(const char *str_ip, diag_net_addr_t *ip)
{
    if (str_ip == NULL || ip == NULL) {
        return -1;
    }
    if (inet_pton(AF_INET, str_ip, &ip->in4.addr) > 0) {
        ip->in4.resv = 0;
        ip->in4.prefix = 0;
        return 0;
    }
    return -1;
}

/* parse size with optional K/M/G suffix (1024-based), e.g. 256M, 1G, 268435456 */
static int parse_size(const char *str, uint32_t *out)
{
    char *end = NULL;
    unsigned long long v;
    uint64_t mult = 1;
    uint64_t result;

    if (str == NULL || *str == '\0' || *str == '-' || *str == '+') {
        return -1;
    }
    /* base 10: "010" is 10 bytes, not octal 8 */
    errno = 0;
    v = strtoull(str, &end, 10);
    if (errno != 0 || end == str) {
        return -1;
    }

    switch (*end) {
        case '\0':
            break;
        case 'K':
        case 'k':
            mult = DIAG_SIZE_KIB;
            end++;
            break;
        case 'M':
        case 'm':
            mult = DIAG_SIZE_MIB;
            end++;
            break;
        case 'G':
        case 'g':
            mult = DIAG_SIZE_GIB;
            end++;
            break;
        default:
            return -1;
    }

    if (*end == 'i' || *end == 'I') {
        end++;
    }
    if (*end == 'B' || *end == 'b') {
        end++;
    }
    if (*end != '\0') {
        return -1;
    }

    /* the final value must fit in uint32, which also rules out any overflow
     * of the multiplication below */
    if (v > UINT32_MAX) {
        return -1;
    }
    result = (uint64_t)v * mult;
    if (result > UINT32_MAX) {
        return -1;
    }
    *out = (uint32_t)result;
    return 0;
}

static void usage(const char *argv0)
{
    DIAG_QUIET(
        "Usage: %s [options]\n"
        "  urma_diag: URMA data-path integrity diagnostic tool\n"
        "\n"
        "Operation:\n"
        "  --op <write|read>        operation, default write\n"
        "\n"
        "Device / connection:\n"
        "  -d, --dev <name>         UB device name (required)\n"
        "  -S, --server <addr>      server address; absent = server role\n"
        "  -P, --port <port>        TCP control port, default 21115\n"
        "  --eid_idx <idx>          device EID index, default 0\n"
        "  --jetty_id <id>          jetty id, default 0 (auto)\n"
        "  --enable_ipv6            use IPv6 for control plane\n"
        "  --bind_ip <ip>           bind local ip (client, multi-nic)\n"
        "\n"
        "Traffic:\n"
        "  -n, --iters <n>          rounds (>= 1), default 4\n"
        "  -l, --jfs_post_list <n>  post list of send WQEs (in-flight WR), default 4\n"
        "  -J, --jettys <n>         jettys, default 1\n"
        "  -s, --size <size>        per-WR payload, K/M/G suffix, default 16MiB\n"
        "  -Q, --cq_mod <n>         CQE grouping, default 1\n"
        "  -p, --trans_mode <mode>  0=RM 1=RC 2=UM(rejected), default 0\n"
        "  -T, --jfs_depth <n>      send queue depth, default 128\n"
        "  -C, --jfc_depth <n>      completion queue depth, default 4096\n"
        "  -w, --warm_up            enable warmup round\n"
        "  --rate_limit <rate>      rate limit in Gbps (> 0)\n"
        "\n"
        "Queue / reliability:\n"
        "  -c, --jfc_inline         enable jfc inline\n"
        "  -e, --use_jfce           use jfc event (wait/ack/rearm)\n"
        "  -L, --lock_free          jetty/jfc lock-free\n"
        "  -j, --share_jfr <bool>   share jfr across jettys\n"
        "  --jettys_pre_jfr <n>     jettys per shared jfr\n"
        "  -E, --err_timeout <n>    error timeout, default typical\n"
        "  -O, --priority <n>       jetty priority 0-15, default 0\n"
        "  --wait_jfc_timeout <ms>  jfce wait timeout, default 1000 (capped to the poll timeout)\n"
        "  --error_suspend          enable jfs error suspend\n"
        "  --enable_err_continue    keep polling on CR error (default: fail the round and stop)\n"
        "  --sge_num <n>            SGE per WR, default 1\n"
        "\n"
        "Pattern:\n"
        "  --pattern_index <1-4>    1/2=4KiB table, 3=PRBS31, 4=custom str\n"
        "  --pattern_seed <n>       PRBS31 seed\n"
        "  --pattern_str <s>        custom string (pattern_index=4)\n"
        "\n"
        "Multi-pair:\n"
        "  --pair_num <n>           multi-pair connection count\n"
        "  --seg_pre_jetty          independent segment per jetty\n"
        "\n"
        "Memory:\n"
        "  --hugepage_size <size>   huge page size: 2MB, 1GB or ANY\n"
        "  --page_size <size>       page size, default 4096\n"
        "\n"
        "TP / UBoE:\n"
        "  --tp_aware               TP-aware connection\n"
        "  --tp_reuse               reuse TP in RM mode\n"
        "  --ctp                    use CTP\n"
        "  -u, --uboe               enable UBoE\n"
        "  --sip <ip>               source ip (uboe)\n"
        "  --dip <ip>               dest ip (uboe)\n"
        "  --dscp <dscp>            dscp (uboe)\n"
        "  --vlan <id>              vlan id (uboe)\n"
        "  --sl <sl>                service level\n"
        "\n"
        "Reserved (no effect currently):\n"
        "  --retry_num <n>          retry num (user_tp)\n"
        "  --ack_timeout <n>        ack timeout (user_tp)\n"
        "  --oor_en                 out-of-order (user_tp)\n"
        "  --spray_en               multipathing (user_tp/uboe)\n"
        "  --cc_en                  congestion control (user_tp)\n"
        "  --cc_alg <n>             cc algorithm (user_tp)\n"
        "\n"
        "Output:\n"
        "  --bw_unit <unit>         KiB/MiB/GiB/KB/MB/GB, default MiB\n"
        "\n"
        "Misc:\n"
        "  -h, --help               this help\n"
        "  -V, --version            show version\n"
        "  -v, --verbose            increase log level (repeatable)\n",
        argv0);
}

static void init_cfg(diag_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->op = DIAG_OP_WRITE;
    cfg->port = DIAG_DEF_PORT;
    cfg->eid_idx = 0;
    cfg->jetty_id = 0;
    cfg->iters = DIAG_DEF_ITERS;
    cfg->l = DIAG_DEF_JFS_POST_LIST;
    cfg->jettys = DIAG_DEF_JETTYS;
    cfg->size = DIAG_DEF_SIZE;
    cfg->cq_mod = DIAG_DEF_CQ_MOD;
    cfg->trans_mode = URMA_TM_RM;
    cfg->jfs_depth = DIAG_DEF_JFS_DEPTH;
    cfg->jfc_depth = DIAG_DEF_JFC_DEPTH;
    cfg->warm_up = false;
    cfg->bw_unit = DIAG_BW_MIB;
    cfg->pattern.pattern_index = DIAG_DEF_PATTERN_IDX;
    cfg->pattern.pattern_seed = 0;
    cfg->pattern.pattern_str = NULL;
    cfg->pair_num = 1;
    cfg->pair_flag = false;
    cfg->seg_pre_jetty = false;
    cfg->enable_ipv6 = false;
    cfg->page_size = DIAG_DEF_PAGE_SIZE;
    cfg->use_huge_page = false;
    cfg->tp_aware = false;
    cfg->use_ctp = false;
    cfg->uboe = false;
    cfg->jfc_inline = false;
    cfg->use_jfce = false;
    cfg->lock_free = false;
    cfg->sge_num = 1;
    cfg->enable_err_continue = false;
    cfg->share_jfr = false;
    cfg->jettys_pre_jfr = 0; /* resolved in check_local_cfg (after -J / --pair_num) */
    cfg->err_timeout = URMA_TYPICAL_ERR_TIMEOUT;
    cfg->priority = 0;
    cfg->wait_jfc_timeout = DIAG_DEF_WAIT_JFC_TIMEOUT;
    cfg->error_suspend = false;
    cfg->tp_reuse = false;
    cfg->retry_num = DIAG_DEF_RETRY_NUM;
    cfg->ack_timeout = DIAG_DEF_ACK_TIMEOUT;
    cfg->oor_en = false;
    cfg->spray_en = false;
    cfg->cc_en = false;
    cfg->cc_alg = 0;
    cfg->is_rate_limit = false;
    cfg->rate_limit = 0;
    cfg->gap_cycles = 0;
}

void diag_destroy_cfg(diag_config_t *cfg)
{
    if (cfg == NULL) {
        return;
    }
    free(cfg->server_ip);
    free(cfg->bind_ip);
    free((char *)cfg->pattern.pattern_str);
    cfg->server_ip = NULL;
    cfg->bind_ip = NULL;
    cfg->pattern.pattern_str = NULL;
}

int diag_check_local_cfg(diag_config_t *cfg)
{
    if (cfg->dev_name[0] == '\0') {
        DIAG_ERROR("urma_diag: missing required -d/--dev\n");
        return -1;
    }
    if (cfg->size == 0) {
        DIAG_ERROR("urma_diag: size must be > 0\n");
        return -1;
    }
    if (cfg->page_size == 0 || (cfg->page_size & (cfg->page_size - 1)) != 0) {
        DIAG_ERROR("urma_diag: page_size must be a power of two\n");
        return -1;
    }
    if (cfg->size % cfg->page_size != 0) {
        /* per-WR stride uses ALIGN(size, page); a non-aligned size would leave
         * holes between WRs and break fill/verify (which walk contiguously). */
        DIAG_ERROR("urma_diag: size must be a multiple of page_size (%llu)\n",
                   (unsigned long long)cfg->page_size);
        return -1;
    }
    if (cfg->jettys == 0) {
        DIAG_ERROR("urma_diag: jettys must be > 0\n");
        return -1;
    }
    if (cfg->pair_num == 0) {
        DIAG_ERROR("urma_diag: pair_num must be > 0\n");
        return -1;
    }
    if (cfg->l == 0) {
        DIAG_ERROR("urma_diag: l must be > 0\n");
        return -1;
    }
    if (cfg->iters == 0) {
        DIAG_ERROR("urma_diag: iters must be > 0\n");
        return -1;
    }
    if (cfg->l > cfg->jfs_depth) {
        DIAG_ERROR("urma_diag: l > jfs_depth\n");
        return -1;
    }
    if (cfg->cq_mod == 0 || cfg->l % cfg->cq_mod != 0) {
        DIAG_ERROR("urma_diag: l %% cq_mod != 0\n");
        return -1;
    }
    if (cfg->sge_num == 0 || cfg->size % cfg->sge_num != 0) {
        DIAG_ERROR("urma_diag: size %% sge_num != 0\n");
        return -1;
    }
    if (cfg->l / cfg->cq_mod > cfg->jfc_depth) {
        DIAG_ERROR("urma_diag: l/cq_mod > jfc_depth\n");
        return -1;
    }
    if (cfg->cq_mod > cfg->jfs_depth) {
        DIAG_ERROR("urma_diag: cq_mod > jfs_depth\n");
        return -1;
    }
    if (cfg->trans_mode == URMA_TM_UM) {
        DIAG_ERROR("urma_diag: UM transport mode not supported\n");
        return -1;
    }
    if (cfg->pattern.pattern_index < DIAG_PATTERN_BASE_A ||
        cfg->pattern.pattern_index > DIAG_PATTERN_STR) {
        DIAG_ERROR("urma_diag: pattern_index must be 1..4\n");
        return -1;
    }
    if (cfg->pattern.pattern_index == DIAG_PATTERN_STR &&
        (cfg->pattern.pattern_str == NULL || cfg->pattern.pattern_str[0] == '\0')) {
        DIAG_ERROR("urma_diag: pattern_index=4 requires --pattern_str\n");
        return -1;
    }
    if (cfg->pattern.pattern_index == DIAG_PATTERN_STR) {
        cfg->pattern.pattern_str_len = (uint32_t)strlen(cfg->pattern.pattern_str);
    }
    if (cfg->use_ctp && (cfg->uboe || cfg->enable_sl)) {
        DIAG_ERROR("urma_diag: --ctp is incompatible with --uboe/--sl\n");
        return -1;
    }
    if (cfg->uboe && (!cfg->uboe_sip || !cfg->uboe_dip)) {
        DIAG_ERROR("urma_diag: --uboe requires --sip and --dip\n");
        return -1;
    }
    if (cfg->pair_flag) {
        cfg->jettys = cfg->pair_num;
        if (!cfg->seg_pre_jetty) {
            DIAG_ERROR("urma_diag: --pair_num requires --seg_pre_jetty\n");
            return -1;
        }
    }
    if (cfg->jettys > 1 && !cfg->seg_pre_jetty) {
        DIAG_ERROR("urma_diag: multiple jettys requires --seg_pre_jetty\n");
        return -1;
    }
    if (cfg->jetty_id != 0 && cfg->jettys > 1) {
        DIAG_ERROR("urma_diag: --jetty_id with multiple jettys not supported\n");
        return -1;
    }
    if (cfg->jettys_pre_jfr == 0) {
        cfg->jettys_pre_jfr = cfg->jettys;
    }
    if (cfg->jettys % cfg->jettys_pre_jfr != 0) {
        DIAG_ERROR("urma_diag: jettys must be a multiple of jettys_pre_jfr\n");
        return -1;
    }
    return 0;
}

enum {
    DIAG_OPT_OP = DIAG_OPT_BASE,
    DIAG_OPT_EID_IDX,
    DIAG_OPT_JETTY_ID,
    DIAG_OPT_BW_UNIT,
    DIAG_OPT_PATTERN_INDEX,
    DIAG_OPT_PATTERN_SEED,
    DIAG_OPT_PATTERN_STR,
    DIAG_OPT_PAIR_NUM,
    DIAG_OPT_SEG_PRE_JETTY,
    DIAG_OPT_ENABLE_IPV6,
    DIAG_OPT_BIND_IP,
    DIAG_OPT_HUGEPAGE_SIZE,
    DIAG_OPT_PAGE_SIZE,
    DIAG_OPT_TP_AWARE,
    DIAG_OPT_CTP,
    DIAG_OPT_SIP,
    DIAG_OPT_DIP,
    DIAG_OPT_DSCP,
    DIAG_OPT_VLAN,
    DIAG_OPT_SL,
    DIAG_OPT_UBOE,
    DIAG_OPT_INJECT,
    DIAG_OPT_SGE_NUM,
    DIAG_OPT_ENABLE_ERR_CONTINUE,
    DIAG_OPT_JETTYS_PRE_JFR,
    DIAG_OPT_RATE_LIMIT,
    DIAG_OPT_WAIT_JFC_TIMEOUT,
    DIAG_OPT_ERROR_SUSPEND,
    DIAG_OPT_TP_REUSE,
    DIAG_OPT_RETRY_NUM,
    DIAG_OPT_ACK_TIMEOUT,
    DIAG_OPT_OOR_EN,
    DIAG_OPT_SPRAY_EN,
    DIAG_OPT_CC_EN,
    DIAG_OPT_CC_ALG,
};

