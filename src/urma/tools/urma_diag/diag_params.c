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

