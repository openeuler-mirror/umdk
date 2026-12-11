/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Description: urma_diag parameters and configuration
 * Author: qianguoxin
 * Create: 2026-12-07
 * Note:
 * History: 2026-12-07   create file
 */

#ifndef DIAG_PARAMS_H
#define DIAG_PARAMS_H

#include <stdbool.h>
#include <stdint.h>

#include "urma_types.h"
#include "ub_util.h"

#include "diag.h"
#include "diag_pattern.h"

#define DIAG_DEF_PORT        (21115)
#define DIAG_DEF_JFS_DEPTH   (128)
#define DIAG_DEF_JFC_DEPTH   (4096)
#define DIAG_DEF_JETTYS      (1)
#define DIAG_DEF_ITERS       (4)
#define DIAG_DEF_CQ_MOD      (1)
#define DIAG_DEF_SIZE        (16 * 1024 * 1024) /* 16 MiB */
#define DIAG_DEF_PAGE_SIZE   (4096)
#define DIAG_DEF_PATTERN_IDX (1)
#define DIAG_DEF_JFS_POST_LIST    (4)    /* in-flight WR per jetty (-l) */
#define DIAG_DEF_WAIT_JFC_TIMEOUT (1000) /* ms */
#define DIAG_DEF_RETRY_NUM        (7)
#define DIAG_DEF_ACK_TIMEOUT      (15)

/* bandwidth unit (aligned with perftest) */
typedef enum diag_bw_unit {
    DIAG_BW_KIB = 0,
    DIAG_BW_MIB,
    DIAG_BW_GIB,
    DIAG_BW_KB,
    DIAG_BW_MB,
    DIAG_BW_GB,
    DIAG_BW_UNIT_NUM,
} diag_bw_unit_t;

typedef struct diag_bw_unit_desc {
    const char *name;
    uint64_t bytes_per_unit;
} diag_bw_unit_desc_t;

const diag_bw_unit_desc_t *diag_get_bw_unit(diag_bw_unit_t unit);

typedef union diag_net_addr {
    uint8_t raw[URMA_IP_ADDR_BYTES]; /* Network Order */
    struct {
        uint64_t resv;   /* IPv4: 0 */
        uint32_t prefix; /* IPv4: 0 */
        uint32_t addr;   /* IPv4: network-order address */
    } in4;
} diag_net_addr_t;

/* runtime configuration, exchanged with peer */
typedef struct diag_config {
    diag_op_t op;                 /* write/read */
    uint32_t size;                /* -s, per-WR payload bytes */
    uint32_t l;                   /* -l, in-flight WR per jetty */
    uint32_t jettys;              /* -J */
    uint64_t iters;               /* -n, rounds */
    uint32_t cq_mod;              /* -Q */
    urma_transport_mode_t trans_mode; /* -p */
    uint32_t jfs_depth;           /* -T */
    uint32_t jfc_depth;           /* -C */
    uint32_t eid_idx;             /* --eid_idx */
    uint32_t jetty_id;            /* --jetty_id */
    diag_pattern_cfg_t pattern;   /* --pattern_index/seed/str */
    diag_bw_unit_t bw_unit;       /* --bw_unit */

    /* local / identity fields (not exchanged) */
    char dev_name[URMA_MAX_NAME];
    char *server_ip;              /* client: peer ip; server: NULL */
    char *bind_ip;
    uint16_t port;
    bool enable_ipv6;
    bool warm_up;
    bool seg_pre_jetty;
    bool tp_aware;
    bool use_ctp;
    bool uboe;
    uint32_t pair_num;
    bool pair_flag;
    uint64_t page_size;
    urma_huge_page_size_t huge_page;
    bool use_huge_page;
    diag_net_addr_t sip;
    diag_net_addr_t dip;
    bool uboe_sip;
    bool uboe_dip;
    uint8_t dscp;
    uint16_t vlan_id;
    uint8_t sl;
    bool uboe_dscp;
    bool uboe_vlan;
    bool enable_sl;

    /* performance / reliability options */
    bool jfc_inline;              /* -c */
    bool use_jfce;                /* -e */
    bool lock_free;               /* -L */
    uint32_t sge_num;             /* --sge_num */
    bool enable_err_continue;     /* --enable_err_continue */
    bool share_jfr;               /* -j */
    uint32_t jettys_pre_jfr;      /* --jettys_pre_jfr */
    uint8_t err_timeout;          /* -E */
    uint8_t priority;             /* -O */
    int32_t wait_jfc_timeout;     /* --wait_jfc_timeout */
    bool error_suspend;           /* --error_suspend */
    bool tp_reuse;                /* --tp_reuse */

    /* user_tp-related options (reserved; spray_en also used by uboe) */
    uint32_t retry_num;           /* --retry_num */
    uint32_t ack_timeout;         /* --ack_timeout */
    bool oor_en;                  /* --oor_en */
    bool spray_en;                /* --spray_en */
    bool cc_en;                   /* --cc_en */
    uint32_t cc_alg;              /* --cc_alg */

    /* rate limiter */
    bool is_rate_limit;           /* --rate_limit */
    double rate_limit;
    uint64_t gap_cycles;

    /* test-only injection */
#ifdef DIAG_ENABLE_INJECT
    uint64_t inject_round[DIAG_MAX_BIT_ERRORS];  /* round to inject (inject once) */
    uint64_t inject_bitpos[DIAG_MAX_BIT_ERRORS]; /* absolute bit position */
    uint32_t inject_cnt;
#endif
} diag_config_t;

int diag_parse_args(int argc, char *argv[], diag_config_t *cfg);
void diag_destroy_cfg(diag_config_t *cfg);
int diag_check_local_cfg(diag_config_t *cfg);
int diag_check_remote_cfg(diag_config_t *cfg);

#endif
