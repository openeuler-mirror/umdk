/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Description: urma_diag resource management (context/jetty/seg/buffer/WR)
 * Author: qianguoxin
 * Create: 2026-12-07
 * Note:
 * History: 2026-12-07   create file
 */

#ifndef DIAG_RES_H
#define DIAG_RES_H

#include "urma_api.h"

#include "diag_params.h"

typedef struct diag_tp_info {
    uint64_t tp_handle;
    uint32_t psn;
} diag_tp_info_t;

/* per-jetty send and recv completion queue pairs are independent (3.1) */
typedef struct diag_res {
    urma_context_t *urma_ctx;
    urma_eid_t eid;
    urma_device_attr_t dev_attr;

    urma_jetty_t **jetty;   /* jetty[i], duplex */
    urma_jfc_t **jfc_s;     /* send completion queue per jetty */
    urma_jfc_t **jfc_r;     /* recv completion queue per jetty */
    urma_jfce_t **jfce_s;   /* send completion event (use_jfce) */
    urma_jfce_t **jfce_r;   /* recv completion event (use_jfce) */
    urma_jfr_t **jfr;       /* shared jfr (share_jfr mode) */
    bool share_jfr;         /* all jetties share one jfr/jfc (UB dev forces this) */
    uint32_t jetty_num;
    uint32_t jfr_num;
    uint32_t recv_jfc_num;  /* number of jfc_r/jfce_r actually allocated */

    void **local_buf;       /* local data buffer per jetty */
    bool *local_buf_is_huge; /* per-jetty flag: buffer came from ub_hugemalloc */
    urma_target_seg_t **local_tseg;
    uint64_t buf_size;      /* per-WR payload size, aligned */
    uint64_t per_wr_size;   /* ALIGN(size, page) address stride */
    uint64_t buf_len;       /* per-jetty buffer length */

    urma_seg_t *remote_seg;             /* peer data seg descriptor */
    urma_jetty_id_t *remote_jetty_id;   /* peer jetty ids */
    urma_target_seg_t **import_tseg;    /* imported peer segs */
    urma_target_jetty_t **import_tjetty;/* imported peer jetties */

    urma_tp_info_t *tp_info;        /* per-jetty tp info (tp_aware/ctp/uboe) */
    diag_tp_info_t *local_tp_info;  /* exchanged rtp tp handle + psn */
    diag_tp_info_t *remote_tp_info;

    urma_jfs_wr_t *jfs_wr;  /* pre-built WR list */
    urma_sge_t *jfs_sge;    /* pre-built SGE array */
    urma_jfr_wr_t *jfr_wr;  /* recv WR (write mode, imm) */
    urma_sge_t *jfr_sge;
    uint64_t *recv_ccnt;    /* per-jetty cumulative recv CQE count (ring index) */
    uint32_t *recv_got;     /* share_jfr: per-jetty fresh recv CQE count of the current round */
    uint32_t *send_deficit; /* per-jetty CQEs left outstanding by a timed-out round */
} diag_res_t;

int diag_res_create(diag_res_t *res, const diag_config_t *cfg);
void diag_res_destroy(diag_res_t *res, const diag_config_t *cfg);

/* pre-build l WRs + SGEs per jetty (write: WRITE_IMM, read: READ) */
int diag_res_prepare_wr(diag_res_t *res, const diag_config_t *cfg);

/* write mode: post cnt recv WRs on jetty to receive WRITE_IMM imm */
int diag_res_post_recv(diag_res_t *res, const diag_config_t *cfg, uint32_t jetty, int cnt);

#endif
