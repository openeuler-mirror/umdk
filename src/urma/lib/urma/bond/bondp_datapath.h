/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 * Description: Bond datapth ops header file
 * Author: Ma Chuan
 * Create: 2025-02-12
 * Note:
 * History: 2025-02-12   Create File
 */

#ifndef BONDP_DATAPATH_H
#define BONDP_DATAPATH_H

#include "urma_types.h"
#include "urma_ubagg.h"

#ifdef __cplusplus
extern "C" {
#endif

struct bondp_comp;
struct jfs_wr_entry;

int bondp_resend_jfs_wr(struct bondp_comp *bdp_comp, struct jfs_wr_entry *wr_entry,
                        uint32_t send_idx, uint32_t target_idx);

/* Called after successful deletion, before the replacement path is enabled.
 * Takes send_lock internally. */
void bondp_resend_remaining_wrs(struct bondp_comp *comp, uint32_t old_send_idx);

/* Replay WRs parked on the cold_pending queue after a COLD pjetty has been
 * promoted to HOT. Takes send_lock internally; caller must not hold it. */
void bondp_coldhot_replay_pending(struct bondp_comp *bdp_comp);

/* Park every in-flight WR sent on send_idx onto the cold_pending queue so it
 * can be replayed on another HOT pjetty before this one is deleted. Takes
 * send_lock internally; caller must not hold it. */
void bondp_coldhot_pending_idx(struct bondp_comp *bdp_comp, uint32_t send_idx);

/* Pure validation of a caller-provided wr hint (no context involved): version,
 * size and mask bits (the reserved words are not enforced). A zero mask keeps
 * the bond scheduling; a non-zero mask must name one side with all three
 * sub-fields set. Pass is_send = true for the send interfaces (dst side),
 * false for recv (src side). Exported for unit tests; not a public API. */
urma_status_t bondp_check_wr_hint(const bondp_wr_hint_t *hint, bool is_send);

urma_status_t bondp_post_jetty_send_wr_sched(urma_jetty_t *jetty, urma_jfs_wr_t *wr, urma_jfs_wr_t **bad_wr);
urma_status_t bondp_post_jfs_wr_sched(urma_jfs_t *jfs, urma_jfs_wr_t *wr, urma_jfs_wr_t **bad_wr);

urma_status_t bondp_post_jetty_recv_wr_sched(urma_jetty_t *jetty, urma_jfr_wr_t *wr, urma_jfr_wr_t **bad_wr);
urma_status_t bondp_post_jfr_wr_sched(urma_jfr_t *jfr, urma_jfr_wr_t *wr, urma_jfr_wr_t **bad_wr);

int bondp_poll_jfc(urma_jfc_t *jfc, int cr_cnt, urma_cr_t *cr);
int bondp_flush_jetty(urma_jetty_t *jetty, int cr_cnt, urma_cr_t *cr);

#ifdef __cplusplus
}
#endif
#endif // BONDP_DATAPATH_H
