/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 * Description: Bond provider cold/hot standby pjetty manager
 */

#ifndef BONDP_CP_COLDHOT_H
#define BONDP_CP_COLDHOT_H

#include <stdbool.h>
#include <stdint.h>

#include "bondp_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Lazily create the single global cold/hot manager thread. Idempotent. */
int bondp_coldhot_start(void);

/* Stop and destroy the global manager thread. Called on provider uninit. */
void bondp_coldhot_stop(void);

/* Post a fault event: the pjetty at pjetty_idx failed and must be removed, then
 * the highest-priority COLD candidate is promoted and pending WRs are replayed. */
int bondp_coldhot_post_fault(bondp_context_t *bdp_ctx, uint32_t vjetty_id, uint32_t pjetty_idx);

struct bondp_coldhot_event;

/* Allocate a FAULT event before setting the retirement barrier. The returned
 * event must be passed to bondp_coldhot_submit_event(). */
struct bondp_coldhot_event *bondp_coldhot_alloc_fault_event(
    bondp_context_t *bdp_ctx, uint32_t vjetty_id, uint32_t pjetty_idx);

/* Submit an event allocated by bondp_coldhot_alloc_fault_event(). Ownership is
 * transferred even when submission fails. */
int bondp_coldhot_submit_event(struct bondp_coldhot_event *event);

/* Post a failback event: the local path at pjetty_idx recovered. If it is a
 * higher-priority COLD candidate than the lowest-priority HOT, swap them. */
int bondp_coldhot_post_failback(bondp_context_t *bdp_ctx, uint32_t vjetty_id, uint32_t pjetty_idx);

/* Apply the current hot_pjetty_cnt of the vjetty (promote/demote to match). */
int bondp_coldhot_post_reconcile(bondp_context_t *bdp_ctx, uint32_t vjetty_id);

/* Drop pending events that reference bdp_ctx (context teardown). */
void bondp_coldhot_cancel_ctx(bondp_context_t *bdp_ctx);

/* True when at least one enabled pjetty of the component is in COLD state. */
bool bondp_coldhot_has_cold(const bondp_comp_t *bdp_comp);

/* Mark a pjetty as awaiting fault retirement. The caller must hold
 * comp->send_lock before exposing any in-flight WRs on cold_pending. */
void bondp_coldhot_mark_fault_retire(bondp_comp_t *bdp_comp, uint32_t pjetty_idx);

/* True while any pjetty of this vjetty is awaiting fault retirement. */
bool bondp_coldhot_has_fault_retire(const bondp_comp_t *bdp_comp);

/* True when another enabled slot can serve replay now or can be activated.
 * Callers racing the manager must hold comp->send_lock. */
bool bondp_coldhot_has_recovery_path(const bondp_comp_t *bdp_comp, uint32_t failed_idx);

/* Activate a COLD pjetty: create it if needed, then publish it as HOT.
 * Returns 0 on success. Caller must not hold send_lock. */
int bondp_coldhot_activate_cold(bondp_comp_t *bdp_comp, uint32_t pjetty_idx);

#ifdef __cplusplus
}
#endif

#endif // BONDP_CP_COLDHOT_H
