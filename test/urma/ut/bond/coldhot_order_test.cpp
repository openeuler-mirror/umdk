/* SPDX-License-Identifier: MIT */
/* Cold/hot pending-replay retirement barrier coverage. */

#include <gtest/gtest.h>

#include "bondp_cp_coldhot.h"
#include "bondp_datapath.h"

TEST(UrmaBondTest, ColdHotFaultRetireMaskMarksPendingRetirement)
{
    bondp_comp_t comp = {};
    comp.fault_retire_pending_mask.store(0);

    EXPECT_FALSE(bondp_coldhot_has_fault_retire(&comp));

    bondp_coldhot_mark_fault_retire(&comp, 0);
    bondp_coldhot_mark_fault_retire(&comp, 0);
    bondp_coldhot_mark_fault_retire(&comp, 2);

    EXPECT_TRUE(bondp_coldhot_has_fault_retire(&comp));
}

TEST(UrmaBondTest, ColdHotReplayWaitsForFaultRetirement)
{
    bondp_comp_t comp = {};
    comp.fault_retire_pending_mask.store(0);
    ASSERT_EQ(0, pthread_spin_init(&comp.send_lock, PTHREAD_PROCESS_PRIVATE));
    ASSERT_EQ(0, jfs_wr_buf_init(&comp.send_wr_buf, 1, BONDP_MAX_SGE_NUM, BONDP_MAX_SGE_NUM));

    jfs_wr_entry_t *entry = jfs_wr_buf_alloc(&comp.send_wr_buf);
    ASSERT_NE(nullptr, entry);
    entry->entry_type = WR_BUF_ENTRY_JFS;
    entry->bdp_comp = &comp;
    entry->cold_pending = true;

    bondp_coldhot_mark_fault_retire(&comp, 0);
    comp.fault_retire_unsafe_mask.store(1U << 0);
    bondp_coldhot_replay_pending(&comp);
    EXPECT_TRUE(entry->cold_pending);

    wr_buf_uninit(&comp.send_wr_buf);
    EXPECT_EQ(0, pthread_spin_destroy(&comp.send_lock));
}

TEST(UrmaBondTest, ColdHotRechecksRecoveryAtPublication)
{
    bondp_context_t ctx = {};
    bondp_comp_t comp = {};
    urma_jetty_t jetty = {};
    ASSERT_EQ(0, pthread_spin_init(&ctx.hc_state_lock, PTHREAD_PROCESS_PRIVATE));
    ASSERT_EQ(0, pthread_spin_init(&comp.send_lock, PTHREAD_PROCESS_PRIVATE));
    comp.bondp_ctx = &ctx;
    comp.p_jetty[0] = &jetty;
    comp.pjetty_state[0].store(BONDP_PJETTY_COLD);
    comp.recovery_seq[0] = 1;

    // A new fault arrived after the manager accepted the failback event.
    ctx.port_fault_seq[0] = 2;
    EXPECT_NE(0, bondp_coldhot_activate_cold(&comp, 0));
    EXPECT_FALSE(comp.valid[0].load());
    EXPECT_EQ(BONDP_PJETTY_FAULTY, comp.pjetty_state[0].load());

    comp.pjetty_state[0].store(BONDP_PJETTY_COLD);
    comp.recovery_seq[0] = 3;
    EXPECT_EQ(0, bondp_coldhot_activate_cold(&comp, 0));
    EXPECT_TRUE(comp.valid[0].load());
    EXPECT_EQ(BONDP_PJETTY_HOT, comp.pjetty_state[0].load());
    EXPECT_EQ(0, pthread_spin_destroy(&comp.send_lock));
    EXPECT_EQ(0, pthread_spin_destroy(&ctx.hc_state_lock));
}

TEST(UrmaBondTest, ColdHotFaultEventAllocationFailsBeforeBarrier)
{
    bondp_context_t ctx = {};
    ctx.coldhot_canceling.store(true);

    EXPECT_EQ(nullptr, bondp_coldhot_alloc_fault_event(&ctx, 1, 0));
    EXPECT_EQ(-1, bondp_coldhot_submit_event(nullptr));
}
