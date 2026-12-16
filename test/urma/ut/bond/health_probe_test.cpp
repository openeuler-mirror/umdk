/* SPDX-License-Identifier: MIT */
/* Health-check (bondp_dp_health) UT: init, probe cycle, register/unregister. */

#include "bond_fixture.h"

using namespace urma_test_bond;

namespace {

/* The health probe allocates depth-1024 queues, which exceeds the default
 * 8-entry device caps of the fixtures; raise them for these tests. */
void RaiseProbeDevCaps(BondPublicApiFixture &fixture)
{
    fixture.sysfsDev.dev_attr.dev_cap.max_jfc_depth = 4096;
    fixture.sysfsDev.dev_attr.dev_cap.max_jfs_depth = 4096;
    fixture.sysfsDev.dev_attr.dev_cap.max_jfr_depth = 4096;
}

void EnableProbePath(urma_bond_id_info_out_t &info)
{
    info.is_health_check_enable = 1;
    info.enabled_count = 1;
    info.enabled_indices[0] = 0;
    info.slave_id[0] = MakeJettyId(0xc32);
    info.connected[0][0] = true;
    info.health_check_seg.slaves[0].len = 4096;
    info.health_check_seg.slaves[0].ubva.va = 0x1000;
    info.health_check_seg.slaves[0].token_id = 0x71;
}

} // namespace

TEST(UrmaBondTest, HealthInitRejectsInvalidArgsAndSkipsWithoutProbeResources)
{
    BondPublicApiFixture fixture;
    bondp_hc_cfg_t cfg = {};

    EXPECT_EQ(-EINVAL, bondp_hc_init(nullptr, &cfg));

    /* Without physical members there are no probe resources to mount. */
    EXPECT_EQ(0, bondp_hc_init(&fixture.ctx, &cfg));
    EXPECT_EQ(nullptr, fixture.ctx.hc_ctx);
    bondp_hc_uninit(&fixture.ctx);
}

TEST(UrmaBondTest, HealthInitMountsProbeResourcesAndFillsSegInfo)
{
    BondPublicApiFixture fixture;
    urma_bond_seg_info_out_t segInfo = {};
    bool enabled = false;

    fixture.InitSinglePhysicalMember();
    RaiseProbeDevCaps(fixture);

    /* cfg == NULL -> defaults; cfg with values must be accepted too */
    ASSERT_EQ(0, bondp_hc_init(&fixture.ctx, nullptr));
    ASSERT_NE(nullptr, fixture.ctx.hc_ctx);
    EXPECT_EQ(0, bondp_hc_init(&fixture.ctx, nullptr)); /* idempotent */

    /* probe segs are mounted -> fill_seg_info reports them enabled */
    EXPECT_EQ(0, bondp_hc_fill_seg_info(&fixture.ctx, &segInfo, &enabled));
    EXPECT_TRUE(enabled);
    EXPECT_NE(0U, segInfo.slaves[0].len);

    bondp_hc_uninit(&fixture.ctx);
    EXPECT_EQ(nullptr, fixture.ctx.hc_ctx);
    bondp_hc_uninit(&fixture.ctx); /* idempotent */
    EXPECT_FALSE(bondp_hc_fill_seg_info(&fixture.ctx, &segInfo, &enabled));
    EXPECT_FALSE(enabled);
}

TEST(UrmaBondTest, HealthStartRunsProbeCycleAndStops)
{
    BondPublicApiFixture fixture;
    bondp_hc_cfg_t cfg = {};

    fixture.InitSinglePhysicalMember();
    RaiseProbeDevCaps(fixture);
    fixture.phyOps.post_jetty_send_wr = MockPostJettySendWr;
    fixture.phyOps.post_jfs_wr = MockPostAnyJfsWr;
    fixture.phyOps.poll_jfc = MockPollOneCr;

    cfg.probe_interval_ms = 20;
    cfg.batch_node_num = 1;
    ASSERT_EQ(0, bondp_hc_init(&fixture.ctx, &cfg));
    ASSERT_EQ(0, bondp_worker_create());
    EXPECT_EQ(0, bondp_hc_start(&fixture.ctx, URMA_MAX_PRIORITY));
    EXPECT_EQ(0, bondp_hc_start(&fixture.ctx, URMA_MAX_PRIORITY)); /* already started */

    /* let a few probe batches run through the worker */
    usleep(200 * 1000);

    bondp_hc_uninit(&fixture.ctx);
    bondp_worker_destroy();
}

TEST(UrmaBondTest, HealthTjettyRegisterSyncAndUnregister)
{
    BondPublicApiFixture fixture;
    urma_bond_id_info_out_t rjettyInfo = {};
    urma_target_jetty_t phyTarget = {};
    ubagg_topo_by_eid_out topoInfo = {};
    topoInfo.node_id = 1;

    fixture.InitSinglePhysicalMember();
    RaiseProbeDevCaps(fixture);
    fixture.targetJetty.v_tjetty.id = MakeJettyId(0xc31);
    fixture.targetJetty.v_tjetty.type = URMA_JETTY;
    SetTargetJettyPath(fixture.targetJetty, 0, 0, &phyTarget, true);
    ASSERT_EQ(0, bondp_hc_init(&fixture.ctx, nullptr));

    EXPECT_EQ(-EINVAL, bondp_hc_register_tjetty(nullptr, &fixture.targetJetty, &rjettyInfo, nullptr));
    EXPECT_EQ(-EINVAL, bondp_hc_register_tjetty(&fixture.ctx, nullptr, &rjettyInfo, nullptr));
    EXPECT_EQ(-EINVAL, bondp_hc_register_tjetty(&fixture.ctx, &fixture.targetJetty, nullptr, nullptr));

    /* peer did not request health check -> no-op */
    rjettyInfo.is_health_check_enable = 0;
    EXPECT_EQ(0, bondp_hc_register_tjetty(&fixture.ctx, &fixture.targetJetty, &rjettyInfo, &topoInfo));
    EXPECT_EQ(0U, fixture.targetJetty.mask & BONDP_TJETTY_FLAG_HC_REGISTERED);

    EnableProbePath(rjettyInfo);
    EXPECT_EQ(0, bondp_hc_register_tjetty(&fixture.ctx, &fixture.targetJetty, &rjettyInfo, &topoInfo));
    EXPECT_NE(0U, fixture.targetJetty.mask & BONDP_TJETTY_FLAG_HC_REGISTERED);
    EXPECT_EQ(-1, bondp_hc_register_tjetty(&fixture.ctx, &fixture.targetJetty, &rjettyInfo, &topoInfo));

    bondp_hc_tjetty_sync_valid(&fixture.targetJetty);
    bondp_hc_unregister_tjetty(&fixture.ctx, &fixture.targetJetty);
    EXPECT_EQ(0U, fixture.targetJetty.mask & BONDP_TJETTY_FLAG_HC_REGISTERED);

    bondp_hc_unregister_tjetty(&fixture.ctx, nullptr); /* safe no-op */
    bondp_hc_uninit(&fixture.ctx);
}

namespace {

bool WaitUntilSet(const std::atomic_bool &flag)
{
    for (int i = 0; i < 1000; ++i) {
        if (flag.load()) {
            return true;
        }
        usleep(1000);
    }
    return false;
}

struct ProbeFixture : BondPublicApiFixture {
    // The worker echoes the posted WR's user_ctx only when the test releases it.
    inline static std::atomic_bool posted{false};
    inline static std::atomic_bool releaseCr{false};
    inline static urma_cr_t completion{};
    inline static unsigned int creates = 0;
    urma_target_jetty_t phyTarget = {};
    bool workerCreated = false;

    void Start(urma_cr_status_t status)
    {
        posted = false;
        creates = 0;
        completion.status = status;
        releaseCr = false;
        InitSinglePhysicalMember();
        RaiseProbeDevCaps(*this);
        phyOps.post_jetty_send_wr = [](urma_jetty_t *, urma_jfs_wr_t *wr, urma_jfs_wr_t **) {
            completion.user_ctx = wr->user_ctx;
            posted = true;
            return URMA_SUCCESS;
        };
        phyOps.poll_jfc = [](urma_jfc_t *, int count, urma_cr_t *cr) {
            if (count <= 0 || !releaseCr.exchange(false)) {
                return 0;
            }
            cr[0] = completion;
            return 1;
        };
        phyOps.create_jetty = [](urma_context_t *ctx, urma_jetty_cfg_t *cfg) {
            ++creates;
            return MockCreatePhysicalJetty(ctx, cfg);
        };
        targetJetty.v_tjetty.id = MakeJettyId(0xc51);
        SetTargetJettyPath(targetJetty, 0, 0, &phyTarget, false);
        jetty.p_jetty[0] = &phyJetty[0];
        jetty.rebuild_done[0].store(true);
        ub_list_push_back(&ctx.vjetty_list, &jetty.vjetty_node);

        bondp_hc_cfg_t cfg = {};
        cfg.probe_interval_ms = 10;
        cfg.batch_node_num = 1;
        ASSERT_EQ(0, bondp_hc_init(&ctx, &cfg));
        ubagg_topo_by_eid_out topoInfo = {};
        topoInfo.node_id = 1;
        urma_bond_id_info_out_t info = {};
        EnableProbePath(info);
        ASSERT_EQ(0, bondp_hc_register_tjetty(&ctx, &targetJetty, &info, &topoInfo));
        ASSERT_EQ(0, bondp_worker_create());
        workerCreated = true;
        ASSERT_EQ(0, bondp_hc_start(&ctx, URMA_MAX_PRIORITY));
        ASSERT_TRUE(WaitUntilSet(posted));
    }

    bool CompleteAndWaitFor(const std::atomic_bool &flag)
    {
        posted = false;
        releaseCr = true;
        return WaitUntilSet(flag);
    }

    ~ProbeFixture()
    {
        bondp_hc_uninit(&ctx);
        if (workerCreated) {
            bondp_worker_destroy();
        }
    }
};

} // namespace

TEST(UrmaBondTest, HealthProbeCrSuccessRefreshesPathAndJettys)
{
    ProbeFixture fixture;
    ASSERT_NO_FATAL_FAILURE(fixture.Start(URMA_CR_SUCCESS));
    bondp_set_port_status_bad(&fixture.ctx, 0);
    ASSERT_TRUE(fixture.CompleteAndWaitFor(fixture.posted));
    EXPECT_TRUE(fixture.ctx.port_status_bad[0].load());
    EXPECT_FALSE(fixture.targetJetty.p_tjettys[0].valid.load());
    EXPECT_FALSE(fixture.jetty.hc_valid[0].load());
    EXPECT_TRUE(fixture.jetty.rebuild_done[0].load());

    ASSERT_TRUE(fixture.CompleteAndWaitFor(fixture.jetty.hc_valid[0]));
    EXPECT_FALSE(fixture.ctx.port_status_bad[0].load());
    EXPECT_TRUE(fixture.targetJetty.p_tjettys[0].valid.load());
    EXPECT_FALSE(fixture.jetty.rebuild_done[0].load());
}

TEST(UrmaBondTest, HealthProbeCrTimeoutRebuildsProbeJetty)
{
    ProbeFixture fixture;
    ASSERT_NO_FATAL_FAILURE(fixture.Start(URMA_CR_ACK_TIMEOUT_ERR));
    unsigned int creates = fixture.creates;
    ASSERT_TRUE(fixture.CompleteAndWaitFor(fixture.posted));
    EXPECT_EQ(creates + 1, fixture.creates);
    EXPECT_FALSE(fixture.jetty.hc_valid[0].load());
}
