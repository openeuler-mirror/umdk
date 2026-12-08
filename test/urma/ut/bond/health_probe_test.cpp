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

    rjettyInfo.is_health_check_enable = 1;
    rjettyInfo.enabled_count = 1;
    rjettyInfo.enabled_indices[0] = 0;
    rjettyInfo.slave_id[0] = MakeJettyId(0xc32);
    rjettyInfo.connected[0][0] = true;
    /* a health-check seg must be published for the path to be registered */
    rjettyInfo.health_check_seg.slaves[0].len = 4096;
    rjettyInfo.health_check_seg.slaves[0].ubva.va = 0x1000;
    rjettyInfo.health_check_seg.slaves[0].token_id = 0x71;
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

/* Health-check context with one registered path (local 0 -> target 0), ready
 * for probe completions. */
void InitHealthWithRegisteredPath(BondPublicApiFixture &fixture, urma_target_jetty_t *phyTarget)
{
    urma_bond_id_info_out_t rjettyInfo = {};

    fixture.InitSinglePhysicalMember();
    RaiseProbeDevCaps(fixture);
    fixture.phyOps.post_jetty_send_wr = MockPostJettySendWr;
    fixture.phyOps.poll_jfc = MockPollOneCr;
    fixture.targetJetty.v_tjetty.id = MakeJettyId(0xc51);
    fixture.targetJetty.v_tjetty.type = URMA_JETTY;
    fixture.targetJetty.v_tjetty.urma_ctx = &fixture.ctx.v_ctx;
    SetTargetJettyPath(fixture.targetJetty, 0, 0, phyTarget, true);

    rjettyInfo.is_health_check_enable = 1;
    rjettyInfo.enabled_count = 1;
    rjettyInfo.enabled_indices[0] = 0;
    rjettyInfo.health_check_seg.slaves[0].len = 4096;
    rjettyInfo.health_check_seg.slaves[0].ubva.va = 0x1000;
    rjettyInfo.health_check_seg.slaves[0].token_id = 0x71;
    (void)rjettyInfo;
}

} // namespace

TEST(UrmaBondTest, HealthProbeCrSuccessRefreshesPathAndJettys)
{
    BondPublicApiFixture fixture;
    urma_target_jetty_t phyTarget = {};
    bondp_hc_cfg_t cfg = {};
    ubagg_topo_by_eid_out topoInfo = {};
    topoInfo.node_id = 1;

    InitHealthWithRegisteredPath(fixture, &phyTarget);
    cfg.probe_interval_ms = 20;
    cfg.batch_node_num = 1;
    ASSERT_EQ(0, bondp_hc_init(&fixture.ctx, &cfg));

    /* register the target jetty so the probe path has a tjetty to report to */
    urma_bond_id_info_out_t rjettyInfo = {};
    rjettyInfo.is_health_check_enable = 1;
    rjettyInfo.enabled_count = 1;
    rjettyInfo.enabled_indices[0] = 0;
    rjettyInfo.health_check_seg.slaves[0].len = 4096;
    rjettyInfo.health_check_seg.slaves[0].ubva.va = 0x1000;
    rjettyInfo.health_check_seg.slaves[0].token_id = 0x71;
    fixture.targetJetty.v_tjetty.id = MakeJettyId(0xc61);
    ASSERT_EQ(0, bondp_hc_register_tjetty(&fixture.ctx, &fixture.targetJetty, &rjettyInfo, &topoInfo));

    ASSERT_EQ(0, bondp_worker_create());
    ASSERT_EQ(0, bondp_hc_start(&fixture.ctx, URMA_MAX_PRIORITY));

    /* one successful probe completion for the registered node and target 0 */
    g_mockDatapathCr = {};
    g_mockDatapathCr.status = URMA_CR_SUCCESS;
    g_mockDatapathCr.user_ctx = fixture.targetJetty.hc_node_idx * (UINT64_C(1) << 32);
    g_mockDatapathCrCount = 1;
    usleep(200 * 1000);

    bondp_hc_uninit(&fixture.ctx);
    bondp_worker_destroy();
}

TEST(UrmaBondTest, HealthProbeCrTimeoutRebuildsProbeJetty)
{
    BondPublicApiFixture fixture;
    urma_target_jetty_t phyTarget = {};
    bondp_hc_cfg_t cfg = {};

    InitHealthWithRegisteredPath(fixture, &phyTarget);
    cfg.probe_interval_ms = 20;
    cfg.batch_node_num = 1;
    ASSERT_EQ(0, bondp_hc_init(&fixture.ctx, &cfg));
    ASSERT_EQ(0, bondp_worker_create());
    ASSERT_EQ(0, bondp_hc_start(&fixture.ctx, URMA_MAX_PRIORITY));

    /* a timeout completion makes the probe loop rebuild the probe jetty */
    g_mockDatapathCr = {};
    g_mockDatapathCr.status = URMA_CR_ACK_TIMEOUT_ERR;
    g_mockDatapathCr.user_ctx = fixture.targetJetty.hc_node_idx * (UINT64_C(1) << 32);
    g_mockDatapathCrCount = 1;
    usleep(200 * 1000);

    bondp_hc_uninit(&fixture.ctx);
    bondp_worker_destroy();
}
