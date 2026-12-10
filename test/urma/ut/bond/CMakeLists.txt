# SPDX-License-Identifier: MIT
# Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.

add_executable(urma_bond_ut
    bond_mock.cpp
    wr_slide_timewheel_test.cpp
    context_worker_topo_test.cpp
    datapath_convert_schedule_test.cpp
    datapath_public_test.cpp
    public_api_test.cpp
    segment_provider_health_test.cpp
    health_probe_test.cpp
    user_ctl_extra_test.cpp
    datapath_user_tseg_test.cpp
    coldhot_order_test.cpp
)
target_link_libraries(urma_bond_ut PRIVATE urma_test_common ${URMA_UBAGG_SO} ${URMA_SO} ${URMA_COMMON_SO}
    GTest::gtest_main dl rt pthread)
target_link_options(urma_bond_ut PRIVATE -Wl,--export-dynamic)

add_test(NAME urma_bond_ut COMMAND urma_bond_ut)
set_tests_properties(urma_bond_ut PROPERTIES LABELS phase_bond)
