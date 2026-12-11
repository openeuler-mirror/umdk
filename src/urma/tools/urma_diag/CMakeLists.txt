# SPDX-License-Identifier: MIT
# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# Author: qianguoxin
# Create: 2026-12-07

cmake_minimum_required(VERSION 3.10)

# Enable fault injection (--inject) only for test builds.
option(DIAG_ENABLE_INJECT "Enable fault injection for testing" OFF)
# Self-test (pattern/check only, no URMA device dependency); can be turned off
# for pure tool builds so the tool directory does not register ctest cases.
option(DIAG_BUILD_TEST "Build the urma_diag pattern/check self-test" ON)

# ---------------------------------------------------------------------------
# urma_diag tool (links liburma, aligned with urma_perftest)
# ---------------------------------------------------------------------------
add_executable(urma_diag
    urma_diag.c
    diag_params.c
    diag_pattern.c
    diag_check.c
    diag_ctrl.c
    diag_res.c
    diag_data.c
    diag_stats.c
)
set_target_properties(urma_diag PROPERTIES C_STANDARD 99)
target_compile_options(urma_diag PRIVATE -Wall -Wextra)

target_include_directories(urma_diag
    PRIVATE
        ${CMAKE_SOURCE_DIR}/urma/lib/urma/core/include
        ${CMAKE_SOURCE_DIR}/urma/lib/urma/bond/include
        ${CMAKE_SOURCE_DIR}/urma/common/include
)
target_link_libraries(urma_diag PRIVATE urma pthread m)
if(DIAG_ENABLE_INJECT)
    target_compile_definitions(urma_diag PRIVATE DIAG_ENABLE_INJECT=1)
endif()

install(TARGETS urma_diag DESTINATION /usr/bin)

# ---------------------------------------------------------------------------
# Self-test target (pattern/check only, no URMA device dependency)
# ---------------------------------------------------------------------------
if(DIAG_BUILD_TEST)
    add_executable(diag_test
        diag_test.c
        diag_pattern.c
        diag_check.c
    )
    set_target_properties(diag_test PROPERTIES C_STANDARD 99)
    target_compile_options(diag_test PRIVATE -Wall -Wextra)
    if(DIAG_ENABLE_INJECT)
        target_compile_definitions(diag_test PRIVATE DIAG_ENABLE_INJECT=1)
    endif()
    enable_testing()
    add_test(NAME diag_test COMMAND diag_test)
endif()