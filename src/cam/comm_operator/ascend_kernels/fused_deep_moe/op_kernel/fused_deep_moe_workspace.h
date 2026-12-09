/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <cstddef>

namespace Cam {
// Tiling places the receive control region at the start of the FusedDeepMoe workspace.
// The ACLNN launcher initializes this region before submitting the main kernel.
constexpr std::size_t FUSED_DEEP_MOE_RECV_WORKSPACE_BYTES = 512 * 1024;
} // namespace Cam
