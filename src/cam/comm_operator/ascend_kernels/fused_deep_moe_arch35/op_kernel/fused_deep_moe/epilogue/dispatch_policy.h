/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 * Description: FusedDeepMoe Arch35 (Ascend950) operator kernel implementation file
 * Create: 2026-08-04
 * Note:
 * History: 2026-08-04 add fused_deep_moe_arch35 for Ascend950
 */
#ifndef FUSED_DEEP_MOE_ARCH35_EPILOGUE_DISPATCH_POLICY_H
#define FUSED_DEEP_MOE_ARCH35_EPILOGUE_DISPATCH_POLICY_H
#include "catlass/epilogue/dispatch_policy.hpp"

namespace Catlass::Epilogue {

// SINGLE_SUB_CORE_: the epilogue normally splits its tiles across the two AIVs
// of a core group by sub-block index. Under W4A8 the V0 of each pair is taken
// over by the fp4->fp8 weight cast, so the surviving V1 must process every tile
// of the block instead of every other one.
template <uint32_t UB_STAGES_, bool SINGLE_SUB_CORE_ = false>
struct EpilogueAtlasA5SiluHalf {
    using ArchTag = Arch::Ascend950;
    static constexpr uint32_t UB_STAGES = UB_STAGES_;
    static constexpr bool SINGLE_SUB_CORE = SINGLE_SUB_CORE_;
};

// SINGLE_SUB_CORE_: see EpilogueAtlasA5SiluHalf above -- under W4A8 the V0 of
// each pair casts fp4 weights instead of running the epilogue, so V1 must cover
// the whole block on its own.
template <uint32_t EXEC_FLAG_, bool SINGLE_SUB_CORE_ = false>
struct EpilogueAtlasA5CastCombine {
    using ArchTag = Arch::Ascend950;
    static constexpr uint32_t UB_STAGES = 1;
    static constexpr uint32_t EXEC_FLAG = EXEC_FLAG_;
    static constexpr bool SINGLE_SUB_CORE = SINGLE_SUB_CORE_;
};

}  // namespace Catlass::Epilogue
#endif  // FUSED_DEEP_MOE_ARCH35_EPILOGUE_DISPATCH_POLICY_H
