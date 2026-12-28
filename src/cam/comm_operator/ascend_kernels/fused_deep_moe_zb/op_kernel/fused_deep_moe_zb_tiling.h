/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 * Description: FusedDeepMoeZb tilingData definition file
 * Create: 2025-07-19
 * Note:
 * History: 2025-07-19 create FusedDeepMoeZb tilingData definition file
 */

#ifndef FUSED_DEEP_MOE_ZB_TILING_H
#define FUSED_DEEP_MOE_ZB_TILING_H

#include <cstdint>
#include "kernel_tiling/kernel_tiling.h"

namespace Cam {
struct FusedDeepMoeZbInfo {
    uint32_t epRankSize;           // epRankSize
    uint32_t epRankId;             // epRankId
    uint32_t moeExpertNum;         // moe expert number
    uint32_t moeExpertNumPerRank;  // moe expert number per rank
    uint32_t quantMode;            // quant mode
    uint32_t globalBs;             // globalBs = BS * worldSize
    uint32_t bs;                   // bs
    uint32_t k;                    // k
    uint32_t h;                    // h
    uint32_t aicNum;               // aicNum
    uint32_t aivNum;               // aivNum
    uint32_t combineTokenChunk;     // largest token chunk that fits combine UB
    int32_t roundRecvTokenNum;
    uint32_t tokenFlagBytes;      // fixed for the lifetime of the SHMEM buffer
    uint64_t totalUbSize;
    uint64_t totalWinSize;
    uint64_t gmm1HLen;
    uint64_t shareGmm1HLen;  // shared expert gmm1 hidden length
    uint64_t shmemWorkspacePtr;  // shmemWorkSpaceGm address
    uint64_t metaInfoPtr;        // MetaInfo (ext_info) address
    bool isTensorList;
};

struct FusedDeepMoeZbTilingData {
    Mc2InitTiling mc2InitTiling;
    Mc2CcTiling mc2CcTiling;
    FusedDeepMoeZbInfo disGmmDeqSwigluQuantGmmDeqComInfo;
};

constexpr uint32_t GM_ALIGN_BYTE = 512;
constexpr uint32_t ROUTE_SEND_CORES = 36;
constexpr uint32_t ROUTE_FULL_COPY_BS = 512;
constexpr uint32_t COMBINE_MASK_CHUNK = 512;
constexpr uint32_t ROUTE_TOKEN_PADDING = 512;
constexpr uint32_t ROUTE_UB_BYTES = 192 * 1024;
constexpr uint32_t ROUTE_QUANT_ALIGN = 64;
constexpr uint32_t CUSTOM_PRELOAD_STAGES = 1;
constexpr uint32_t CUSTOM_L1_STAGES = 2;
constexpr uint32_t CUSTOM_L0A_STAGES = 2;
constexpr uint32_t CUSTOM_L0B_STAGES = 2;
constexpr uint32_t CUSTOM_L0C_STAGES = 1;
constexpr bool CUSTOM_ENABLE_UNIT_FLAG = true;
constexpr bool CUSTOM_ENABLE_SHUFFLE_K = true;

constexpr uint32_t GMM1_L1M = 256;
constexpr uint32_t GMM1_L1N = 128;
// W4A8 uses int4b_t (2x compression), can use larger K; W8A8 uses int8_t, needs smaller K to fit L1
constexpr uint32_t GMM1_L1K_W4A8 = 1024;
constexpr uint32_t GMM1_L1K_W8A8 = 512;
constexpr uint32_t GMM1_L0K_W4A8 = 256;
constexpr uint32_t GMM1_L0K_W8A8 = 128;
constexpr uint32_t GMM1_EPIM = 64;
constexpr uint32_t GMM1_SWIZZLE_OFFSET = 3;
constexpr uint32_t GMM1_SWIZZLE_DIRECTION = 0;

constexpr uint32_t GMM2_L1A_STAGES = 4;
constexpr uint32_t GMM2_L1B_STAGES = 2;
constexpr uint32_t GMM2_L0A_STAGES = 4;
constexpr uint32_t GMM2_L0B_STAGES = 2;
constexpr uint32_t GMM2_L1M = 128;
constexpr uint32_t GMM2_L1N = 256;
// W4A8 uses int4b_t (2x compression), can use larger K; W8A8 uses int8_t, needs smaller K to fit L1
constexpr uint32_t GMM2_L1K_W4A8 = 1024;
constexpr uint32_t GMM2_L1K_W8A8 = 512;
constexpr uint32_t GMM2_L0K_W4A8 = 256;
constexpr uint32_t GMM2_L0K_W8A8 = 128;
constexpr uint32_t GMM2_EPIM = 32;
constexpr uint32_t GMM2_SWIZZLE_OFFSET = 3;
constexpr uint32_t GMM2_SWIZZLE_DIRECTION = 0;

constexpr uint32_t WORKSPACE_STAGES = 4;
// GMM2 indexes its int32 C tiles by (stage, AIC), even for partial batches.
constexpr uint64_t GMM2_C_BYTES_PER_CORE =
    WORKSPACE_STAGES * GMM2_L1M * GMM2_L1N * sizeof(int32_t);
static_assert(GMM2_C_BYTES_PER_CORE % GM_ALIGN_BYTE == 0, "GMM2 C workspace must preserve GM alignment.");

constexpr uint32_t EXEC_FLAG_TENSOR_LIST = (1U << 0);
constexpr uint32_t EXEC_FLAG_X_ACTIVE_MASK = (1U << 1);
constexpr uint32_t EXEC_FLAG_SHARED_EXPERT = (1U << 2);
constexpr uint32_t EXEC_FLAG_SMOOTH_QUANT = (1U << 3);
constexpr uint32_t EXEC_FLAG_W4A8 = (1U << 4);
} // namespace Cam
#endif  // FUSED_DEEP_MOE_ZB_TILING_H
