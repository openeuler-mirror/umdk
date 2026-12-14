/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 * Description: dispatch layout tiling function implementation file
 * Create: 2026-01-05
 * Note:
 * History: 2026-01-05 create dispatch layout tiling function file
 */

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <dlfcn.h>
#include <fcntl.h>
#include <queue>
#include <string>
#include <sys/types.h>
#include <unistd.h>
#include <vector>

#include "ops_log.h"
#include "ops_error.h"
#include "graph/utils/type_utils.h"
#include "register/op_def_registry.h"
#include "tiling/hccl/hccl_tiling.h"
#include "tiling/platform/platform_ascendc.h"
#include "tiling_args.h"
#include "../op_kernel/dispatch_layout_tiling.h"

#ifdef USE_CANN83_PATH
#include "platform/platform_infos_def.h"
#elif defined(USE_CANN82_PATH)
#include "experiment/platform/platform/platform_infos_def.h"
#else
#error "CANN version not supported or platform_infos_def.h not found. Check CANN_VERSION_MACRO definition."
#endif

using namespace ge;
using namespace Moe;
namespace {
constexpr const char *OPS_UTILS_LOG_SUB_MOD_NAME = "DISPATCH_LAYOUT";
constexpr const char *OPS_UTILS_LOG_PACKAGE_TYPE = "CAM_OPS";
constexpr uint32_t INPUT_TOPK_IDX_INDEX = 0;

constexpr uint32_t OUTPUT_NUM_TOKEN_PER_RANK_INDEX = 0;
constexpr uint32_t OUTPUT_NUM_TOKEN_PER_EXPERT_INDEX = 1;
constexpr uint32_t OUTPUT_IS_TOKEN_IN_RANK_INDEX = 2;
constexpr uint32_t OUTPUT_NOTIFY_SEND_DATA_INDEX = 3;

constexpr uint32_t ATTR_NUM_TOKENS_INDEX = 0;
constexpr uint32_t ATTR_NUM_RANKS_INDEX = 1;
constexpr uint32_t ATTR_NUM_EXPERTS_INDEX = 2;
constexpr uint32_t ATTR_NUM_TOPK_INDEX = 3;
constexpr uint32_t ATTR_LOCAL_RANKSIZE_INDEX = 4;
const int64_t MAX_COMM_WORLD_SIZE = 384;
const int64_t MAX_MOE_EXPERTS_NUM = 512;
const int64_t A3_MAX_BATCH_SIZE = 8000;

constexpr uint32_t SYSTEM_NEED_WORKSPACE = 16 * 1024 * 1024;
constexpr uint32_t KERNEL_USE_WORKSPACE = 1 * 1024 * 1024;

constexpr static int TILING_KEY_INT = 23;

constexpr uint32_t TWO_DIMS = 2;
constexpr uint32_t K_MAX = 16;
} // namespace

namespace optiling {
static void PrintTilingDataInfo(const char *nodeName, const DispatchLayoutTilingData &tilingData)
{
    OPS_LOG_D(nodeName, "numToken is %u.", tilingData.dispatchLayoutInfo.numTokens);
    OPS_LOG_D(nodeName, "numRanks is %u.", tilingData.dispatchLayoutInfo.numRanks);
    OPS_LOG_D(nodeName, "numExperts is %u.", tilingData.dispatchLayoutInfo.numExperts);
    OPS_LOG_D(nodeName, "numTopk is %u.", tilingData.dispatchLayoutInfo.numTopk);
    OPS_LOG_D(nodeName, "localRankSize is %u.", tilingData.dispatchLayoutInfo.localRankSize);
    OPS_LOG_D(nodeName, "totalUbSize is %lu.", tilingData.dispatchLayoutInfo.totalUbSize);
}

static ge::graphStatus GetAttrAndSetTilingData(const gert::TilingContext &context, const char *nodeName,
                                               DispatchLayoutTilingData &tilingData)
{
    auto attrs = context.GetAttrs();
    OPS_ERR_IF(attrs == nullptr, OPS_LOG_E(nodeName, "attrs is nullptr."), return ge::GRAPH_FAILED);

    auto numTokensPtr = attrs->GetAttrPointer<int64_t>(static_cast<int>(ATTR_NUM_TOKENS_INDEX));
    auto numRanksPtr = attrs->GetAttrPointer<int64_t>(static_cast<int>(ATTR_NUM_RANKS_INDEX));
    auto numExpertsPtr = attrs->GetAttrPointer<int64_t>(static_cast<int>(ATTR_NUM_EXPERTS_INDEX));
    auto numTopkPtr = attrs->GetAttrPointer<int64_t>(static_cast<int>(ATTR_NUM_TOPK_INDEX));
    auto localRankSizePtr = attrs->GetAttrPointer<int64_t>(static_cast<int>(ATTR_LOCAL_RANKSIZE_INDEX));

    OPS_ERR_IF(numTokensPtr == nullptr, OPS_LOG_E(nodeName, "numTokensPtr is null."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(numRanksPtr == nullptr, OPS_LOG_E(nodeName, "numRanksPtr is null."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(numExpertsPtr == nullptr, OPS_LOG_E(nodeName, "numExpertsPtr is null."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(numTopkPtr == nullptr, OPS_LOG_E(nodeName, "numTopkPtr is null."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(localRankSizePtr == nullptr, OPS_LOG_E(nodeName, "localRankSizePtr is null."),
        return ge::GRAPH_FAILED);

    OPS_ERR_IF((*numRanksPtr <= 0) || (*numRanksPtr > MAX_COMM_WORLD_SIZE),
        OPS_LOG_E(nodeName, "rankSize is invalid, only support (0, %ld], but got rankSize=%ld.",
            MAX_COMM_WORLD_SIZE, *numRanksPtr),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF((*numExpertsPtr <= 0) || (*numExpertsPtr > MAX_MOE_EXPERTS_NUM),
        OPS_LOG_E(nodeName, "numExperts is invalid, only support (0, %ld], but got numExperts=%ld.",
            MAX_MOE_EXPERTS_NUM, *numExpertsPtr),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF((*numExpertsPtr % *numRanksPtr) != 0,
        OPS_LOG_E(nodeName, "numExperts (%ld) not divisible by numRanks (%ld).",
            *numExpertsPtr, *numRanksPtr),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(
        (*numTopkPtr <= 0) || (*numTopkPtr > K_MAX),
        OPS_LOG_E(nodeName, "numTopkPtr is invalid, only support (0, %u], but got numTopk=%ld.", K_MAX, *numTopkPtr),
        return ge::GRAPH_FAILED);

    tilingData.dispatchLayoutInfo.numRanks = static_cast<uint32_t>(*numRanksPtr);
    tilingData.dispatchLayoutInfo.numExperts = static_cast<uint32_t>(*numExpertsPtr);
    tilingData.dispatchLayoutInfo.numTopk = static_cast<uint32_t>(*numTopkPtr);
    tilingData.dispatchLayoutInfo.localRankSize = static_cast<uint32_t>(*localRankSizePtr);

    OPS_ERR_IF((*numTokensPtr <= 0) || (*numTokensPtr > A3_MAX_BATCH_SIZE),
        OPS_LOG_E(nodeName, "tokenNum is invalid, only support (0, %ld], but got tokenNum=%ld.",
            A3_MAX_BATCH_SIZE, *numTokensPtr),
        return ge::GRAPH_FAILED);
    tilingData.dispatchLayoutInfo.numTokens = static_cast<uint32_t>(*numTokensPtr);

    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus SetWorkSpace(gert::TilingContext &context, const char *nodeName)
{
    size_t *workSpaces = context.GetWorkspaceSizes(1);
    OPS_ERR_IF(workSpaces == nullptr, OPS_LOG_E(nodeName, "workSpaces is nullptr."), return ge::GRAPH_FAILED);
    workSpaces[0] = SYSTEM_NEED_WORKSPACE + KERNEL_USE_WORKSPACE;
    return ge::GRAPH_SUCCESS;
}

static bool CheckTensorDataType(const gert::TilingContext &context, const char *nodeName)
{
    const auto *topkIdx = context.GetInputDesc(INPUT_TOPK_IDX_INDEX);
    auto checkType = [nodeName](decltype(topkIdx) desc, ge::DataType expected, const char *name) {
        OPS_ERR_IF(desc == nullptr, OPS_LOG_E(nodeName, "%s is null.", name), return false);
        const auto dtype = desc->GetDataType();
        OPS_ERR_IF(dtype != expected,
            OPS_LOG_E(nodeName, "%s expected dtype %d, got %d.", name, static_cast<int>(expected),
                static_cast<int>(dtype)),
            return false);
        return true;
    };
    return checkType(topkIdx, ge::DT_INT64, "topkIdx") &&
           checkType(context.GetOutputDesc(OUTPUT_NUM_TOKEN_PER_RANK_INDEX), ge::DT_INT32, "numTokensPerRank") &&
           checkType(context.GetOutputDesc(OUTPUT_NUM_TOKEN_PER_EXPERT_INDEX), ge::DT_INT32, "numTokensPerExpert") &&
           checkType(context.GetOutputDesc(OUTPUT_IS_TOKEN_IN_RANK_INDEX), ge::DT_INT32, "isTokenInRank") &&
           checkType(context.GetOutputDesc(OUTPUT_NOTIFY_SEND_DATA_INDEX), ge::DT_INT32, "notifySendData");
}

static bool CheckTensorShape(const gert::TilingContext &context, const char *nodeName)
{
    const gert::StorageShape *topkIdxStorageShape = context.GetInputShape(INPUT_TOPK_IDX_INDEX);
    OPS_ERR_IF(topkIdxStorageShape == nullptr, OPS_LOG_E(nodeName, "topkIdxStorageShape is null."), return false);

    OPS_ERR_IF((topkIdxStorageShape->GetStorageShape().GetDimNum() != TWO_DIMS),
        OPS_LOG_E(nodeName, "topkIdx must be 2-dimension, but get %lu dim.",
            topkIdxStorageShape->GetStorageShape().GetDimNum()),
        return false);

    return true;
}

// Every core allocates the same tables for its own token slice, so the busiest core decides
// whether the launch fits. The send index buffer is allocated at the topk length.
static ge::graphStatus CheckUbCapacity(const char *nodeName, const DispatchLayoutTilingData &tilingData,
                                       uint32_t aivNum, uint64_t ubSize)
{
    const uint64_t numTokens = tilingData.dispatchLayoutInfo.numTokens;
    const uint64_t numRanks = tilingData.dispatchLayoutInfo.numRanks;
    const uint64_t numExperts = tilingData.dispatchLayoutInfo.numExperts;
    const uint64_t numTopk = tilingData.dispatchLayoutInfo.numTopk;
    OPS_ERR_IF(aivNum == 0, OPS_LOG_E(nodeName, "Dispatch layout requires at least one AIV."), return ge::GRAPH_FAILED);
    const uint64_t maxTempTokens = (numTokens + aivNum - 1) / aivNum;
    const uint64_t topkBytes = Moe::AlignUbBytes(maxTempTokens * numTopk * sizeof(int64_t));
    // Two buffers follow the topk length, two more follow the rank count.
    const uint64_t ubNeed = topkBytes * 2 + Moe::AlignUbBytes(numRanks * sizeof(int32_t)) * 2 +
        Moe::AlignUbBytes(numExperts * sizeof(int32_t)) + Moe::AlignUbBytes(maxTempTokens * numRanks * sizeof(int32_t));
    OPS_ERR_IF(ubNeed > ubSize,
        OPS_LOG_E(nodeName,
            "UB size is too small for dispatch layout, need=%lu, ubSize=%lu, numTokens=%lu, "
            "numRanks=%lu, numExperts=%lu, numTopk=%lu, maxTempTokens=%lu.",
            ubNeed, ubSize, numTokens, numRanks, numExperts, numTopk, maxTempTokens),
        return ge::GRAPH_FAILED);
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus DispatchLayoutTilingFuncImpl(gert::TilingContext &context)
{
    const char *nodeName = context.GetNodeName();
    OPS_ERR_IF(nodeName == nullptr, OPS_LOG_E("unKnownNodeName", "nodeName is nullptr."), return ge::GRAPH_FAILED);
    DispatchLayoutTilingData *tilingData = context.GetTilingData<DispatchLayoutTilingData>();
    OPS_ERR_IF(tilingData == nullptr, OPS_LOG_E(nodeName, "tilingData is nullptr."), return ge::GRAPH_FAILED);
    OPS_LOG_I(nodeName, "Enter NotifyDispatch tiling check func.");

    OPS_ERR_IF(GetAttrAndSetTilingData(context, nodeName, *tilingData) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "Get attr and set tiling data failed."), return ge::GRAPH_FAILED);

    if (!CheckTensorDataType(context, nodeName) || !CheckTensorShape(context, nodeName)) {
        return ge::GRAPH_FAILED;
    }

    OPS_ERR_IF(SetWorkSpace(context, nodeName) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "Tiling set workspace failed."), return ge::GRAPH_FAILED);

    context.SetTilingKey(TILING_KEY_INT);

    auto ascendcPlatform = platform_ascendc::PlatformAscendC(context.GetPlatformInfo());
    uint32_t blockDim;
    uint32_t aivNum = ascendcPlatform.GetCoreNumAiv();
    uint64_t ubSize = 0UL;
    ascendcPlatform.GetCoreMemSize(platform_ascendc::CoreMemType::UB, ubSize);

    if (CheckUbCapacity(nodeName, *tilingData, aivNum, ubSize) != ge::GRAPH_SUCCESS) {
        return ge::GRAPH_FAILED;
    }

    blockDim = aivNum;
    context.SetBlockDim(blockDim);
    tilingData->dispatchLayoutInfo.totalUbSize = ubSize;
    OPS_LOG_D(nodeName, "blockDim=%u, aivNum=%u, ubSize=%lu", blockDim, aivNum, ubSize);
    PrintTilingDataInfo(nodeName, *tilingData);
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus DispatchLayoutTilingFunc(gert::TilingContext *context)
{
    ge::graphStatus ret = DispatchLayoutTilingFuncImpl(*context);
    return ret;
}

struct DispatchLayoutCompileInfo {};
ge::graphStatus TilingParseForDispatchLayout(gert::TilingParseContext *context)
{
    (void)context;
    return ge::GRAPH_SUCCESS;
}

IMPL_OP_OPTILING(DispatchLayout)
    .Tiling(DispatchLayoutTilingFunc)
    .TilingParse<DispatchLayoutCompileInfo>(TilingParseForDispatchLayout);
} // namespace optiling