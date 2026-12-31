/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 * Description: FusedDeepMoe tiling function implementation file
 * Create: 2025-07-19
 * Note:
 * History: 2025-07-19 create FusedDeepMoe tiling function implementation file
 */
#include <algorithm>
#include <cstdio>
#include <cstdint>
#include <string>

#include "ops_log.h"
#include "ops_error.h"
#include "graph/utils/type_utils.h"
#include "register/op_def_registry.h"
#include "tiling/platform/platform_ascendc.h"
#include "tiling/hccl/hccl_tiling.h"
#include "mc2_tiling_utils.h"
#include "../op_kernel/fused_deep_moe_tiling_key.h"
#include "../op_kernel/fused_deep_moe_tiling.h"
#include "../op_kernel/fused_deep_moe_workspace.h"

using namespace ge;
using namespace Cam;
using namespace Util;
namespace {
constexpr const char *OPS_UTILS_LOG_SUB_MOD_NAME = "FUSED_DEEP_MOE";
constexpr const char *OPS_UTILS_LOG_PACKAGE_TYPE = "CAM_OPS";
constexpr uint32_t OP_TYPE_ALL_TO_ALL = 8;
constexpr uint32_t SYSTEM_NEED_WORKSPACE = 16 * 1024 * 1024;
constexpr uint32_t GM_ALIGN_SIZE = 512;
constexpr uint32_t TOKEN_DTYPE_BYTE_SIZE = 2;
// gmm2-moving-forward currentM table geometry (deep fuse only): one row per expert group of
// GMM2_GROUP_M_CELLS private GMM2_GROUP_M_CELL_BYTES consumer cells (24 AICs + 48 AIVs).
// Mirrors the kernel-side GMM2_GROUP_M_COLS / GMM2_GROUP_M_ROW_STRIDE - keep in sync.
constexpr uint32_t GMM2_GROUP_M_CELLS = 72;
constexpr uint32_t GMM2_GROUP_M_CELL_BYTES = 32;
constexpr uint32_t L1_TILE_BYTE_SIZE = 32 * 1024;
constexpr uint32_t CUBE_WORKSPACE_STAGE = 4;
constexpr uint32_t INPUT_X_INDEX = 0;
constexpr uint32_t INPUT_EXPERT_IDS_INDEX = 1;
constexpr uint32_t INPUT_GMM1_WEIGHT_INDEX = 2;
constexpr uint32_t INPUT_GMM1_WEIGHT_SCALE_INDEX = 3;
constexpr uint32_t INPUT_GMM2_WEIGHT_INDEX = 4;
constexpr uint32_t INPUT_GMM2_WEIGHT_SCALE_INDEX = 5;
constexpr uint32_t INPUT_EXPERT_SCALE_INDEX = 6;
constexpr uint32_t INPUT_SHARE_GMM1_WEIGHT_INDEX = 7;
constexpr uint32_t INPUT_SHARE_GMM1_WEIGHT_SCALE_INDEX = 8;
constexpr uint32_t INPUT_SHARE_GMM2_WEIGHT_INDEX = 9;
constexpr uint32_t INPUT_SHARE_GMM2_WEIGHT_SCALE_INDEX = 10;
constexpr uint32_t INPUT_SMOOTH_SCALE_INDEX = 11;
constexpr uint32_t INPUT_SHARE_SMOOTH_SCALE_INDEX = 12;
constexpr uint32_t INPUT_SHARE_X_ACTIVE_MASK_INDEX = 13;

constexpr uint32_t ATTR_GROUP_EP_INDEX = 0;
constexpr uint32_t ATTR_EP_RANK_SIZE_INDEX = 1;
constexpr uint32_t ATTR_EP_RANK_ID_INDEX = 2;
constexpr uint32_t ATTR_MOE_EXPERT_NUM_INDEX = 3;
constexpr uint32_t ATTR_QUANT_MODE_INDEX = 4;
constexpr uint32_t ATTR_GLOBAL_BS_INDEX = 5;

constexpr uint32_t MIN_BATCH_SIZE = 0;
constexpr uint32_t MAX_BATCH_SIZE = 256;
constexpr uint32_t LARGE_BATCH_MAX_SIZE = 512;
constexpr uint32_t LARGE_BATCH_MAX_TOP_K = 8;
constexpr uint32_t LARGE_BATCH_MAX_HIDDEN = 4096;
constexpr uint32_t MAX_MOE_EXERT_NUM = 1024;
// Deep fuse stores per-expert 128B slots in the 1MB windowsExp status window. Two regions
// bound the local expert count: GROUP_TOKEN_NUM at 932KB must fit before the 964KB
// soft-sync region, i.e. (L + 1) * 128B <= 32KB (cap 255), and the gmm2 quant-ready slots
// at 802KB (right after the 48-slot epilogue-done announce array at 800KB, inside the
// [792KB, 900KB) band both dataState halves leave untouched) must fit before the 900KB
// state cells, i.e. (L + 1) * 128B <= 98KB (cap 783). The former is tighter: L <= 255
// (the +1 slot belongs to the shared expert). The same 255 also keeps the LateStateCleanup
// zero-staging copies (256 slots * 32 ints) exactly within the 8192-int staging capacity.
// The gmm2 currentM table lives in the (dynamically sized) groupList workspace region and
// imposes no window bound.
constexpr uint32_t MAX_DEEP_FUSE_EXPERT_PER_RANK = 255;
constexpr uint32_t SUPPORT_TOP_K = 12;
constexpr uint32_t ONE_DIMS = 1;
constexpr uint32_t TWO_DIMS = 2;
constexpr uint32_t THREE_DIMS = 3;
constexpr uint32_t MIN_TOKEN_LENGTH = 512;
constexpr uint32_t MAX_TOKEN_LENGTH = 7168;
constexpr uint32_t MIN_GMM1_HIDDEN = 1024;
constexpr uint32_t MAX_GMM1_HIDDEN = 6144;
constexpr uint32_t GMM1_HIDDEN_ALIGN = 512;
constexpr uint32_t GMM1_REDUCE_WIDTH_DIVISOR = 4;
// Per-token absmax folds a quant tile of gmm1HLen/2 columns in half, so each row of the
// folded buffer holds gmm1HLen/GMM1_REDUCE_WIDTH_DIVISOR floats, and that row is what one
// ReduceMax consumes. The row must be a whole number of 64-float vector repeats: a trailing
// partial repeat is silently mis-reduced and the per-token scale comes out wrong, which the
// shape checks below are the only guard against. 4 * 64 = 256.
constexpr uint32_t GMM1_REDUCE_ALIGN = 256;
constexpr uint32_t TENSOR_HIDDEN_INDEX = 1;
constexpr uint32_t SINGLE_HIDDEN_INDEX = 2;
constexpr uint32_t MAX_TENSOR_COUNT = 256;
constexpr uint32_t MB_SIZE = 1024 * 1024;
// bf16 elements in one gmm2 N tile, i.e. one 512B block of the combine receive region.
constexpr uint32_t COMBINE_BLOCK_ELEMS = 256;
}  // namespace

namespace optiling {
static size_t CeilUp(size_t x, size_t y)
{
    return (x + y - 1) / y * y;
}

static uint32_t CountTensorListLen(const gert::TilingContext &context, int descIndex)
{
    int count = 0;
    for (uint32_t i = 0; i < MAX_TENSOR_COUNT; i++) {
        auto tensorElement = context.GetDynamicInputTensor(descIndex, i);
        if (tensorElement == nullptr) {
            break;
        }
        count++;
    }
    return count;
}

static bool CheckOptionalInputExist(const gert::TilingContext &context, int descIndex)
{
    const gert::StorageShape* tensorStorageShape = context.GetOptionalInputShape(descIndex);
    bool tensorExist = (tensorStorageShape != nullptr);
    return tensorExist;
}

static ge::graphStatus CheckGmm1Shape(gert::TilingContext &context, FusedDeepMoeTilingData &tilingData)
{
    const char *nodeName = context.GetNodeName();
    uint32_t moeExpertNumPerRank = tilingData.fusedDeepMoeInfo.moeExpertNumPerRank;
    uint32_t h = tilingData.fusedDeepMoeInfo.h;
    uint32_t gmm1ListLen = CountTensorListLen(context, INPUT_GMM1_WEIGHT_INDEX);
    auto gmm1FirstTensorElement = context.GetDynamicInputTensor(INPUT_GMM1_WEIGHT_INDEX, 0);
    OPS_ERR_IF(gmm1FirstTensorElement == nullptr,
        OPS_LOG_E(nodeName, "gmm1Weight is null."), return ge::GRAPH_FAILED);
    auto gmm1FirstTensorElementShape = gmm1FirstTensorElement->GetOriginShape();
    uint32_t elementDims = gmm1FirstTensorElementShape.GetDimNum();
    uint32_t epRankId = tilingData.fusedDeepMoeInfo.epRankId;
    uint32_t localExpertNum = moeExpertNumPerRank;

    OPS_ERR_IF(elementDims != TWO_DIMS && elementDims != THREE_DIMS,
        OPS_LOG_E(nodeName, "gmm1Weight shape is invalid."),
        return ge::GRAPH_FAILED);
    if (gmm1ListLen > 1) { // List
        OPS_ERR_IF(gmm1ListLen != localExpertNum,
            OPS_LOG_E(nodeName, "gmm1 listlen does not equals to localExpertNum."), return ge::GRAPH_FAILED);
        OPS_ERR_IF(h != gmm1FirstTensorElementShape.GetDim(0),
            OPS_LOG_E(nodeName, "gmm1Weight input length does not equals to token hidden size."),
            return ge::GRAPH_FAILED);
        tilingData.fusedDeepMoeInfo.gmm1HLen =
            static_cast<uint64_t>(gmm1FirstTensorElementShape.GetDim(TENSOR_HIDDEN_INDEX));
        tilingData.fusedDeepMoeInfo.isTensorList = true;
    } else { // Single
        if (elementDims == TWO_DIMS) {  // one localExpert perRank
            OPS_ERR_IF(h != gmm1FirstTensorElementShape.GetDim(0),
                OPS_LOG_E(nodeName, "gmm1Weight input length does not equals to token hidden size."),
                return ge::GRAPH_FAILED);
            tilingData.fusedDeepMoeInfo.gmm1HLen =
                static_cast<uint64_t>(gmm1FirstTensorElementShape.GetDim(SINGLE_HIDDEN_INDEX - 1));
        } else {    // multi localExperts perRank
            OPS_ERR_IF(localExpertNum != gmm1FirstTensorElementShape.GetDim(0),
                OPS_LOG_E(nodeName, "gmm1Weight does not match local expert number per rank."),
                return ge::GRAPH_FAILED);
            OPS_ERR_IF(h != gmm1FirstTensorElementShape.GetDim(1),
                OPS_LOG_E(nodeName, "gmm1Weight input length does not equals to token hidden size."),
                return ge::GRAPH_FAILED);
            tilingData.fusedDeepMoeInfo.gmm1HLen =
                static_cast<uint64_t>(gmm1FirstTensorElementShape.GetDim(SINGLE_HIDDEN_INDEX));
        }
        tilingData.fusedDeepMoeInfo.isTensorList = false;
    }
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus CheckShareExpertShapes(gert::TilingContext &context, FusedDeepMoeTilingData &tilingData)
{
    const char *nodeName = context.GetNodeName();
    uint32_t h = tilingData.fusedDeepMoeInfo.h;

    // Check share_gmm1_weight: [h, shareGmm1HLen] (2D) or [1, h, shareGmm1HLen] (3D)
    const gert::StorageShape* shareGmm1WeightStorageShape =
        context.GetOptionalInputShape(INPUT_SHARE_GMM1_WEIGHT_INDEX);
    auto shareGmm1OriginShape = shareGmm1WeightStorageShape->GetOriginShape();
    uint32_t gmm1WeightDims = shareGmm1OriginShape.GetDimNum();
    OPS_ERR_IF(gmm1WeightDims != TWO_DIMS && gmm1WeightDims != THREE_DIMS,
        OPS_LOG_E(nodeName, "shareGmm1Weight shape is invalid."),
        return ge::GRAPH_FAILED);

    uint64_t shareGmm1HLen = 0;
    if (gmm1WeightDims == TWO_DIMS) {  // [h, shareGmm1HLen] format
        OPS_ERR_IF(h != shareGmm1OriginShape.GetDim(0),
            OPS_LOG_E(nodeName,
                "shareGmm1Weight dim0 should be h(%u), but got %ld.", h, shareGmm1OriginShape.GetDim(0)),
            return ge::GRAPH_FAILED);
        shareGmm1HLen = static_cast<uint64_t>(shareGmm1OriginShape.GetDim(1));
    } else {    // [1, h, shareGmm1HLen] format (three dims)
        OPS_ERR_IF(1 != shareGmm1OriginShape.GetDim(0),
            OPS_LOG_E(nodeName,
                "shareGmm1Weight dim0 should be 1 for shared expert, but got %ld.", shareGmm1OriginShape.GetDim(0)),
            return ge::GRAPH_FAILED);
        OPS_ERR_IF(h != shareGmm1OriginShape.GetDim(1),
            OPS_LOG_E(nodeName,
                "shareGmm1Weight dim1 should be h(%u), but got %ld.", h, shareGmm1OriginShape.GetDim(1)),
            return ge::GRAPH_FAILED);
        shareGmm1HLen = static_cast<uint64_t>(shareGmm1OriginShape.GetDim(2));
    }
    tilingData.fusedDeepMoeInfo.shareGmm1HLen = shareGmm1HLen;
    OPS_ERR_IF(
        shareGmm1HLen < MIN_GMM1_HIDDEN || shareGmm1HLen > MAX_GMM1_HIDDEN,
        OPS_LOG_E(nodeName, "shareGmm1 hidden size is invalid. Only support [%u, %u].",
            MIN_GMM1_HIDDEN, MAX_GMM1_HIDDEN),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(shareGmm1HLen % GMM1_HIDDEN_ALIGN != 0,
        OPS_LOG_E(nodeName, "shareGmm1 hidden size must be divisible by %u, but got %lu.",
            GMM1_HIDDEN_ALIGN, shareGmm1HLen),
        return ge::GRAPH_FAILED);

    // Check share_gmm1_weight_scale: [shareGmm1HLen] (1D) or [1, shareGmm1HLen] (2D)
    const gert::StorageShape* shareGmm1ScaleStorageShape =
        context.GetOptionalInputShape(INPUT_SHARE_GMM1_WEIGHT_SCALE_INDEX);
    OPS_ERR_IF(shareGmm1ScaleStorageShape == nullptr,
        OPS_LOG_E(nodeName, "share_gmm1_weight_scale must be provided when shared expert is enabled."),
        return ge::GRAPH_FAILED);
    auto shareGmm1ScaleOriginShape = shareGmm1ScaleStorageShape->GetOriginShape();
    uint32_t gmm1ScaleDims = shareGmm1ScaleOriginShape.GetDimNum();
    OPS_ERR_IF(gmm1ScaleDims != ONE_DIMS && gmm1ScaleDims != TWO_DIMS,
        OPS_LOG_E(nodeName, "shareGmm1Scale shape dims must be 1 or 2, but current dim num is %u.",
            gmm1ScaleDims),
        return ge::GRAPH_FAILED);
    if (gmm1ScaleDims == ONE_DIMS) {  // [shareGmm1HLen] format
        OPS_ERR_IF(static_cast<uint64_t>(shareGmm1ScaleOriginShape.GetDim(0)) != shareGmm1HLen,
            OPS_LOG_E(nodeName, "shareGmm1Scale length should be shareGmm1HLen(%lu), but got %ld.",
                shareGmm1HLen, shareGmm1ScaleOriginShape.GetDim(0)),
            return ge::GRAPH_FAILED);
    } else {    // [1, shareGmm1HLen] format (2D)
        OPS_ERR_IF(1 != shareGmm1ScaleOriginShape.GetDim(0),
            OPS_LOG_E(nodeName, "shareGmm1Scale dim0 should be 1, but got %ld.",
                shareGmm1ScaleOriginShape.GetDim(0)),
            return ge::GRAPH_FAILED);
        OPS_ERR_IF(static_cast<uint64_t>(shareGmm1ScaleOriginShape.GetDim(1)) != shareGmm1HLen,
            OPS_LOG_E(nodeName, "shareGmm1Scale dim1 should be shareGmm1HLen(%lu), but got %ld.",
                shareGmm1HLen, shareGmm1ScaleOriginShape.GetDim(1)),
            return ge::GRAPH_FAILED);
    }

    // Check share_gmm2_weight: [shareGmm1HLen/2, h] (2D) or [1, shareGmm1HLen/2, h] (3D)
    const gert::StorageShape* shareGmm2WeightStorageShape =
        context.GetOptionalInputShape(INPUT_SHARE_GMM2_WEIGHT_INDEX);
    OPS_ERR_IF(shareGmm2WeightStorageShape == nullptr,
        OPS_LOG_E(nodeName, "share_gmm2_weight must be provided when shared expert is enabled."),
        return ge::GRAPH_FAILED);
    auto shareGmm2OriginShape = shareGmm2WeightStorageShape->GetOriginShape();
    uint32_t gmm2WeightDims = shareGmm2OriginShape.GetDimNum();
    OPS_ERR_IF(gmm2WeightDims != TWO_DIMS && gmm2WeightDims != THREE_DIMS,
        OPS_LOG_E(nodeName, "shareGmm2Weight shape is invalid."),
        return ge::GRAPH_FAILED);

    uint64_t shareGmm2InputDim = shareGmm1HLen / 2;
    if (gmm2WeightDims == TWO_DIMS) {  // [shareGmm1HLen/2, h] format
        OPS_ERR_IF(static_cast<uint64_t>(shareGmm2OriginShape.GetDim(0)) != shareGmm2InputDim,
            OPS_LOG_E(nodeName, "shareGmm2Weight dim0 should be shareGmm1HLen/2(%lu), but got %ld.",
                shareGmm2InputDim, shareGmm2OriginShape.GetDim(0)),
            return ge::GRAPH_FAILED);
        OPS_ERR_IF(h != shareGmm2OriginShape.GetDim(1),
            OPS_LOG_E(nodeName,
                "shareGmm2Weight dim1 should be h(%u), but got %ld.", h, shareGmm2OriginShape.GetDim(1)),
            return ge::GRAPH_FAILED);
    } else {    // [1, shareGmm1HLen/2, h] format (three dims)
        OPS_ERR_IF(1 != shareGmm2OriginShape.GetDim(0),
            OPS_LOG_E(nodeName,
                "shareGmm2Weight dim0 should be 1 for shared expert, but got %ld.", shareGmm2OriginShape.GetDim(0)),
            return ge::GRAPH_FAILED);
        OPS_ERR_IF(static_cast<uint64_t>(shareGmm2OriginShape.GetDim(1)) != shareGmm2InputDim,
            OPS_LOG_E(nodeName, "shareGmm2Weight dim1 should be shareGmm1HLen/2(%lu), but got %ld.",
                shareGmm2InputDim, shareGmm2OriginShape.GetDim(1)),
            return ge::GRAPH_FAILED);
        OPS_ERR_IF(h != shareGmm2OriginShape.GetDim(2),
            OPS_LOG_E(nodeName,
                "shareGmm2Weight dim2 should be h(%u), but got %ld.", h, shareGmm2OriginShape.GetDim(2)),
            return ge::GRAPH_FAILED);
    }

    // Check share_gmm2_weight_scale: [h] (1D) or [1, h] (2D)
    const gert::StorageShape* shareGmm2ScaleStorageShape =
        context.GetOptionalInputShape(INPUT_SHARE_GMM2_WEIGHT_SCALE_INDEX);
    OPS_ERR_IF(shareGmm2ScaleStorageShape == nullptr,
        OPS_LOG_E(nodeName, "share_gmm2_weight_scale must be provided when shared expert is enabled."),
        return ge::GRAPH_FAILED);
    auto shareGmm2ScaleOriginShape = shareGmm2ScaleStorageShape->GetOriginShape();
    uint32_t gmm2ScaleDims = shareGmm2ScaleOriginShape.GetDimNum();
    OPS_ERR_IF(gmm2ScaleDims != ONE_DIMS && gmm2ScaleDims != TWO_DIMS,
        OPS_LOG_E(nodeName, "shareGmm2Scale shape dims must be 1 or 2, but current dim num is %u.",
            gmm2ScaleDims),
        return ge::GRAPH_FAILED);
    if (gmm2ScaleDims == ONE_DIMS) {  // [h] format
        OPS_ERR_IF(h != shareGmm2ScaleOriginShape.GetDim(0),
            OPS_LOG_E(nodeName, "shareGmm2Scale length should be h(%u), but got %ld.",
                h, shareGmm2ScaleOriginShape.GetDim(0)),
            return ge::GRAPH_FAILED);
    } else {    // [1, h] format (2D)
        OPS_ERR_IF(1 != shareGmm2ScaleOriginShape.GetDim(0),
            OPS_LOG_E(nodeName, "shareGmm2Scale dim0 should be 1, but got %ld.",
                shareGmm2ScaleOriginShape.GetDim(0)),
            return ge::GRAPH_FAILED);
        OPS_ERR_IF(h != shareGmm2ScaleOriginShape.GetDim(1),
            OPS_LOG_E(nodeName, "shareGmm2Scale dim1 should be h(%u), but got %ld.",
                h, shareGmm2ScaleOriginShape.GetDim(1)),
            return ge::GRAPH_FAILED);
    }

    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus CheckShareExpertDtypes(gert::TilingContext &context, FusedDeepMoeTilingData &tilingData)
{
    const char *nodeName = context.GetNodeName();
    auto gmm1ScaleTensor = context.GetDynamicInputTensor(INPUT_GMM1_WEIGHT_SCALE_INDEX, 0);
    auto gmm2ScaleTensor = context.GetDynamicInputTensor(INPUT_GMM2_WEIGHT_SCALE_INDEX, 0);
    auto shareGmm1ScaleTensor = context.GetOptionalInputTensor(INPUT_SHARE_GMM1_WEIGHT_SCALE_INDEX);
    auto shareGmm2ScaleTensor = context.GetOptionalInputTensor(INPUT_SHARE_GMM2_WEIGHT_SCALE_INDEX);
    OPS_ERR_IF((shareGmm1ScaleTensor->GetDataType() != gmm1ScaleTensor->GetDataType()),
        OPS_LOG_E(nodeName, "share expert weight1 scale datatype (%d) must be same with routed experts'(%d).",
            static_cast<ge::DataType>(shareGmm1ScaleTensor->GetDataType()),
            static_cast<ge::DataType>(gmm1ScaleTensor->GetDataType())
        ),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF((shareGmm2ScaleTensor->GetDataType() != gmm2ScaleTensor->GetDataType()),
        OPS_LOG_E(nodeName, "share expert weight2 scale datatype (%d) must be same with routed experts'(%d).",
            static_cast<ge::DataType>(shareGmm2ScaleTensor->GetDataType()),
            static_cast<ge::DataType>(gmm2ScaleTensor->GetDataType())
        ),
        return ge::GRAPH_FAILED);
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus CheckGmm1ScaleShape(gert::TilingContext &context,
                                           const FusedDeepMoeTilingData &tilingData)
{
    const char *nodeName = context.GetNodeName();
    uint32_t moeExpertNumPerRank = tilingData.fusedDeepMoeInfo.moeExpertNumPerRank;
    uint32_t n = tilingData.fusedDeepMoeInfo.gmm1HLen;
    uint32_t epRankId = tilingData.fusedDeepMoeInfo.epRankId;
    uint32_t localExpertNum = moeExpertNumPerRank;
    bool listFlag = false;

    uint32_t gmm1ScaleListLen = CountTensorListLen(context, INPUT_GMM1_WEIGHT_SCALE_INDEX);
    auto gmm1ScaleFirstTensorElement = context.GetDynamicInputTensor(INPUT_GMM1_WEIGHT_SCALE_INDEX, 0);
    OPS_ERR_IF(gmm1ScaleFirstTensorElement == nullptr,
        OPS_LOG_E(nodeName, "gmm1Scale is null."), return ge::GRAPH_FAILED);
    auto gmm1ScaleFirstTensorElementShape = gmm1ScaleFirstTensorElement->GetOriginShape();
    uint32_t elementDims = gmm1ScaleFirstTensorElementShape.GetDimNum();
    OPS_ERR_IF(elementDims != 1 && elementDims != 2, OPS_LOG_E(nodeName, "gmm1WeightScale shape is invalid."),
        return ge::GRAPH_FAILED);
    if (gmm1ScaleListLen > 1) { // List
        OPS_ERR_IF(gmm1ScaleListLen != localExpertNum,
            OPS_LOG_E(nodeName, "gmm1scale listlen does not equals to localExpertNum."), return ge::GRAPH_FAILED);
        OPS_ERR_IF(n != gmm1ScaleFirstTensorElementShape.GetDim(0),
            OPS_LOG_E(nodeName, "gmm1Scale length does not equals to gmm1 hidden size."), return ge::GRAPH_FAILED);
        listFlag = true;
    } else { // Single
        if (elementDims == 1) { // one localExpert perRank
            OPS_ERR_IF(n != gmm1ScaleFirstTensorElementShape.GetDim(0),
                OPS_LOG_E(nodeName, "gmm1Scale length does not equals to gmm1 hidden size."), return ge::GRAPH_FAILED);
        } else { // multi localExperts perRank
            OPS_ERR_IF(localExpertNum != gmm1ScaleFirstTensorElementShape.GetDim(0),
                OPS_LOG_E(nodeName, "gmm1Scale does not match local expert number perRank."), return ge::GRAPH_FAILED);
            OPS_ERR_IF(n != gmm1ScaleFirstTensorElementShape.GetDim(1),
                OPS_LOG_E(nodeName, "gmm1Scale length does not equals to gmm1 hidden size."), return ge::GRAPH_FAILED);
        }
    }
    OPS_ERR_IF(listFlag != tilingData.fusedDeepMoeInfo.isTensorList,
        OPS_LOG_E(nodeName, "gmm1Scale listFlag does not match gmm1Weight listFlag."), return ge::GRAPH_FAILED);

    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus CheckGmm2Shape(const gert::TilingContext &context, const FusedDeepMoeTilingData &tilingData)
{
    const char *nodeName = context.GetNodeName();
    uint32_t moeExpertNumPerRank = tilingData.fusedDeepMoeInfo.moeExpertNumPerRank;
    uint32_t h = tilingData.fusedDeepMoeInfo.h;
    uint32_t n = tilingData.fusedDeepMoeInfo.gmm1HLen;
    uint32_t epRankId = tilingData.fusedDeepMoeInfo.epRankId;
    uint32_t localExpertNum = moeExpertNumPerRank;
    bool listFlag = false;

    uint32_t gmm2ListLen = CountTensorListLen(context, INPUT_GMM2_WEIGHT_INDEX);
    auto gmm2FirstTensorElement = context.GetDynamicInputTensor(INPUT_GMM2_WEIGHT_INDEX, 0);
    OPS_ERR_IF(gmm2FirstTensorElement == nullptr,
        OPS_LOG_E(nodeName, "gmm2Weight is null."), return ge::GRAPH_FAILED);
    auto gmm2FirstTensorElementShape = gmm2FirstTensorElement->GetOriginShape();
    uint32_t elementDims = gmm2FirstTensorElementShape.GetDimNum();
    OPS_ERR_IF(elementDims != 2 && elementDims != 3, OPS_LOG_E(nodeName, "gmm2Weight shape is invalid."),
        return ge::GRAPH_FAILED);
    if (gmm2ListLen > 1) { // List
        OPS_ERR_IF(gmm2ListLen != localExpertNum,
            OPS_LOG_E(nodeName, "gmm2 does not match local expert number perRank."), return ge::GRAPH_FAILED);
        OPS_ERR_IF(n / 2 != gmm2FirstTensorElementShape.GetDim(0),
            OPS_LOG_E(nodeName, "gmm2 does not match half of gmm1 hidden size."), return ge::GRAPH_FAILED);
        OPS_ERR_IF(h != gmm2FirstTensorElementShape.GetDim(1),
            OPS_LOG_E(nodeName, "gmm2 does not match token hidden size."), return ge::GRAPH_FAILED);
        listFlag = true;
    } else { // Single
        if (elementDims == TWO_DIMS) { // one localExpert perRank
            OPS_ERR_IF(n / 2 != gmm2FirstTensorElementShape.GetDim(0),
                OPS_LOG_E(nodeName, "gmm2 does not match half of gmm1 hidden size."), return ge::GRAPH_FAILED);
            OPS_ERR_IF(h != gmm2FirstTensorElementShape.GetDim(1),
                OPS_LOG_E(nodeName, "gmm2 does not match token hidden size."), return ge::GRAPH_FAILED);
        } else { // multi localExperts perRank
            OPS_ERR_IF(localExpertNum != gmm2FirstTensorElementShape.GetDim(0),
                OPS_LOG_E(nodeName, "gmm2 does not match local expert num perRank."), return ge::GRAPH_FAILED);
            OPS_ERR_IF(n / 2 != gmm2FirstTensorElementShape.GetDim(1),
                OPS_LOG_E(nodeName, "gmm2 does not match half of gmm1 hidden size."), return ge::GRAPH_FAILED);
            OPS_ERR_IF(h != gmm2FirstTensorElementShape.GetDim(2),
                OPS_LOG_E(nodeName, "gmm2 does not match token hidden size."), return ge::GRAPH_FAILED);
        }
    }
    OPS_ERR_IF(listFlag != tilingData.fusedDeepMoeInfo.isTensorList,
        OPS_LOG_E(nodeName, "gmm2 listFlag does not match gmm1Weight listFlag."), return ge::GRAPH_FAILED);

    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus CheckGmm2ScaleShape(gert::TilingContext &context,
                                           const FusedDeepMoeTilingData &tilingData)
{
    const char *nodeName = context.GetNodeName();
    uint32_t moeExpertNumPerRank = tilingData.fusedDeepMoeInfo.moeExpertNumPerRank;
    uint32_t h = tilingData.fusedDeepMoeInfo.h;
    uint32_t epRankId = tilingData.fusedDeepMoeInfo.epRankId;
    uint32_t localExpertNum = moeExpertNumPerRank;
    bool listFlag = false;

    uint32_t gmm2ScaleListLen = CountTensorListLen(context, INPUT_GMM2_WEIGHT_SCALE_INDEX);
    auto gmm2ScaleFirstTensorElement = context.GetDynamicInputTensor(INPUT_GMM2_WEIGHT_SCALE_INDEX, 0);
    OPS_ERR_IF(gmm2ScaleFirstTensorElement == nullptr,
        OPS_LOG_E(nodeName, "gmm2Scale is null."), return ge::GRAPH_FAILED);
    auto gmm2ScaleFirstTensorElementShape = gmm2ScaleFirstTensorElement->GetOriginShape();
    uint32_t elementDims = gmm2ScaleFirstTensorElementShape.GetDimNum();
    OPS_ERR_IF(elementDims != 1 && elementDims != 2, OPS_LOG_E(nodeName, "gmm2WeightScale shape is invalid."),
        return ge::GRAPH_FAILED);
    if (gmm2ScaleListLen > 1) { // List
        OPS_ERR_IF(gmm2ScaleListLen != localExpertNum,
            OPS_LOG_E(nodeName, "gmm2scale listlen does not equals to localExpertNum."), return ge::GRAPH_FAILED);
        OPS_ERR_IF(h != gmm2ScaleFirstTensorElementShape.GetDim(0),
            OPS_LOG_E(nodeName, "gmm2Scale does not match token hidden size."), return ge::GRAPH_FAILED);
        listFlag = true;
    } else { // Single
        if (elementDims == 1) { // one localExpert perRank
            OPS_ERR_IF(h != gmm2ScaleFirstTensorElementShape.GetDim(0),
                OPS_LOG_E(nodeName, "gmm2Scale does not match token hidden size."), return ge::GRAPH_FAILED);
        } else { // multi localExperts perRank
            OPS_ERR_IF(localExpertNum != gmm2ScaleFirstTensorElementShape.GetDim(0),
                OPS_LOG_E(nodeName, "gmm2Scale does not match local expert number perRank."), return ge::GRAPH_FAILED);
            OPS_ERR_IF(h != gmm2ScaleFirstTensorElementShape.GetDim(1),
                OPS_LOG_E(nodeName, "gmm2Scale does not match token hidden size."), return ge::GRAPH_FAILED);
        }
    }
    OPS_ERR_IF(listFlag != tilingData.fusedDeepMoeInfo.isTensorList,
        OPS_LOG_E(nodeName, "gmm2Scale listFlag does not match gmm1Weight listFlag."), return ge::GRAPH_FAILED);

    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus CheckWeightTensorList(gert::TilingContext &context,
                                             FusedDeepMoeTilingData &tilingData)
{
    if (CheckGmm1Shape(context, tilingData) == ge::GRAPH_SUCCESS &&
        CheckGmm1ScaleShape(context, tilingData) == ge::GRAPH_SUCCESS &&
        CheckGmm2Shape(context, tilingData) == ge::GRAPH_SUCCESS &&
        CheckGmm2ScaleShape(context, tilingData) == ge::GRAPH_SUCCESS) {
        return ge::GRAPH_SUCCESS;
    }
    return ge::GRAPH_FAILED;
}

ge::graphStatus CheckXActiveMaskShape(const gert::TilingContext &context, const char *nodeName,
                                      const FusedDeepMoeTilingData &tilingData)
{
    uint32_t batchSize = tilingData.fusedDeepMoeInfo.bs;
    const gert::StorageShape* xActiveMaskStorageShape = context.GetOptionalInputShape(
        INPUT_SHARE_X_ACTIVE_MASK_INDEX);
    auto xActiveMaskTensor = context.GetOptionalInputTensor(INPUT_SHARE_X_ACTIVE_MASK_INDEX);
    OPS_ERR_IF(xActiveMaskTensor == nullptr, OPS_LOG_E(nodeName, "xActiveMask tensor is null."),
        return ge::GRAPH_FAILED);
    // Kernel binds this as __gm__ bool* and copies batchSize bytes; a wider dtype under-reads
    // and scrambles activeMaskBsCnt the same way the zb path documents.
    OPS_ERR_IF((xActiveMaskTensor->GetDataType() != ge::DT_BOOL),
        OPS_LOG_E(nodeName, "xActiveMask datatype is invalid, datatype should be bool, but is %d.",
            static_cast<ge::DataType>(xActiveMaskTensor->GetDataType())), return ge::GRAPH_FAILED);
    OPS_ERR_IF(xActiveMaskStorageShape->GetStorageShape().GetDimNum() != ONE_DIMS,
        OPS_LOG_E(nodeName, " xActiveMask scale shape dims must be 1, but current dim num is %lu.",
            xActiveMaskStorageShape->GetStorageShape().GetDimNum()),
        return ge::GRAPH_FAILED);
    const int64_t xActiveMaskDim0 = xActiveMaskStorageShape->GetStorageShape().GetDim(0);
    OPS_ERR_IF(xActiveMaskDim0 != batchSize,
        OPS_LOG_E(nodeName,
            "xActiveMask Dim0 must be batchSize(%u), but current dim is %ld.", batchSize, xActiveMaskDim0),
        return ge::GRAPH_FAILED);
    return ge::GRAPH_SUCCESS;
}

ge::graphStatus CheckSmoothScales(const gert::TilingContext &context, const char *nodeName,
    const FusedDeepMoeTilingData &tilingData, bool calShareExpert)
{
    uint32_t moeExpertNum = tilingData.fusedDeepMoeInfo.moeExpertNum;
    uint32_t h = tilingData.fusedDeepMoeInfo.h;
    auto expertSmoothScalesTensor = context.GetOptionalInputTensor(INPUT_SMOOTH_SCALE_INDEX);
    const gert::StorageShape* expertSmoothScalesStorageShape = context.GetOptionalInputShape(
        INPUT_SMOOTH_SCALE_INDEX);
    auto expertSmoothScalesOriginShape = expertSmoothScalesStorageShape->GetOriginShape();
    OPS_ERR_IF((expertSmoothScalesTensor->GetDataType() != ge::DT_FLOAT),
        OPS_LOG_E(nodeName, "expertSmoothScales datatype is invalid, datatype should be float32, but is %d.",
            static_cast<ge::DataType>(expertSmoothScalesTensor->GetDataType())),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(expertSmoothScalesStorageShape->GetStorageShape().GetDimNum() != TWO_DIMS,
        OPS_LOG_E(nodeName, "expertSmoothScales shape dims must be 2, but current dim num is %lu.",
            expertSmoothScalesStorageShape->GetStorageShape().GetDimNum()),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(expertSmoothScalesOriginShape.GetDim(0) != moeExpertNum,
        OPS_LOG_E(nodeName, "expertSmoothScales dim-0 must be equal moeExpertNum."),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(expertSmoothScalesOriginShape.GetDim(1) != h,
        OPS_LOG_E(nodeName, "expertSmoothScales dim-1 must be equal to token hidden size."),
        return ge::GRAPH_FAILED);

    if (calShareExpert) {
        bool shareSmoothScalesExist = CheckOptionalInputExist(context, INPUT_SHARE_SMOOTH_SCALE_INDEX);
        OPS_ERR_IF(!shareSmoothScalesExist,
            OPS_LOG_E(nodeName,
                "When routed expert smooth scales exist, shared expert smooth scales must exist, too."),
            return ge::GRAPH_FAILED);
        auto shareSmoothScalesTensor = context.GetOptionalInputTensor(INPUT_SHARE_SMOOTH_SCALE_INDEX);
        const gert::StorageShape* shareSmoothScalesStorageShape = context.GetOptionalInputShape(
            INPUT_SHARE_SMOOTH_SCALE_INDEX);
        auto shareSmoothScalesOriginShape = shareSmoothScalesStorageShape->GetOriginShape();
        OPS_ERR_IF((shareSmoothScalesTensor->GetDataType() != ge::DT_FLOAT),
            OPS_LOG_E(nodeName, "shareSmoothScales datatype is invalid, datatype should be float32, but is %d.",
                static_cast<ge::DataType>(shareSmoothScalesTensor->GetDataType())),
            return ge::GRAPH_FAILED);
        OPS_ERR_IF(shareSmoothScalesStorageShape->GetStorageShape().GetDimNum() != ONE_DIMS,
            OPS_LOG_E(nodeName, "shareSmoothScales shape dims must be 1, but current dim num is %lu.",
                shareSmoothScalesStorageShape->GetStorageShape().GetDimNum()),
            return ge::GRAPH_FAILED);
        OPS_ERR_IF(shareSmoothScalesOriginShape.GetDim(0) != h,
            OPS_LOG_E(nodeName, "shareSmoothScales dim-0 must be equal to token hidden size."),
            return ge::GRAPH_FAILED);
    }

    return ge::GRAPH_SUCCESS;
}

// Slot length is globalBs / ep. 0 means every rank has this batch. Any other value
// must cover this rank's bs, or a later token from the same expert writes past the slot.
static ge::graphStatus CheckGlobalBatchSize(const char *nodeName, FusedDeepMoeTilingData &tilingData,
    uint32_t batchSize)
{
    uint32_t globalBatchSize = tilingData.fusedDeepMoeInfo.globalBs;
    uint32_t epRankSize = tilingData.fusedDeepMoeInfo.epRankSize;
    const uint64_t minGlobalBs = static_cast<uint64_t>(epRankSize) * batchSize;
    if (globalBatchSize == 0) {
        OPS_ERR_IF(minGlobalBs > UINT32_MAX,
            OPS_LOG_E(nodeName,
                "globalBs derived from bs * epRankSize exceeds uint32, bs=%u, epRankSize=%u.",
                batchSize, epRankSize),
            return ge::GRAPH_FAILED);
        tilingData.fusedDeepMoeInfo.globalBs = static_cast<uint32_t>(minGlobalBs);
    } else {
        OPS_ERR_IF(static_cast<uint64_t>(globalBatchSize) < minGlobalBs ||
            (globalBatchSize % epRankSize) != 0,
            OPS_LOG_E(nodeName,
                "globalBs is invalid, only support 0 or maxBs * epRankSize "
                "(maxBs is the largest bs on all ranks), but got globalBs=%u, bs=%u, epRankSize=%u.",
                globalBatchSize, batchSize, epRankSize),
            return ge::GRAPH_FAILED);
    }
    return ge::GRAPH_SUCCESS;
}

static uint32_t GetBatchSizeLimit(const FusedDeepMoeInfo &info)
{
    // Limit larger batches to the split receive path. Top-K bounds the route
    // buffers (at most 4096 entries), and H bounds the per-token UB scratch.
    const bool splitRecv = info.moeExpertNumPerRank > 1 && info.moeExpertNumPerRank <= info.aicNum &&
                           info.moeExpertNumPerRank <= FdmRecvState::MAX_GROUPS &&
                           info.epRankSize > 0 && info.epRankSize <= FdmRecvState::MAX_SPLIT_EP;
    const bool fits = info.k > 0 && info.k <= LARGE_BATCH_MAX_TOP_K && info.h <= LARGE_BATCH_MAX_HIDDEN &&
                      info.globalBs <= static_cast<uint64_t>(info.epRankSize) * LARGE_BATCH_MAX_SIZE;
    return splitRecv && fits ? LARGE_BATCH_MAX_SIZE : MAX_BATCH_SIZE;
}

static ge::graphStatus CheckData(const char *nodeName, FusedDeepMoeTilingData &tilingData)
{
    uint32_t batchSize = tilingData.fusedDeepMoeInfo.bs;
    OPS_ERR_IF(batchSize < MIN_BATCH_SIZE, OPS_LOG_E(nodeName, "batchSize(bs) must >= %u.", MIN_BATCH_SIZE),
        return ge::GRAPH_FAILED);
    const uint32_t limit = GetBatchSizeLimit(tilingData.fusedDeepMoeInfo);
    OPS_ERR_IF(batchSize > limit, OPS_LOG_E(nodeName, "batchSize(bs) must <= %u.", limit),
        return ge::GRAPH_FAILED);
    uint32_t tokenLength = tilingData.fusedDeepMoeInfo.h;
    OPS_ERR_IF(
        tokenLength < MIN_TOKEN_LENGTH || tokenLength > MAX_TOKEN_LENGTH,
        OPS_LOG_E(nodeName, "tokenLength(h) is invalid. Only support [%u, %u].", MIN_TOKEN_LENGTH, MAX_TOKEN_LENGTH),
        return ge::GRAPH_FAILED);
    uint32_t gmm1HLen = tilingData.fusedDeepMoeInfo.gmm1HLen;
    OPS_ERR_IF(
        gmm1HLen < MIN_GMM1_HIDDEN || gmm1HLen > MAX_GMM1_HIDDEN,
        OPS_LOG_E(nodeName, "gmm1 hidden size is invalid. Only support [%u, %u].", MIN_GMM1_HIDDEN, MAX_GMM1_HIDDEN),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(gmm1HLen % GMM1_REDUCE_WIDTH_DIVISOR != 0,
        OPS_LOG_E(nodeName, "gmm1 hidden size must be divisible by %u, but got %u.",
            GMM1_REDUCE_WIDTH_DIVISOR, gmm1HLen),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(gmm1HLen % GMM1_REDUCE_ALIGN != 0,
        OPS_LOG_E(nodeName, "gmm1 hidden size must be divisible by %u, but got %u.",
            GMM1_REDUCE_ALIGN, gmm1HLen),
        return ge::GRAPH_FAILED);
    uint32_t topK = tilingData.fusedDeepMoeInfo.k;
    OPS_ERR_IF(topK > SUPPORT_TOP_K, OPS_LOG_E(nodeName, "topK(k) must <= %u.", SUPPORT_TOP_K),
        return ge::GRAPH_FAILED);
    uint32_t moeExpertNumPerRank = tilingData.fusedDeepMoeInfo.moeExpertNumPerRank;
    if (moeExpertNumPerRank != 1) {  // deep fuse: per-expert status slots are window-budget-capped
        // One receive AIV per launched AIC, with two AIV self-state slots per AIC.
        const uint32_t aicNum = tilingData.fusedDeepMoeInfo.aicNum;
        OPS_ERR_IF(aicNum > FdmRecvState::MAX_CORES,
            OPS_LOG_E(nodeName, "deep fuse supports at most %u receive cores, got %u.",
                FdmRecvState::MAX_CORES, aicNum),
            return ge::GRAPH_FAILED);
        OPS_ERR_IF(moeExpertNumPerRank > MAX_DEEP_FUSE_EXPERT_PER_RANK,
            OPS_LOG_E(nodeName, "deep fuse (moeExpertNumPerRank != 1) supports at most %u experts per rank"
                " (128B status slots in the 1MB windowsExp), but got %u.",
                MAX_DEEP_FUSE_EXPERT_PER_RANK, moeExpertNumPerRank),
            return ge::GRAPH_FAILED);
    }
    OPS_ERR_IF(topK > tilingData.fusedDeepMoeInfo.moeExpertNum,
        OPS_LOG_E(nodeName, "topK(k) must <= moeExpertNum(%u).",
            tilingData.fusedDeepMoeInfo.moeExpertNum),
        return ge::GRAPH_FAILED);
    return CheckGlobalBatchSize(nodeName, tilingData, batchSize);
}

static ge::graphStatus GetAttrAndSetTilingData(const gert::TilingContext &context, const char *nodeName,
                                               FusedDeepMoeTilingData &tilingData, std::string &groupEp)
{
    auto attrs = context.GetAttrs();
    OPS_ERR_IF(attrs == nullptr, OPS_LOG_E(nodeName, "attrs is nullptr."), return ge::GRAPH_FAILED);

    auto groupEpPtr = attrs->GetAttrPointer<char>(static_cast<int>(ATTR_GROUP_EP_INDEX));
    auto epRankSizePtr = attrs->GetAttrPointer<int64_t>(ATTR_EP_RANK_SIZE_INDEX);
    auto epRankIdPtr = attrs->GetAttrPointer<int64_t>(ATTR_EP_RANK_ID_INDEX);
    auto moeExpertNumPtr = attrs->GetAttrPointer<int64_t>(ATTR_MOE_EXPERT_NUM_INDEX);
    auto quantModePtr = attrs->GetAttrPointer<int64_t>(ATTR_QUANT_MODE_INDEX);
    auto globalBsPtr = attrs->GetAttrPointer<int64_t>(ATTR_GLOBAL_BS_INDEX);

    OPS_ERR_IF(*epRankSizePtr <= 0 || *epRankSizePtr > UINT32_MAX,
        OPS_LOG_E(nodeName, "epRankSize is out of valid range."),
        return ge::GRAPH_FAILED);

    OPS_ERR_IF(*epRankIdPtr < 0 || *epRankIdPtr >= *epRankSizePtr,
        OPS_LOG_E(nodeName, "epRankId must be in [0, epRankSize)."),
        return ge::GRAPH_FAILED);

    uint32_t epRankSize = static_cast<uint32_t>(*epRankSizePtr);
    uint32_t epRankId = static_cast<uint32_t>(*epRankIdPtr);
    uint32_t moeExpertNum = static_cast<uint32_t>(*moeExpertNumPtr);
    uint32_t moeExpertNumPerRank = moeExpertNum / epRankSize;

    OPS_ERR_IF(moeExpertNum > MAX_MOE_EXERT_NUM, OPS_LOG_E(nodeName, "moeExpertNum must <= %u.", MAX_MOE_EXERT_NUM),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(moeExpertNumPerRank * epRankSize > MAX_MOE_EXERT_NUM,
        OPS_LOG_E(nodeName, "moeExpertNumPerRank * epRankSize must <= %u.", MAX_MOE_EXERT_NUM),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(moeExpertNum <= 0, OPS_LOG_E(nodeName, "moeExpertNum must > 0."), return ge::GRAPH_FAILED);
    OPS_ERR_IF((moeExpertNum % epRankSize) != 0,
        OPS_LOG_E(nodeName, "moeExpertNum must be divisible by epRankSize."),
        return ge::GRAPH_FAILED);

    // The kernel stores globalBs as uint32. Reject values that would wrap before the
    // slot check, so a passing comparison cannot be stored as a smaller slot.
    const int64_t globalBs = *globalBsPtr;
    OPS_ERR_IF(globalBs < 0 || static_cast<uint64_t>(globalBs) > UINT32_MAX,
        OPS_LOG_E(nodeName, "globalBs is invalid, only support [0, %u], but got globalBs=%ld.",
            UINT32_MAX, globalBs),
        return ge::GRAPH_FAILED);

    groupEp = std::string(groupEpPtr);
    tilingData.fusedDeepMoeInfo.epRankSize = epRankSize;
    tilingData.fusedDeepMoeInfo.epRankId = epRankId;
    tilingData.fusedDeepMoeInfo.moeExpertNum = moeExpertNum;
    tilingData.fusedDeepMoeInfo.quantMode = static_cast<uint32_t>(*quantModePtr);
    tilingData.fusedDeepMoeInfo.globalBs = static_cast<uint32_t>(*globalBsPtr);
    tilingData.fusedDeepMoeInfo.moeExpertNumPerRank = moeExpertNumPerRank;
    return ge::GRAPH_SUCCESS;
}

static void SetHcommCfg(const gert::TilingContext &context, FusedDeepMoeTilingData &tiling, const std::string groupEp)
{
    const char *nodeName = context.GetNodeName();
    OPS_LOG_D(nodeName, "FusedDeepMoe groupEp = %s", groupEp.c_str());
    uint32_t opType = OP_TYPE_ALL_TO_ALL;
    std::string algConfigAllToAllStr = "AlltoAll=level0:fullmesh;level1:pairwise";
    std::string algConfigAllGatherStr = "AllGather=level0:ring";

    AscendC::Mc2CcTilingConfig mc2CcTilingConfig(groupEp, opType, algConfigAllToAllStr);
    mc2CcTilingConfig.GetTiling(tiling.mc2InitTiling);
    mc2CcTilingConfig.GetTiling(tiling.mc2CcTiling);
}

static ge::graphStatus CheckHcclBufferSize(const char *nodeName, FusedDeepMoeTilingData &tilingData)
{
    auto &info = tilingData.fusedDeepMoeInfo;
    info.totalWinSize = Mc2TilingUtils::GetMaxWindowSize();
    const uint64_t dataBytes = static_cast<uint64_t>(info.moeExpertNumPerRank) * info.globalBs * info.h *
                               TOKEN_DTYPE_BYTE_SIZE;
    // Every rank must agree on the split and fit even the last destination's offset in each half.
    const uint64_t rankSkew = info.moeExpertNumPerRank != 1 ?
        static_cast<uint64_t>(info.epRankSize - 1) * FDM_RANK_OFFSET : 0;
    const uint64_t bufferDemand = (dataBytes + rankSkew) * FDM_WINDOW_PARTS;
    OPS_ERR_IF(bufferDemand > info.totalWinSize,
        OPS_LOG_E(nodeName, "HCCL_BUFFSIZE is too small, globalBs=%u, h=%u, moeExpertNumPerRank=%u, "
            "rank offset=%lu bytes, required=%luMB, HCCL_BUFFSIZE=%luMB.",
            info.globalBs, info.h, info.moeExpertNumPerRank, rankSkew, (bufferDemand + MB_SIZE - 1) / MB_SIZE,
            info.totalWinSize / MB_SIZE),
        return ge::GRAPH_FAILED);
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus SetWorkSpace(gert::TilingContext &context, const char *nodeName,
                                    FusedDeepMoeTilingData &tilingData, bool calShareExpert)
{
    size_t *workSpaces = context.GetWorkspaceSizes(1);
    OPS_ERR_IF(workSpaces == nullptr, OPS_LOG_E(nodeName, "workSpaces is nullptr."), return ge::GRAPH_FAILED);
    uint32_t epRankSize = tilingData.fusedDeepMoeInfo.epRankSize;
    uint32_t batchSize = tilingData.fusedDeepMoeInfo.bs;
    uint32_t globalBs = tilingData.fusedDeepMoeInfo.globalBs;
    uint32_t topK = tilingData.fusedDeepMoeInfo.k;
    uint32_t moeExpertNumPerRank = tilingData.fusedDeepMoeInfo.moeExpertNumPerRank;
    uint32_t h = tilingData.fusedDeepMoeInfo.h;
    uint32_t aicNum = tilingData.fusedDeepMoeInfo.aicNum;
    uint32_t shareExpertTokenNum = calShareExpert ? batchSize : 0;
    uint64_t shareGmm1HLen = tilingData.fusedDeepMoeInfo.shareGmm1HLen;
    uint64_t shareGmm2HLen = shareGmm1HLen / 2;
    uint64_t gmm1HLen = tilingData.fusedDeepMoeInfo.gmm1HLen;
    uint64_t gmm2HLen = gmm1HLen / 2;
    const size_t maxTokenNum = static_cast<size_t>(globalBs) * std::min(topK, moeExpertNumPerRank);

    size_t swap1Size = (maxTokenNum * gmm1HLen + shareExpertTokenNum * shareGmm1HLen) * sizeof(int32_t);
    size_t swap2Size = (maxTokenNum * h + shareExpertTokenNum * h) * sizeof(int32_t);
    size_t maxSwapSwigluSize = CeilUp(swap1Size < swap2Size ? swap2Size : swap1Size, GM_ALIGN_SIZE);
    size_t gmm2DepOutSize = CeilUp(moeExpertNumPerRank > 1 ?
        0 : maxTokenNum * h * TOKEN_DTYPE_BYTE_SIZE, GM_ALIGN_SIZE);
    size_t groupListSize = CeilUp(moeExpertNumPerRank * sizeof(int64_t), GM_ALIGN_SIZE);
    // gmm2-moving-forward currentM table appended to the groupList region (deep fuse
    // only): one 2304B row per group (72 private 32B consumer cells) - see the gmm1
    // kernel's last-send-core writer. The kernels derive the table base as ptrGroupList +
    // CeilUp(localExpertNum * 8, 512) - keep in sync.
    if (GMM2_MOVING_FORWARD && moeExpertNumPerRank != 1) {
        groupListSize += CeilUp(moeExpertNumPerRank * GMM2_GROUP_M_CELLS * GMM2_GROUP_M_CELL_BYTES,
                                GM_ALIGN_SIZE);
    }
    size_t expandIdxSize = CeilUp(batchSize * topK * sizeof(int32_t), GM_ALIGN_SIZE);
    size_t epSendCountSize = CeilUp(epRankSize * moeExpertNumPerRank * sizeof(int32_t), GM_ALIGN_SIZE);
    static_assert(FUSED_DEEP_MOE_RECV_WORKSPACE_BYTES % GM_ALIGN_SIZE == 0);
    tilingData.workSpaceOffset.reservedOffset = 0;
    size_t offset = FUSED_DEEP_MOE_RECV_WORKSPACE_BYTES;
#ifdef ENABLE_REUSE_MEMORY
    const size_t shareX1Size = shareExpertTokenNum * h * sizeof(int8_t);
    const size_t shareX2Size = shareExpertTokenNum * shareGmm2HLen * sizeof(int8_t);
    const size_t x1TokenSize = shareX1Size + maxTokenNum * h * sizeof(int8_t);
    const size_t x2TokenSize = shareX2Size + maxTokenNum * gmm2HLen * sizeof(int8_t);
    // Quant writes X2 group by group while GMM1 may still read later X1 rows. Keep the end
    // of each X2 prefix at or before the first unread X1 row. The gap is linear in the
    // routed row count, so checking zero rows (shared only) and maxTokenNum covers every group.
    const size_t shareShift = shareX2Size > shareX1Size ? shareX2Size - shareX1Size : 0;
    const size_t totalShift = x2TokenSize > x1TokenSize ? x2TokenSize - x1TokenSize : 0;
    const size_t x1Shift = CeilUp(std::max(shareShift, totalShift), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.shareX1TokenOffset = offset + x1Shift;
    tilingData.workSpaceOffset.shareX2TokenOffset = offset;
    tilingData.workSpaceOffset.x1TokenOffset = offset + x1Shift + shareX1Size;
    tilingData.workSpaceOffset.x2TokenOffset = offset + shareX2Size;
    offset += x1Shift + CeilUp(x1TokenSize, GM_ALIGN_SIZE);
    const size_t tokenScaleSize = CeilUp((shareExpertTokenNum + maxTokenNum) * sizeof(float), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.shareX1ScaleOffset = offset;
    tilingData.workSpaceOffset.shareX2ScaleOffset = offset;
    tilingData.workSpaceOffset.x1ScaleOffset = offset + shareExpertTokenNum * sizeof(float);
    tilingData.workSpaceOffset.x2ScaleOffset = offset + shareExpertTokenNum * sizeof(float);
    offset += tokenScaleSize;
    tilingData.workSpaceOffset.swapSpaceOffset = offset;
    tilingData.workSpaceOffset.shareSwigluOffset = offset;
    tilingData.workSpaceOffset.swigluOffset = offset + shareExpertTokenNum * shareGmm1HLen * sizeof(float);
    offset += maxSwapSwigluSize;
    tilingData.workSpaceOffset.y2TokenOffset = offset;
#else
    tilingData.workSpaceOffset.shareX1TokenOffset = offset;
    offset += CeilUp(shareExpertTokenNum * h * sizeof(int8_t), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.shareX2TokenOffset = offset;
    offset += CeilUp(shareExpertTokenNum * shareGmm2HLen * sizeof(int8_t), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.x1TokenOffset = offset;
    offset += CeilUp(maxTokenNum * h * sizeof(int8_t), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.x2TokenOffset = offset;
    offset += CeilUp(maxTokenNum * gmm2HLen * sizeof(int8_t), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.shareX1ScaleOffset = offset;
    offset += CeilUp(shareExpertTokenNum * sizeof(float), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.shareX2ScaleOffset = offset;
    offset += CeilUp(shareExpertTokenNum * sizeof(float), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.x1ScaleOffset = offset;
    offset += CeilUp(maxTokenNum * sizeof(float), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.x2ScaleOffset = offset;
    offset += CeilUp(maxTokenNum * sizeof(float), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.swapSpaceOffset = offset;
    offset += maxSwapSwigluSize;
    tilingData.workSpaceOffset.shareSwigluOffset = offset;
    offset += CeilUp(shareExpertTokenNum * shareGmm1HLen * sizeof(float), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.swigluOffset = offset;
    const size_t swigluOutSize = (maxTokenNum * gmm1HLen + shareExpertTokenNum * shareGmm1HLen) * sizeof(float);
    offset += CeilUp(swigluOutSize, GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.y2TokenOffset = offset;
#endif
    tilingData.workSpaceOffset.groupListOffset = tilingData.workSpaceOffset.y2TokenOffset + gmm2DepOutSize;
    tilingData.workSpaceOffset.expandIdxOffset = tilingData.workSpaceOffset.groupListOffset + groupListSize;
    tilingData.workSpaceOffset.epSendCountOffset = tilingData.workSpaceOffset.expandIdxOffset + expandIdxSize;
    const size_t gmm2CStart = tilingData.workSpaceOffset.epSendCountOffset + epSendCountSize;
    // gmm2-moving-forward (deep fuse only): dedicated int32 C buffer, shared expert block at
    // the front followed by the routed groups. The C frontier (width h) overruns the swiglu
    // frontier (width gmm1HLen < h), so C must not stay in the swap region while the quant is
    // still reading swiglu output there.
    size_t gmm2CSize = 0;
    if (GMM2_MOVING_FORWARD && moeExpertNumPerRank != 1) {
        gmm2CSize = CeilUp((maxTokenNum + shareExpertTokenNum) * h * sizeof(int32_t), GM_ALIGN_SIZE);
    }
    tilingData.workSpaceOffset.gmm2COffset = gmm2CSize == 0 ? 0 : gmm2CStart;
    size_t usrSize = gmm2CStart + gmm2CSize;
    workSpaces[0] = SYSTEM_NEED_WORKSPACE + usrSize;
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus FusedDeepMoeTilingFuncImpl(gert::TilingContext &context)
{
    const char *nodeName = context.GetNodeName();
    OPS_ERR_IF(nodeName == nullptr, OPS_LOG_E("unKnownNodeName", "nodeName is nullptr."), return ge::GRAPH_FAILED);
    FusedDeepMoeTilingData *tilingData = context.GetTilingData<FusedDeepMoeTilingData>();
    OPS_ERR_IF(tilingData == nullptr, OPS_LOG_E(nodeName, "tilingData is nullptr."), return ge::GRAPH_FAILED);
    std::string groupEp = "";

    const gert::StorageShape *xStorageShape = context.GetInputShape(INPUT_X_INDEX);
    OPS_ERR_IF(xStorageShape == nullptr, OPS_LOG_E(nodeName, "x shape is null."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(xStorageShape->GetStorageShape().GetDimNum() != TWO_DIMS,
        OPS_LOG_E(nodeName, "x shape dims must be 2, but current dim num is %lu.",
            xStorageShape->GetStorageShape().GetDimNum()),
        return ge::GRAPH_FAILED);
    const int64_t batchSize = xStorageShape->GetStorageShape().GetDim(0);
    tilingData->fusedDeepMoeInfo.bs = batchSize;
    const int64_t hiddenSize = xStorageShape->GetStorageShape().GetDim(1);
    // The combine receive region is laid out as whole 512B blocks, one per gmm2 N tile of 256 bf16
    // elements, and the data-as-flag sentinel lives in the last 32B of each block. A hidden size that
    // is not a multiple of 256 leaves a final tile narrower than 480B, so its sentinel bytes are never
    // overwritten and every token would wait on them forever. Reject instead of hanging at run time.
    OPS_ERR_IF(hiddenSize % COMBINE_BLOCK_ELEMS != 0,
        OPS_LOG_E(nodeName,
            "hidden size must be a multiple of %u for the combine receive layout, but got %ld.",
            COMBINE_BLOCK_ELEMS, hiddenSize),
        return ge::GRAPH_FAILED);
    tilingData->fusedDeepMoeInfo.h = hiddenSize;

    const gert::StorageShape *expertIdsStorageShape = context.GetInputShape(INPUT_EXPERT_IDS_INDEX);
    OPS_ERR_IF(expertIdsStorageShape == nullptr, OPS_LOG_E(nodeName, "expertIds shape is null."),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(expertIdsStorageShape->GetStorageShape().GetDimNum() != TWO_DIMS,
        OPS_LOG_E(nodeName, "expertIds shape dims must be 2, but current dim num is %lu.",
            expertIdsStorageShape->GetStorageShape().GetDimNum()),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(expertIdsStorageShape->GetStorageShape().GetDim(0) != batchSize,
        OPS_LOG_E(nodeName, "expertIds dim 0 must be batchSize(%ld), but get %ld.",
            batchSize, expertIdsStorageShape->GetStorageShape().GetDim(0)),
        return ge::GRAPH_FAILED);
    const int64_t topK = expertIdsStorageShape->GetStorageShape().GetDim(1);
    tilingData->fusedDeepMoeInfo.k = topK;
    OPS_ERR_IF(GetAttrAndSetTilingData(context, nodeName, *tilingData, groupEp) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "Get attr and set tiling data failed."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(CheckWeightTensorList(context, *tilingData) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "CheckWeightTensorList failed."), return ge::GRAPH_FAILED);
    auto ascendcPlatform = platform_ascendc::PlatformAscendC(context.GetPlatformInfo());
    uint32_t aicNum = ascendcPlatform.GetCoreNumAic();
    uint32_t aivNum = ascendcPlatform.GetCoreNumAiv();
    tilingData->fusedDeepMoeInfo.aicNum = aicNum;
    tilingData->fusedDeepMoeInfo.aivNum = aivNum;
    OPS_ERR_IF(CheckData(nodeName, *tilingData) != ge::GRAPH_SUCCESS, OPS_LOG_E(nodeName, "CheckData failed."),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(CheckHcclBufferSize(nodeName, *tilingData) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "CheckHcclBuffSize failed."), return ge::GRAPH_FAILED);
    const gert::StorageShape* xActiveMaskStorageShape = context.GetOptionalInputShape(
        INPUT_SHARE_X_ACTIVE_MASK_INDEX);
    bool xActiveMaskEnable = (xActiveMaskStorageShape != nullptr);
    if (xActiveMaskEnable) {
        OPS_ERR_IF(CheckXActiveMaskShape(context, nodeName, *tilingData) != ge::GRAPH_SUCCESS,
            OPS_LOG_E(nodeName, "CheckXActiveMaskShape failed."), return ge::GRAPH_FAILED);
    }
    const gert::StorageShape* shareGmm1WeightStorageShape =
        context.GetOptionalInputShape(INPUT_SHARE_GMM1_WEIGHT_INDEX);
    bool calShareExpert = (shareGmm1WeightStorageShape != nullptr);
    if (calShareExpert) {
        OPS_ERR_IF(CheckShareExpertShapes(context, *tilingData) != ge::GRAPH_SUCCESS,
            OPS_LOG_E(nodeName, "CheckShareExpertShapes failed."), return ge::GRAPH_FAILED);
        OPS_ERR_IF(CheckShareExpertDtypes(context, *tilingData) != ge::GRAPH_SUCCESS,
            OPS_LOG_E(nodeName, "CheckShareExpertDtypes failed."), return ge::GRAPH_FAILED);
    }
    bool expertSmoothScalesExist = CheckOptionalInputExist(context, INPUT_SMOOTH_SCALE_INDEX);
    if (expertSmoothScalesExist) {
        OPS_ERR_IF(CheckSmoothScales(context, nodeName, *tilingData, calShareExpert) != ge::GRAPH_SUCCESS,
            OPS_LOG_E(nodeName, "CheckSmoothScales failed."), return ge::GRAPH_FAILED);
    }
    OPS_ERR_IF(SetWorkSpace(context, nodeName, *tilingData, calShareExpert) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "Tiling set workspace failed."), return ge::GRAPH_FAILED);
    SetHcommCfg(context, *tilingData, groupEp);
    // arch code: 910_93 only for now, reserved for multi-SOC
    uint32_t archCode = SOC_ASCEND910_93;
    uint64_t tilingKey = GET_TPL_TILING_KEY(
        static_cast<int64_t>(tilingData->fusedDeepMoeInfo.moeExpertNumPerRank != 1 ? 1 : 0),  // TPL_IS_DEEP_FUSE
        static_cast<int64_t>(tilingData->fusedDeepMoeInfo.isTensorList ? 1 : 0),               // TPL_IS_TENSOR_LIST
        static_cast<int64_t>(xActiveMaskEnable ? 1 : 0),                                       // TPL_IS_X_ACTIVE_MASK
        static_cast<int64_t>(calShareExpert ? 1 : 0),                                          // TPL_IS_SHARED_EXPERT
        static_cast<int64_t>(expertSmoothScalesExist ? 1 : 0),                                 // TPL_IS_SMOOTH_QUANT
        static_cast<int64_t>(archCode));                                                       // TPL_ARCH
    context.SetTilingKey(tilingKey);
    context.SetBlockDim(aicNum);
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus FusedDeepMoeTilingFunc(gert::TilingContext *context)
{
    ge::graphStatus ret = FusedDeepMoeTilingFuncImpl(*context);
    return ret;
}

struct FusedDeepMoeCompileInfo {};
ge::graphStatus TilingParseForFusedDeepMoe(gert::TilingParseContext *context)
{
    (void)context;
    return ge::GRAPH_SUCCESS;
}

IMPL_OP_OPTILING(FusedDeepMoe)
    .Tiling(FusedDeepMoeTilingFunc)
    .TilingParse<FusedDeepMoeCompileInfo>(TilingParseForFusedDeepMoe);
}  // namespace optiling
