/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 * Description: FusedDeepMoe tiling function implementation file
 * Create: 2026-08-04
 * Note:
 * History: 2026-08-04 create FusedDeepMoe tiling function implementation file
 */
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
#include "../op_kernel/fused_deep_moe_tiling.h"
using fp8_e8m0_t = int8_t;
using fp8_e4m3_t = int8_t;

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
constexpr uint32_t L1_TILE_BYTE_SIZE = 32 * 1024;
constexpr uint32_t CUBE_WORKSPACE_STAGE = 4;
constexpr uint32_t RESERVED_WORKSPACE_SIZE = 256 * 1024;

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
constexpr uint32_t MAX_MOE_EXERT_NUM = 512;
constexpr uint32_t SUPPORT_TOP_K = 12;
constexpr uint32_t ONE_DIMS = 1;
constexpr uint32_t TWO_DIMS = 2;
constexpr uint32_t THREE_DIMS = 3;
constexpr uint32_t FOUR_DIMS = 4;
constexpr uint32_t MIN_TOKEN_LENGTH = 1024;
constexpr uint32_t MAX_TOKEN_LENGTH = 7168;
constexpr uint32_t TOKEN_LENGTH_ALIGN = 128;
constexpr uint32_t MIN_GMM1_HIDDEN = 1024;
constexpr uint32_t MAX_GMM1_HIDDEN = 6144;
constexpr uint32_t GMM1_HIDDEN_ALIGN = 256;
constexpr uint32_t TENSOR_HIDDEN_INDEX = 1;
constexpr uint32_t SINGLE_HIDDEN_INDEX = 2;
constexpr uint32_t MAX_TENSOR_COUNT = 256;
constexpr uint32_t MX_FP4_ELEMENTS_PER_BYTE = 2;
constexpr uint32_t COMM_ENGINE_ID = 3;
constexpr uint32_t BYTES_PER_KB = 1024;
constexpr uint32_t MB_SIZE = 1024 * 1024;
// Ascend 950 GetBaseWindAddrByRankId reserves the state prefix and a per-rank offset.
constexpr uint64_t MC2_STATE_BYTES = MB_SIZE;
constexpr uint64_t MC2_RANK_STEP = 1024;
constexpr uint32_t WINDOW_PARTS = 2;
constexpr uint32_t MX_BLOCK_SIZE = 32;
constexpr uint32_t MX_LAST_DIM = 2;
}  // namespace

namespace optiling {
static size_t Ceil(size_t x, size_t y)
{
    if (y == 0) {
        return 0;
    }
    return (x + y - 1) / y;
}
static size_t CeilUp(size_t x, size_t y)
{
    if (y == 0) {
        return 0;
    }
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

// float4_e2m1fn_x2 reports the last dimension in pairs, so the logical N (or h
// on gmm2) is twice the shape. mxfp4 activations already take this path via
// mxActStorageFp4; W4A8 keeps that flag clear because activations stay fp8,
// but the routed weights are still packed the same way.
static bool RoutedWeightLastDimPacked(const FusedDeepMoeTilingData &tilingData)
{
    return tilingData.fusedDeepMoeInfo.mxActStorageFp4 == MX_FP4_QUANT_MODE ||
        tilingData.fusedDeepMoeInfo.quantMode == W4A8_QUANT_MODE;
}

static ge::graphStatus CheckGmm1Shape(gert::TilingContext &context, FusedDeepMoeTilingData &tilingData)
{
    const char *nodeName = context.GetNodeName();
    uint32_t moeExpertNumPerRank = tilingData.fusedDeepMoeInfo.moeExpertNumPerRank;
    uint32_t h = tilingData.fusedDeepMoeInfo.h;
    uint32_t gmm1ListLen = CountTensorListLen(context, INPUT_GMM1_WEIGHT_INDEX);
    auto gmm1FirstTensorElement = context.GetDynamicInputTensor(INPUT_GMM1_WEIGHT_INDEX, 0);
    OPS_ERR_IF(gmm1FirstTensorElement == nullptr, OPS_LOG_E(nodeName, "gmm1Weight is null."), return ge::GRAPH_FAILED);
    auto gmm1FirstTensorElementShape = gmm1FirstTensorElement->GetOriginShape();
    uint32_t elementDims = gmm1FirstTensorElementShape.GetDimNum();
    uint32_t localExpertNum = moeExpertNumPerRank;
    bool isTensorList = gmm1ListLen > 1;

    OPS_ERR_IF(elementDims != TWO_DIMS && elementDims != THREE_DIMS,
        OPS_LOG_E(nodeName, "gmm1Weight shape is invalid."),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(h != gmm1FirstTensorElementShape.GetDim(elementDims-2),
        OPS_LOG_E(nodeName, "gmm1Weight dim -2(%d) does not equals to token hidden size(%d).",
            gmm1FirstTensorElementShape.GetDim(elementDims-2), h),
        return ge::GRAPH_FAILED);
    if (isTensorList) {
        OPS_ERR_IF(gmm1ListLen != localExpertNum,
            OPS_LOG_E(nodeName, "gmm1 listlen(%d) does not match local expert number per rank(%d).",
                gmm1ListLen, localExpertNum),
            return ge::GRAPH_FAILED);
    } else if (elementDims == THREE_DIMS) {
        OPS_ERR_IF(localExpertNum != gmm1FirstTensorElementShape.GetDim(0),
            OPS_LOG_E(nodeName, "gmm1Weight dim 0(%d) does not match local expert number per rank(%d).",
                gmm1ListLen, localExpertNum),
            return ge::GRAPH_FAILED);
    }
    tilingData.fusedDeepMoeInfo.isTensorList = isTensorList;
    tilingData.fusedDeepMoeInfo.gmm1HLen = static_cast<uint64_t>(gmm1FirstTensorElementShape.GetDim(elementDims-1));
    if (RoutedWeightLastDimPacked(tilingData)) {
        tilingData.fusedDeepMoeInfo.gmm1HLen = tilingData.fusedDeepMoeInfo.gmm1HLen * MX_FP4_ELEMENTS_PER_BYTE;
    }
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus CheckShareExpertShapes(gert::TilingContext &context, FusedDeepMoeTilingData &tilingData)
{
    const char *nodeName = context.GetNodeName();
    uint32_t h = tilingData.fusedDeepMoeInfo.h;

    // Check share_gmm1_weight: [h, shareGmm1HLen] (2D) or [1, h, shareGmm1HLen] (3D)
    // share_gmm1_weight is a DYNAMIC input (see the op registration for why), so
    // it is addressed as element 0 of a tensor list rather than as an optional.
    auto shareGmm1WeightTensor = context.GetDynamicInputTensor(INPUT_SHARE_GMM1_WEIGHT_INDEX, 0);
    OPS_ERR_IF(shareGmm1WeightTensor == nullptr,
        OPS_LOG_E(nodeName, "shareGmm1Weight is null while a shared expert is requested."),
        return ge::GRAPH_FAILED);
    auto shareGmm1OriginShape = shareGmm1WeightTensor->GetOriginShape();
    uint32_t gmm1WeightDims = shareGmm1OriginShape.GetDimNum();
    OPS_ERR_IF(gmm1WeightDims != TWO_DIMS && gmm1WeightDims != THREE_DIMS,
        OPS_LOG_E(nodeName, "shareGmm1Weight shape is invalid."),
        return ge::GRAPH_FAILED);

    if (gmm1WeightDims == THREE_DIMS) {
        OPS_ERR_IF(1 != shareGmm1OriginShape.GetDim(0),
            OPS_LOG_E(nodeName, "shareGmm1Weight dim0 should be 1 for shared expert, but got %ld.",
                shareGmm1OriginShape.GetDim(0)),
            return ge::GRAPH_FAILED);
    }
    OPS_ERR_IF(h != shareGmm1OriginShape.GetDim(gmm1WeightDims-2),
        OPS_LOG_E(nodeName, "shareGmm1Weight dim -2 should be h(%u), but got %ld.",
            h, shareGmm1OriginShape.GetDim(gmm1WeightDims-2)),
        return ge::GRAPH_FAILED);
    uint64_t shareGmm1HLen = static_cast<uint64_t>(shareGmm1OriginShape.GetDim(gmm1WeightDims-1));
    bool isMxFp4 = tilingData.fusedDeepMoeInfo.mxActStorageFp4 == MX_FP4_QUANT_MODE;
    if (isMxFp4) {
        shareGmm1HLen = shareGmm1HLen * MX_FP4_ELEMENTS_PER_BYTE;
    }
    tilingData.fusedDeepMoeInfo.shareGmm1HLen = shareGmm1HLen;
    OPS_ERR_IF(shareGmm1HLen < MIN_GMM1_HIDDEN || shareGmm1HLen > MAX_GMM1_HIDDEN,
        OPS_LOG_E(nodeName, "shareGmm1 hidden size is invalid. Only support [%u, %u].",
            MIN_GMM1_HIDDEN, MAX_GMM1_HIDDEN),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(shareGmm1HLen % GMM1_HIDDEN_ALIGN != 0,
        OPS_LOG_E(nodeName, "shareGmm1 hidden size must be divisible by %u, but got %lu.",
            GMM1_HIDDEN_ALIGN, shareGmm1HLen),
        return ge::GRAPH_FAILED);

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
            static_cast<ge::DataType>(gmm1ScaleTensor->GetDataType())),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF((shareGmm2ScaleTensor->GetDataType() != gmm2ScaleTensor->GetDataType()),
        OPS_LOG_E(nodeName, "share expert weight2 scale datatype (%d) must be same with routed experts'(%d).",
            static_cast<ge::DataType>(shareGmm2ScaleTensor->GetDataType()),
            static_cast<ge::DataType>(gmm2ScaleTensor->GetDataType())),
        return ge::GRAPH_FAILED);
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus CheckGmm1ScaleShape(gert::TilingContext &context,
                                           const FusedDeepMoeTilingData &tilingData)
{
    const char *nodeName = context.GetNodeName();
    uint32_t moeExpertNumPerRank = tilingData.fusedDeepMoeInfo.moeExpertNumPerRank;
    uint32_t h = tilingData.fusedDeepMoeInfo.h;
    uint32_t n = tilingData.fusedDeepMoeInfo.gmm1HLen;
    uint32_t localExpertNum = moeExpertNumPerRank;
    uint32_t scaleFirstDim = Ceil(Ceil(h, MX_BLOCK_SIZE), MX_LAST_DIM);
    uint32_t gmm1ScaleListLen = CountTensorListLen(context, INPUT_GMM1_WEIGHT_SCALE_INDEX);
    bool listFlag = gmm1ScaleListLen > 1;
    auto gmm1ScaleFirstTensorElement = context.GetDynamicInputTensor(INPUT_GMM1_WEIGHT_SCALE_INDEX, 0);

    OPS_ERR_IF(listFlag != tilingData.fusedDeepMoeInfo.isTensorList,
        OPS_LOG_E(nodeName, "gmm1Scale listFlag does not match gmm1Weight listFlag."),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(gmm1ScaleFirstTensorElement == nullptr,
        OPS_LOG_E(nodeName, "gmm1Scale is null."),
        return ge::GRAPH_FAILED);
    auto gmm1ScaleFirstTensorElementShape = gmm1ScaleFirstTensorElement->GetOriginShape();
    uint32_t elementDims = gmm1ScaleFirstTensorElementShape.GetDimNum();
    OPS_ERR_IF(elementDims != THREE_DIMS && elementDims != FOUR_DIMS,
        OPS_LOG_E(nodeName, "gmm1WeightScale shape is invalid."),
            return ge::GRAPH_FAILED);
    OPS_ERR_IF(scaleFirstDim != gmm1ScaleFirstTensorElementShape.GetDim(elementDims-3),
        OPS_LOG_E(nodeName, "gmm1Scale dim -3(%d) does not equals to Ceil(Ceil(h, 32), 2)(%d)",
            gmm1ScaleFirstTensorElementShape.GetDim(elementDims-3), scaleFirstDim),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(n != gmm1ScaleFirstTensorElementShape.GetDim(elementDims-2),
        OPS_LOG_E(nodeName, "gmm1Scale dim -2(%d) does not equals to gmm1 hidden size(%d).",
            gmm1ScaleFirstTensorElementShape.GetDim(elementDims-2), n),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(MX_LAST_DIM != gmm1ScaleFirstTensorElementShape.GetDim(elementDims-1),
        OPS_LOG_E(nodeName, "gmm1Scale dim -1(%d) does not equals to MX_LAST_DIM(%d).",
            gmm1ScaleFirstTensorElementShape.GetDim(elementDims-1), MX_LAST_DIM),
        return ge::GRAPH_FAILED);
    if (listFlag) {
        OPS_ERR_IF(gmm1ScaleListLen != localExpertNum,
            OPS_LOG_E(nodeName, "gmm1scale listlen does not match local expert number per rank."),
            return ge::GRAPH_FAILED);
    } else if (elementDims == FOUR_DIMS) {
        OPS_ERR_IF(localExpertNum != gmm1ScaleFirstTensorElementShape.GetDim(0),
            OPS_LOG_E(nodeName, "gmm1Scale dim-0 does not match local expert number perRank(%d).",
                gmm1ScaleFirstTensorElementShape.GetDim(0), localExpertNum),
            return ge::GRAPH_FAILED);
    }

    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus CheckGmm2Shape(const gert::TilingContext &context, const FusedDeepMoeTilingData &tilingData)
{
    const char *nodeName = context.GetNodeName();
    uint32_t moeExpertNumPerRank = tilingData.fusedDeepMoeInfo.moeExpertNumPerRank;
    uint32_t h = tilingData.fusedDeepMoeInfo.h;
    uint32_t n = tilingData.fusedDeepMoeInfo.gmm1HLen;
    uint32_t localExpertNum = moeExpertNumPerRank;
    uint32_t lastDimElementCount = RoutedWeightLastDimPacked(tilingData) ? MX_FP4_ELEMENTS_PER_BYTE : 1;
    uint32_t gmm2ListLen = CountTensorListLen(context, INPUT_GMM2_WEIGHT_INDEX);
    bool listFlag = gmm2ListLen > 1;
    auto gmm2FirstTensorElement = context.GetDynamicInputTensor(INPUT_GMM2_WEIGHT_INDEX, 0);

    OPS_ERR_IF(listFlag != tilingData.fusedDeepMoeInfo.isTensorList,
        OPS_LOG_E(nodeName, "gmm2 listFlag does not match gmm1Weight listFlag."),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(gmm2FirstTensorElement == nullptr, OPS_LOG_E(nodeName, "gmm2Weight is null."), return ge::GRAPH_FAILED);
    auto gmm2FirstTensorElementShape = gmm2FirstTensorElement->GetOriginShape();
    uint32_t elementDims = gmm2FirstTensorElementShape.GetDimNum();
    OPS_ERR_IF(elementDims != TWO_DIMS && elementDims != THREE_DIMS,
        OPS_LOG_E(nodeName, "gmm2Weight shape is invalid."),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(n / 2 != gmm2FirstTensorElementShape.GetDim(elementDims-2),
        OPS_LOG_E(nodeName, "gmm2Weight dim -2(%d) does not match half of gmm1 hidden size(%d).",
            gmm2FirstTensorElementShape.GetDim(elementDims-2), n / 2),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(h != gmm2FirstTensorElementShape.GetDim(elementDims-1) * lastDimElementCount,
        OPS_LOG_E(nodeName, "gmm2Weight dim -1(%d) does not match token hidden size(%d).",
            gmm2FirstTensorElementShape.GetDim(elementDims-1) * lastDimElementCount, h),
        return ge::GRAPH_FAILED);
    if (listFlag) {
        OPS_ERR_IF(gmm2ListLen != localExpertNum,
            OPS_LOG_E(nodeName, "gmm2Weight listlen does not match local expert number perRank."),
            return ge::GRAPH_FAILED);
    } else if (elementDims == THREE_DIMS) {
        OPS_ERR_IF(localExpertNum != gmm2FirstTensorElementShape.GetDim(0),
            OPS_LOG_E(nodeName, "gmm2Weight dim 0 does not match local expert num perRank."),
            return ge::GRAPH_FAILED);
    }
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus CheckGmm2ScaleShape(gert::TilingContext &context,
                                           const FusedDeepMoeTilingData &tilingData)
{
    const char *nodeName = context.GetNodeName();
    uint32_t moeExpertNumPerRank = tilingData.fusedDeepMoeInfo.moeExpertNumPerRank;
    uint32_t n = tilingData.fusedDeepMoeInfo.gmm1HLen;
    uint32_t gmm2K = n / 2;
    uint32_t h = tilingData.fusedDeepMoeInfo.h;
    uint32_t epRankId = tilingData.fusedDeepMoeInfo.epRankId;
    uint32_t localExpertNum = moeExpertNumPerRank;
    uint32_t scaleFirstDim = Ceil(Ceil(gmm2K, MX_BLOCK_SIZE), MX_LAST_DIM);
    uint32_t gmm2ScaleListLen = CountTensorListLen(context, INPUT_GMM2_WEIGHT_SCALE_INDEX);
    bool listFlag = gmm2ScaleListLen > 1;
    auto gmm2ScaleFirstTensorElement = context.GetDynamicInputTensor(INPUT_GMM2_WEIGHT_SCALE_INDEX, 0);

    OPS_ERR_IF(listFlag != tilingData.fusedDeepMoeInfo.isTensorList,
        OPS_LOG_E(nodeName, "gmm2Scale listFlag does not match gmm1Weight listFlag."),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(gmm2ScaleFirstTensorElement == nullptr,
        OPS_LOG_E(nodeName, "gmm2Scale is null."),
        return ge::GRAPH_FAILED);
    auto gmm2ScaleFirstTensorElementShape = gmm2ScaleFirstTensorElement->GetOriginShape();
    uint32_t elementDims = gmm2ScaleFirstTensorElementShape.GetDimNum();
    OPS_ERR_IF(elementDims != THREE_DIMS && elementDims != FOUR_DIMS,
        OPS_LOG_E(nodeName, "gmm2WeightScale shape is invalid."),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(scaleFirstDim != gmm2ScaleFirstTensorElementShape.GetDim(elementDims-3),
        OPS_LOG_E(nodeName, "gmm2Scale dim -3(%d) does not equals to Ceil(Ceil(gmm2K, 32), 2)(%d)",
            gmm2ScaleFirstTensorElementShape.GetDim(elementDims-3), scaleFirstDim),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(h != gmm2ScaleFirstTensorElementShape.GetDim(elementDims-2),
        OPS_LOG_E(nodeName, "gmm2Scale dim -2(%d) does not equals to token hidden size(%d).",
            gmm2ScaleFirstTensorElementShape.GetDim(elementDims-2), h),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(MX_LAST_DIM != gmm2ScaleFirstTensorElementShape.GetDim(elementDims-1),
        OPS_LOG_E(nodeName, "gmm2Scale dim -1(%d) does not equals to MX_LAST_DIM(%d).",
            gmm2ScaleFirstTensorElementShape.GetDim(elementDims-1), MX_LAST_DIM),
        return ge::GRAPH_FAILED);
    if (listFlag) {
        OPS_ERR_IF(gmm2ScaleListLen != localExpertNum,
            OPS_LOG_E(nodeName, "gmm2scale listlen does not match local expert number per rank."),
            return ge::GRAPH_FAILED);
    } else if (elementDims == FOUR_DIMS) {
        OPS_ERR_IF(localExpertNum != gmm2ScaleFirstTensorElementShape.GetDim(0),
            OPS_LOG_E(nodeName, "gmm2Scale dim-0 does not match local expert number perRank(%d).",
            gmm2ScaleFirstTensorElementShape.GetDim(0), localExpertNum),
            return ge::GRAPH_FAILED);
    }

    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus CheckWeightTensorList(gert::TilingContext &context,
                                             FusedDeepMoeTilingData &tilingData)
{
    if (CheckGmm1Shape(context, tilingData) == ge::GRAPH_FAILED) {
        return ge::GRAPH_FAILED;
    }
    if ((CheckGmm1ScaleShape(context, tilingData) == ge::GRAPH_FAILED) ||
        (CheckGmm2Shape(context, tilingData) == ge::GRAPH_FAILED) ||
        (CheckGmm2ScaleShape(context, tilingData) == ge::GRAPH_FAILED)) {
            return ge::GRAPH_FAILED;
    }
    return ge::GRAPH_SUCCESS;
}

ge::graphStatus CheckXActiveMaskShape(const gert::TilingContext &context, const char *nodeName,
    const FusedDeepMoeTilingData &tilingData)
{
    uint32_t batchSize = tilingData.fusedDeepMoeInfo.bs;
    const gert::StorageShape* xActiveMaskStorageShape = context.GetOptionalInputShape(
        INPUT_SHARE_X_ACTIVE_MASK_INDEX);
    OPS_ERR_IF(xActiveMaskStorageShape->GetStorageShape().GetDimNum() != ONE_DIMS,
        OPS_LOG_E(nodeName, " xActiveMask scale shape dims must be 1, but current dim num is %lu.",
            xActiveMaskStorageShape->GetStorageShape().GetDimNum()),
        return ge::GRAPH_FAILED);
    const int64_t xActiveMaskDim0 = xActiveMaskStorageShape->GetStorageShape().GetDim(0);
    OPS_ERR_IF(xActiveMaskDim0 != batchSize,
        OPS_LOG_E(nodeName, "xActiveMask Dim0 must be batchSize(%u), but current dim is %ld.",
            batchSize, xActiveMaskDim0),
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
            OPS_LOG_E(nodeName, "When routed expert smooth scales exist, shared expert smooth scales must exist, too."),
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

static bool IsMxFp4GmmWeight(ge::DataType dtype)
{
    return dtype == ge::DT_FLOAT4_E2M1 || dtype == ge::DT_FLOAT4_E1M2;
}

static ge::graphStatus SetMxActStorageFromGmmWeight(const gert::TilingContext &context, const char *nodeName,
                                                    FusedDeepMoeTilingData &tilingData)
{
    auto gmm1Tensor = context.GetDynamicInputTensor(INPUT_GMM1_WEIGHT_INDEX, 0);
    OPS_ERR_IF(gmm1Tensor == nullptr, OPS_LOG_E(nodeName, "gmm1Weight is null."), return ge::GRAPH_FAILED);
    ge::DataType gmm1WeightDtype = gmm1Tensor->GetDataType();
    bool weightFp4 = IsMxFp4GmmWeight(gmm1WeightDtype);
    bool isW4A8 = tilingData.fusedDeepMoeInfo.quantMode == W4A8_QUANT_MODE;
    OPS_ERR_IF(isW4A8 && !weightFp4,
        OPS_LOG_E(nodeName, "quant_mode==1 (W4A8) requires FP4 gmm weight, but got dtype %d.",
                static_cast<int>(gmm1WeightDtype)),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(isW4A8 && tilingData.fusedDeepMoeInfo.moeExpertNumPerRank == 1,
        OPS_LOG_E(nodeName, "quant_mode==1 (W4A8) requires deep-fuse mode (moeExpertNumPerRank > 1)."),
        return ge::GRAPH_FAILED);
    // W4A8: weight is fp4 but activations are quantized to fp8, so activation
    // storage sizing must use the fp8 byte size instead of the packed fp4 size.
    tilingData.fusedDeepMoeInfo.mxActStorageFp4 =
        (weightFp4 && !isW4A8) ? MX_FP4_QUANT_MODE : 0U;
    return ge::GRAPH_SUCCESS;
}

// Mixed precision: under W4A8 the routed experts consume fp4 weights that V0 casts
// into the AIC's L1B, while the shared expert keeps an ordinary W8A8 mmad that reads
// B straight from GM. The shared weights therefore must not be fp4.
//
// Columns 8-9 of the op registration are the only ones pairing an FP4 routed weight
// with an FP8 shared weight. Columns 6-7 pair FP4 with FP4 and exist solely for
// "W4A8 without a shared expert", where the shared weights are zero-length FP4
// placeholders. This check rejects the FP4/FP4 pairing that columns 6-7
// would otherwise let through once a shared expert is present.
static ge::graphStatus CheckW4A8ShareExpertDtypes(const gert::TilingContext &context, const char *nodeName,
                                                  bool isW4A8)
{
    auto gmm1Tensor = context.GetDynamicInputTensor(INPUT_GMM1_WEIGHT_INDEX, 0);
    auto gmm2Tensor = context.GetDynamicInputTensor(INPUT_GMM2_WEIGHT_INDEX, 0);
    auto shareGmm1Tensor = context.GetDynamicInputTensor(INPUT_SHARE_GMM1_WEIGHT_INDEX, 0);
    auto shareGmm2Tensor = context.GetDynamicInputTensor(INPUT_SHARE_GMM2_WEIGHT_INDEX, 0);
    OPS_ERR_IF(gmm1Tensor == nullptr || gmm2Tensor == nullptr,
        OPS_LOG_E(nodeName, "gmm1Weight/gmm2Weight is null."),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(shareGmm1Tensor == nullptr || shareGmm2Tensor == nullptr,
        OPS_LOG_E(nodeName, "shareGmm1Weight/shareGmm2Weight is null while a shared expert is requested."),
        return ge::GRAPH_FAILED);

    if (isW4A8) {
        OPS_ERR_IF(IsMxFp4GmmWeight(shareGmm1Tensor->GetDataType()),
            OPS_LOG_E(nodeName, "quant_mode==1 (W4A8) runs the shared expert in W8A8, so shareGmm1Weight must be "
                    "FP8, but got dtype %d.", static_cast<int>(shareGmm1Tensor->GetDataType())),
            return ge::GRAPH_FAILED);
        OPS_ERR_IF(IsMxFp4GmmWeight(shareGmm2Tensor->GetDataType()),
            OPS_LOG_E(nodeName, "quant_mode==1 (W4A8) runs the shared expert in W8A8, so shareGmm2Weight must be "
                    "FP8, but got dtype %d.", static_cast<int>(shareGmm2Tensor->GetDataType())),
            return ge::GRAPH_FAILED);
        return ge::GRAPH_SUCCESS;
    }

    // Outside W4A8 both paths share a single mmad instantiated on the routed
    // weight dtype, so a differing shared dtype would be silently reinterpreted as
    // the routed one. Columns 8-9 of the registration allow the pairing at the
    // interface level; only W4A8 can actually honour it.
    OPS_ERR_IF(shareGmm1Tensor->GetDataType() != gmm1Tensor->GetDataType(),
        OPS_LOG_E(nodeName, "shareGmm1Weight dtype (%d) must match gmm1Weight's (%d) unless quant_mode==1 (W4A8).",
            static_cast<int>(shareGmm1Tensor->GetDataType()), static_cast<int>(gmm1Tensor->GetDataType())),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(shareGmm2Tensor->GetDataType() != gmm2Tensor->GetDataType(),
        OPS_LOG_E(nodeName, "shareGmm2Weight dtype (%d) must match gmm2Weight's (%d) unless quant_mode==1 (W4A8).",
            static_cast<int>(shareGmm2Tensor->GetDataType()), static_cast<int>(gmm2Tensor->GetDataType())),
        return ge::GRAPH_FAILED);
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus CheckData(const char *nodeName, FusedDeepMoeTilingData &tilingData)
{
    uint32_t batchSize = tilingData.fusedDeepMoeInfo.bs;
    OPS_ERR_IF(batchSize < MIN_BATCH_SIZE,
        OPS_LOG_E(nodeName, "batchSize(bs) must >= %u.", MIN_BATCH_SIZE),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(batchSize > MAX_BATCH_SIZE,
        OPS_LOG_E(nodeName, "batchSize(bs) must <= %u.", MAX_BATCH_SIZE),
        return ge::GRAPH_FAILED);
    uint32_t tokenLength = tilingData.fusedDeepMoeInfo.h;
    OPS_ERR_IF(tokenLength < MIN_TOKEN_LENGTH || tokenLength > MAX_TOKEN_LENGTH,
        OPS_LOG_E(nodeName, "tokenLength(h) is invalid. Only support [%u, %u].", MIN_TOKEN_LENGTH, MAX_TOKEN_LENGTH),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(tokenLength % TOKEN_LENGTH_ALIGN != 0,
        OPS_LOG_E(nodeName, "tokenLength must be divisible by %u, but got %u.", TOKEN_LENGTH_ALIGN, tokenLength),
        return ge::GRAPH_FAILED);
    uint32_t gmm1HLen = tilingData.fusedDeepMoeInfo.gmm1HLen;
    OPS_ERR_IF(gmm1HLen < MIN_GMM1_HIDDEN || gmm1HLen > MAX_GMM1_HIDDEN,
        OPS_LOG_E(nodeName, "gmm1 hidden size is invalid. Only support [%u, %u].", MIN_GMM1_HIDDEN, MAX_GMM1_HIDDEN),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(gmm1HLen % GMM1_HIDDEN_ALIGN != 0,
        OPS_LOG_E(nodeName, "gmm1 hidden size must be divisible by %u, but got %u.", GMM1_HIDDEN_ALIGN, gmm1HLen),
        return ge::GRAPH_FAILED);
    uint32_t topK = tilingData.fusedDeepMoeInfo.k;
    OPS_ERR_IF(topK > SUPPORT_TOP_K,
        OPS_LOG_E(nodeName, "topK(k) must <= %u.", SUPPORT_TOP_K),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(topK > tilingData.fusedDeepMoeInfo.moeExpertNum,
        OPS_LOG_E(nodeName, "topK(k) must <= moeExpertNum(%u).", tilingData.fusedDeepMoeInfo.moeExpertNum),
        return ge::GRAPH_FAILED);
    uint32_t globalBatchSize = tilingData.fusedDeepMoeInfo.globalBs;
    uint32_t epRankSize = tilingData.fusedDeepMoeInfo.epRankSize;
    if (globalBatchSize == 0) {
        tilingData.fusedDeepMoeInfo.globalBs = epRankSize * batchSize;
    } else {
        OPS_ERR_IF(globalBatchSize % epRankSize != 0 || globalBatchSize / epRankSize < batchSize,
            OPS_LOG_E(nodeName, "globalBs=%u must be divisible by epRankSize=%u and cover local bs=%u.",
                globalBatchSize, epRankSize, batchSize),
            return ge::GRAPH_FAILED);
    }

    return ge::GRAPH_SUCCESS;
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

    uint32_t epRankSize = static_cast<uint32_t>(*epRankSizePtr);
    uint32_t moeExpertNum = static_cast<uint32_t>(*moeExpertNumPtr);
    OPS_ERR_IF(epRankSize == 0, OPS_LOG_E(nodeName, "epRankSize must > 0."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(epRankIdPtr == nullptr || *epRankIdPtr < 0 || *epRankIdPtr >= epRankSize,
        OPS_LOG_E(nodeName, "epRankId must be in [0, %u).", epRankSize), return ge::GRAPH_FAILED);
    uint32_t moeExpertNumPerRank = moeExpertNum / epRankSize;
    OPS_ERR_IF(moeExpertNum > MAX_MOE_EXERT_NUM,
        OPS_LOG_E(nodeName, "moeExpertNum must <= %u.", MAX_MOE_EXERT_NUM),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(moeExpertNumPerRank * epRankSize > MAX_MOE_EXERT_NUM,
        OPS_LOG_E(nodeName, "moeExpertNumPerRank * epRankSize must <= %u.", MAX_MOE_EXERT_NUM),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(moeExpertNum <= 0, OPS_LOG_E(nodeName, "moeExpertNum must > 0."), return ge::GRAPH_FAILED);
    OPS_ERR_IF((moeExpertNum % epRankSize) != 0,
        OPS_LOG_E(nodeName, "moeExpertNum must be divisible by epRankSize."),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(quantModePtr == nullptr, OPS_LOG_E(nodeName, "quantModePtr is nullptr."), return ge::GRAPH_FAILED);

    OPS_ERR_IF(globalBsPtr == nullptr || *globalBsPtr < 0 || *globalBsPtr > UINT32_MAX,
        OPS_LOG_E(nodeName, "globalBs must be in [0, %u].", UINT32_MAX), return ge::GRAPH_FAILED);

    groupEp = std::string(groupEpPtr);
    tilingData.fusedDeepMoeInfo.epRankSize = epRankSize;
    tilingData.fusedDeepMoeInfo.epRankId = static_cast<uint32_t>(*epRankIdPtr);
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

    AscendC::Mc2CcTilingConfig mc2CcTilingConfig(groupEp, opType, algConfigAllToAllStr);
    mc2CcTilingConfig.SetCommEngine(COMM_ENGINE_ID);
    mc2CcTilingConfig.GetTiling(tiling.mc2InitTiling);
    mc2CcTilingConfig.GetTiling(tiling.mc2CcTiling);
}

static ge::graphStatus CheckHcclBufferSize(const char *nodeName, FusedDeepMoeTilingData &tilingData)
{
    auto &info = tilingData.fusedDeepMoeInfo;
    const uint64_t windowBytes = Mc2TilingUtils::GetMaxWindowSize();
    // Both stages stride by an unquantized row, even when Dispatch sends fewer bytes.
    const uint64_t dataBytes = static_cast<uint64_t>(info.moeExpertNumPerRank) * info.globalBs *
                               info.h * TOKEN_DTYPE_BYTE_SIZE;
    const uint64_t rankSkew = (info.epRankSize - 1U) * (MC2_RANK_STEP + FDM_RANK_OFFSET);
    const uint64_t requiredBytes = MC2_STATE_BYTES + WINDOW_PARTS * (dataBytes + rankSkew);
    OPS_ERR_IF(requiredBytes > windowBytes,
        OPS_LOG_E(nodeName, "HCCL_BUFFSIZE too small for globalBs=%u, h=%u, experts per rank=%u. "
            "Need %lu MB including state and rank offsets, got %lu MB.",
            info.globalBs, info.h, info.moeExpertNumPerRank, (requiredBytes + MB_SIZE - 1) / MB_SIZE,
            windowBytes / MB_SIZE),
        return ge::GRAPH_FAILED);

    // A peer may start the next Dispatch before this rank finishes reading Combine.
    info.combineWinOffset = (windowBytes - MC2_STATE_BYTES) / WINDOW_PARTS;
    return ge::GRAPH_SUCCESS;
}

static size_t MxActStorageBytes(size_t logicalElems, bool isMxFp4)
{
    if (isMxFp4) {
        return (logicalElems + 1U) / 2U;
    }
    return logicalElems * sizeof(fp8_e4m3_t);
}

static ge::graphStatus SetWorkSpace(gert::TilingContext &context, const char *nodeName,
                                    FusedDeepMoeTilingData &tilingData, bool calShareExpert)
{
    size_t *workSpaces = context.GetWorkspaceSizes(1);
    OPS_ERR_IF(workSpaces == nullptr, OPS_LOG_E(nodeName, "workSpaces is nullptr."), return ge::GRAPH_FAILED);
    size_t maxTokenNum;
    uint32_t epRankSize = tilingData.fusedDeepMoeInfo.epRankSize;
    uint32_t batchSize = tilingData.fusedDeepMoeInfo.bs;
    uint32_t globalBs = tilingData.fusedDeepMoeInfo.globalBs;
    uint32_t topK = tilingData.fusedDeepMoeInfo.k;
    uint32_t moeExpertNumPerRank = tilingData.fusedDeepMoeInfo.moeExpertNumPerRank;
    uint32_t h = tilingData.fusedDeepMoeInfo.h;
    uint32_t shareExpertTokenNum = calShareExpert ? batchSize : 0;
    uint64_t shareGmm1HLen = tilingData.fusedDeepMoeInfo.shareGmm1HLen;
    uint64_t shareGmm2HLen = shareGmm1HLen / 2;
    uint64_t gmm1HLen = tilingData.fusedDeepMoeInfo.gmm1HLen;
    uint64_t gmm2HLen = gmm1HLen / 2;
    uint64_t x1MxScaleNum = CeilUp(Ceil(h, MX_BLOCK_SIZE), MX_LAST_DIM);
    uint64_t shareX1MxScaleNum = x1MxScaleNum;
    uint64_t x2MxScaleNum = CeilUp(Ceil(gmm2HLen, MX_BLOCK_SIZE), MX_LAST_DIM);
    uint64_t shareX2MxScaleNum = CeilUp(Ceil(shareGmm2HLen, MX_BLOCK_SIZE), MX_LAST_DIM);
    maxTokenNum = globalBs * std::min(topK, moeExpertNumPerRank);
    bool isMxFp4 = tilingData.fusedDeepMoeInfo.mxActStorageFp4 == MX_FP4_QUANT_MODE;

    size_t x1TokenSize = MxActStorageBytes(shareExpertTokenNum * h + maxTokenNum * h, isMxFp4);
    size_t x2TokenSize = MxActStorageBytes(shareExpertTokenNum * shareGmm2HLen + maxTokenNum * gmm2HLen, isMxFp4);
    size_t maxTokenSize = CeilUp(x1TokenSize < x2TokenSize ? x2TokenSize : x1TokenSize, GM_ALIGN_SIZE);
    size_t x1MxScaleSize = (shareExpertTokenNum * shareX1MxScaleNum + maxTokenNum * x1MxScaleNum) * sizeof(fp8_e8m0_t);
    size_t x2MxScaleSize = (shareExpertTokenNum * shareX2MxScaleNum + maxTokenNum * x2MxScaleNum) * sizeof(fp8_e8m0_t);
    size_t maxMxScaleSize = CeilUp(x1MxScaleSize < x2MxScaleSize ? x2MxScaleSize : x1MxScaleSize, GM_ALIGN_SIZE);
    size_t gmm1SwapSize = (maxTokenNum * gmm1HLen + shareExpertTokenNum * shareGmm1HLen) * sizeof(float);
    size_t swigluOutSize = (maxTokenNum * gmm1HLen + shareExpertTokenNum * shareGmm1HLen) * sizeof(float);
    size_t gmm2SwapSize = (maxTokenNum * h + shareExpertTokenNum * h) * sizeof(float);
    size_t maxSwapSwigluSize = CeilUp(gmm1SwapSize < gmm2SwapSize ? gmm2SwapSize : gmm1SwapSize, GM_ALIGN_SIZE);
    size_t gmm2DepOutSize = CeilUp(moeExpertNumPerRank > 1 ?
        0 : maxTokenNum * h * TOKEN_DTYPE_BYTE_SIZE, GM_ALIGN_SIZE);
    size_t groupListSize = CeilUp(moeExpertNumPerRank * sizeof(int64_t), GM_ALIGN_SIZE);
    size_t expandIdxSize = CeilUp(batchSize * topK * sizeof(int32_t), GM_ALIGN_SIZE);
    size_t epSendCountSize = CeilUp(epRankSize * moeExpertNumPerRank * sizeof(int32_t), GM_ALIGN_SIZE);
    size_t reservedSize = CeilUp(RESERVED_WORKSPACE_SIZE, GM_ALIGN_SIZE);
    size_t offset = 0;
#ifdef ENABLE_REUSE_MEMORY
    tilingData.workSpaceOffset.shareX1TokenOffset = offset;
    tilingData.workSpaceOffset.shareX2TokenOffset = offset;
    tilingData.workSpaceOffset.x1TokenOffset = offset + MxActStorageBytes(shareExpertTokenNum * h, isMxFp4);
    tilingData.workSpaceOffset.x2TokenOffset = offset + MxActStorageBytes(shareExpertTokenNum * shareGmm2HLen, isMxFp4);
    offset += maxTokenSize;
    tilingData.workSpaceOffset.shareX1ScaleOffset = offset;
    tilingData.workSpaceOffset.shareX2ScaleOffset = offset;
    tilingData.workSpaceOffset.x1ScaleOffset = offset + shareExpertTokenNum * shareX1MxScaleNum * sizeof(fp8_e8m0_t);
    tilingData.workSpaceOffset.x2ScaleOffset = offset + shareExpertTokenNum * shareX2MxScaleNum * sizeof(fp8_e8m0_t);
    offset += maxMxScaleSize;
    tilingData.workSpaceOffset.shareMm1SwapSpaceOffset = offset;
    tilingData.workSpaceOffset.gmm1SwapSpaceOffset = offset + shareExpertTokenNum * shareGmm1HLen * sizeof(float);
    tilingData.workSpaceOffset.shareSwigluOffset = offset;
    tilingData.workSpaceOffset.swigluOffset = offset + shareExpertTokenNum * shareGmm1HLen * sizeof(float);
    tilingData.workSpaceOffset.shareMm2SwapSpaceOffset = offset;
    tilingData.workSpaceOffset.gmm2SwapSpaceOffset = offset + shareExpertTokenNum * h * sizeof(float);
    offset += maxSwapSwigluSize;
    tilingData.workSpaceOffset.y2TokenOffset = offset;
#else
    tilingData.workSpaceOffset.shareX1TokenOffset = offset;
    offset += CeilUp(MxActStorageBytes(shareExpertTokenNum * h, isMxFp4), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.shareX2TokenOffset = offset;
    offset += CeilUp(MxActStorageBytes(shareExpertTokenNum * shareGmm2HLen, isMxFp4), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.x1TokenOffset = offset;
    offset += CeilUp(MxActStorageBytes(maxTokenNum * h, isMxFp4), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.x2TokenOffset = offset;
    offset += CeilUp(MxActStorageBytes(maxTokenNum * gmm2HLen, isMxFp4), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.shareX1ScaleOffset = offset;
    offset += CeilUp(shareExpertTokenNum * x1MxScaleNum * sizeof(fp8_e8m0_t), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.shareX2ScaleOffset = offset;
    offset += CeilUp(shareExpertTokenNum * x2MxScaleNum * sizeof(fp8_e8m0_t), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.x1ScaleOffset = offset;
    offset += CeilUp(maxTokenNum * x1MxScaleNum * sizeof(fp8_e8m0_t), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.x2ScaleOffset = offset;
    offset += CeilUp(maxTokenNum * x2MxScaleNum * sizeof(fp8_e8m0_t), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.shareMm1SwapSpaceOffset = offset;
    offset += CeilUp(shareExpertTokenNum * shareGmm1HLen * sizeof(float), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.gmm1SwapSpaceOffset = offset;
    offset += CeilUp(maxTokenNum * gmm1HLen * sizeof(float), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.shareSwigluOffset = offset;
    offset += CeilUp(shareExpertTokenNum * shareGmm1HLen * sizeof(float), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.swigluOffset = offset;
    offset += CeilUp(swigluOutSize, GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.shareMm2SwapSpaceOffset = offset;
    offset += CeilUp(shareExpertTokenNum * h * sizeof(float), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.gmm2SwapSpaceOffset = offset;
    offset += CeilUp(maxTokenNum * h * sizeof(float), GM_ALIGN_SIZE);
    tilingData.workSpaceOffset.y2TokenOffset = offset;
#endif
    tilingData.workSpaceOffset.groupListOffset = tilingData.workSpaceOffset.y2TokenOffset + gmm2DepOutSize;
    tilingData.workSpaceOffset.expandIdxOffset = tilingData.workSpaceOffset.groupListOffset + groupListSize;
    tilingData.workSpaceOffset.epSendCountOffset = tilingData.workSpaceOffset.expandIdxOffset + expandIdxSize;
    tilingData.workSpaceOffset.reservedOffset = tilingData.workSpaceOffset.epSendCountOffset + epSendCountSize;
#ifdef DEBUG_SPACE
    printf("    shareX1TokenOffset=%ld\n", tilingData.workSpaceOffset.shareX1TokenOffset);
    printf("    shareX2TokenOffset=%ld\n", tilingData.workSpaceOffset.shareX2TokenOffset);
    printf("    x1TokenOffset=%ld\n", tilingData.workSpaceOffset.x1TokenOffset);
    printf("    x2TokenOffset=%ld\n", tilingData.workSpaceOffset.x2TokenOffset);
    printf("    shareX1ScaleOffset=%ld\n", tilingData.workSpaceOffset.shareX1ScaleOffset);
    printf("    shareX2ScaleOffset=%ld\n", tilingData.workSpaceOffset.shareX2ScaleOffset);
    printf("    x1ScaleOffset=%ld\n", tilingData.workSpaceOffset.x1ScaleOffset);
    printf("    x2ScaleOffset=%ld\n", tilingData.workSpaceOffset.x2ScaleOffset);
    printf("    shareMm1SwapSpaceOffset=%ld\n", tilingData.workSpaceOffset.shareMm1SwapSpaceOffset);
    printf("    gmm1SwapSpaceOffset=%ld\n", tilingData.workSpaceOffset.gmm1SwapSpaceOffset);
    printf("    shareSwigluOffset=%ld\n", tilingData.workSpaceOffset.shareSwigluOffset);
    printf("    swigluOffset=%ld\n", tilingData.workSpaceOffset.swigluOffset);
    printf("    shareMm2SwapSpaceOffset=%ld\n", tilingData.workSpaceOffset.shareMm2SwapSpaceOffset);
    printf("    gmm2SwapSpaceOffset=%ld\n", tilingData.workSpaceOffset.gmm2SwapSpaceOffset);
    printf("    y2TokenOffset=%ld\n", tilingData.workSpaceOffset.y2TokenOffset);
    printf("    groupListOffset=%ld\n", tilingData.workSpaceOffset.groupListOffset);
    printf("    expandIdxOffset=%ld\n", tilingData.workSpaceOffset.expandIdxOffset);
    printf("    epSendCountOffset=%ld\n", tilingData.workSpaceOffset.epSendCountOffset);
    printf("    reservedOffset=%ld\n", tilingData.workSpaceOffset.reservedOffset);
#endif
    size_t usrSize = tilingData.workSpaceOffset.reservedOffset + reservedSize;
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
    tilingData->fusedDeepMoeInfo.h = hiddenSize;

    const gert::StorageShape *expertIdsStorageShape = context.GetInputShape(INPUT_EXPERT_IDS_INDEX);
    OPS_ERR_IF(expertIdsStorageShape == nullptr,
        OPS_LOG_E(nodeName, "expertIds shape is null."),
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
    OPS_ERR_IF(
        GetAttrAndSetTilingData(context, nodeName, *tilingData, groupEp) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "Get attr and set tiling data failed."),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(SetMxActStorageFromGmmWeight(context, nodeName, *tilingData) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "Set mx act storage from gmm weight failed."),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(CheckWeightTensorList(context, *tilingData) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "CheckWeightTensorList failed."),
        return ge::GRAPH_FAILED);
    auto ascendcPlatform = platform_ascendc::PlatformAscendC(context.GetPlatformInfo());
    uint32_t aicNum = ascendcPlatform.GetCoreNumAic();
    uint32_t aivNum = ascendcPlatform.GetCoreNumAiv();
    tilingData->fusedDeepMoeInfo.aicNum = aicNum;
    tilingData->fusedDeepMoeInfo.aivNum = aivNum;
    OPS_ERR_IF(CheckData(nodeName, *tilingData) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "CheckData failed."),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(CheckHcclBufferSize(nodeName, *tilingData) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "CheckHcclBufferSize failed."), return ge::GRAPH_FAILED);
    const gert::StorageShape* xActiveMaskStorageShape = context.GetOptionalInputShape(
        INPUT_SHARE_X_ACTIVE_MASK_INDEX);
    bool xActiveMaskEnable = (xActiveMaskStorageShape != nullptr);
    if (xActiveMaskEnable) {
        OPS_ERR_IF(CheckXActiveMaskShape(context, nodeName, *tilingData) != ge::GRAPH_SUCCESS,
            OPS_LOG_E(nodeName, "CheckXActiveMaskShape failed."),
            return ge::GRAPH_FAILED);
    }
    // A zero-length tensor keeps each dynamic input slot present in ACLNN.
    const auto hasSharedWeight = [&](int index) {
        const auto *weight = context.GetDynamicInputTensor(index, 0);
        if (weight == nullptr) {
            return false;
        }
        const auto &shape = weight->GetOriginShape();
        return shape.GetDimNum() == 0 || shape.GetDim(0) != 0;
    };
    const bool calShareExpert = hasSharedWeight(INPUT_SHARE_GMM1_WEIGHT_INDEX);
    OPS_ERR_IF(calShareExpert != hasSharedWeight(INPUT_SHARE_GMM2_WEIGHT_INDEX),
        OPS_LOG_E(nodeName, "FusedDeepMoe requires both shared weights or neither."),
        return ge::GRAPH_FAILED);
    if (calShareExpert) {
        // Mixed precision: routed experts run W4A8 while the shared expert stays on
        // W8A8. The routed side is already validated in SetMxActStorageFromGmmWeight.
        OPS_ERR_IF(CheckW4A8ShareExpertDtypes(context, nodeName,
                tilingData->fusedDeepMoeInfo.quantMode == W4A8_QUANT_MODE) != ge::GRAPH_SUCCESS,
            OPS_LOG_E(nodeName, "CheckW4A8ShareExpertDtypes failed."),
            return ge::GRAPH_FAILED);
        OPS_ERR_IF(CheckShareExpertDtypes(context, *tilingData) != ge::GRAPH_SUCCESS,
            OPS_LOG_E(nodeName, "CheckShareExpertDtypes failed."),
            return ge::GRAPH_FAILED);
        OPS_ERR_IF(CheckShareExpertShapes(context, *tilingData) != ge::GRAPH_SUCCESS,
            OPS_LOG_E(nodeName, "CheckShareExpertShapes failed."),
            return ge::GRAPH_FAILED);
    }
    bool expertSmoothScalesExist = CheckOptionalInputExist(context, INPUT_SMOOTH_SCALE_INDEX);
    if (expertSmoothScalesExist) {
        OPS_ERR_IF(
            CheckSmoothScales(context, nodeName, *tilingData, calShareExpert) != ge::GRAPH_SUCCESS,
            OPS_LOG_E(nodeName, "CheckSmoothScales failed."),
            return ge::GRAPH_FAILED);
    }
    OPS_ERR_IF(SetWorkSpace(context, nodeName, *tilingData, calShareExpert) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "Tiling set workspace failed."),
        return ge::GRAPH_FAILED);
    SetHcommCfg(context, *tilingData, groupEp);
    uint64_t tilingKey = 0;
    if (tilingData->fusedDeepMoeInfo.quantMode == W4A8_QUANT_MODE) {
        tilingKey |= EXEC_FLAG_W4A8;
    }
    if (xActiveMaskEnable) {
        tilingKey |= EXEC_FLAG_X_ACTIVE_MASK;
    }
    if (calShareExpert) {
        tilingKey |= EXEC_FLAG_SHARED_EXPERT;
    }
    if (tilingData->fusedDeepMoeInfo.isTensorList) {
        tilingKey |= EXEC_FLAG_TENSOR_LIST;
    }
    if (expertSmoothScalesExist) {
        tilingKey |= EXEC_FLAG_SMOOTH_QUANT;
    }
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
