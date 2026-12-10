/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 * Description: FusedDeepMoeZb tiling function implementation file
 * Create: 2025-07-19
 * Note:
 * History: 2025-07-19 create FusedDeepMoeZb tiling function implementation file
 */
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <string>

#include "ops_log.h"
#include "ops_error.h"
#include "graph/utils/type_utils.h"
#include "register/op_def_registry.h"
#include "tiling/platform/platform_ascendc.h"
#include "tiling/hccl/hccl_tiling.h"
#include "mc2_tiling_utils.h"
#include "../op_kernel/fused_deep_moe_zb_tiling.h"

using namespace ge;
using namespace Cam;
using namespace Util;
namespace {
constexpr const char *OPS_UTILS_LOG_SUB_MOD_NAME = "FUSED_DEEP_MOE_ZB";
constexpr const char *OPS_UTILS_LOG_PACKAGE_TYPE = "CAM_OPS";
constexpr uint32_t OP_TYPE_ALL_TO_ALL = 8;
constexpr uint32_t SYSTEM_NEED_WORKSPACE = 16 * 1024 * 1024;
constexpr uint32_t GM_ALIGN_SIZE = 512;
constexpr uint32_t TOKEN_DTYPE_BYTE_SIZE = 2;
constexpr uint32_t L1_TILE_BYTE_SIZE = 32 * 1024;
constexpr uint32_t CUBE_WORKSPACE_STAGE = 4;
constexpr uint32_t RESERVED_WORKSPACE_SIZE = 256 * 1024;
constexpr uint32_t ROUND_INFO_WORKSPACE_SIZE = 16 * 1024;
constexpr uint32_t TOKEN_FLAG_SLOT_SIZE = 4;
constexpr uint32_t SHMEM_WORKSPACE_SAFETY_MARGIN = 16 * 1024 * 1024;
constexpr uint32_t ROUND_RECV_TOKEN_ALIGN = GMM1_EPIM;
static_assert(ROUND_RECV_TOKEN_ALIGN % GMM2_EPIM == 0,
    "The round token alignment must satisfy both GMM1 and GMM2 epilogues.");

// W4A8: int4 weights are packed in int32, scale factor for hidden dimension
constexpr uint64_t INT4_WEIGHT_HIDDEN_SCALE = 8;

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
// W4A8: bias/compensation matrix input indices
constexpr uint32_t INPUT_GMM1_BIAS_INDEX = 14;
constexpr uint32_t INPUT_GMM2_BIAS_INDEX = 15;
constexpr uint32_t INPUT_SHARE_GMM1_BIAS_INDEX = 16;
constexpr uint32_t INPUT_SHARE_GMM2_BIAS_INDEX = 17;

constexpr uint32_t ATTR_GROUP_EP_INDEX = 0;
constexpr uint32_t ATTR_EP_RANK_SIZE_INDEX = 1;
constexpr uint32_t ATTR_EP_RANK_ID_INDEX = 2;
constexpr uint32_t ATTR_MOE_EXPERT_NUM_INDEX = 3;
constexpr uint32_t ATTR_QUANT_MODE_INDEX = 4;
constexpr uint32_t ATTR_GLOBAL_BS_INDEX = 5;
constexpr uint32_t ATTR_EXT_INFO_INDEX = 6;
constexpr uint32_t ATTR_SHMEM_WORKSPACE_INDEX = 7;
constexpr uint32_t ATTR_SHMEM_WORKSPACE_SIZE_INDEX = 8;

constexpr uint32_t MIN_BATCH_SIZE = 0;
constexpr uint32_t MAX_BATCH_SIZE = 256;
constexpr uint32_t ZB_MAX_BATCH_SIZE = 40960;
constexpr uint32_t MAX_MOE_EXERT_NUM = 512;
constexpr uint32_t SUPPORT_TOP_K = 12;
constexpr int64_t SUPPORT_QUANT_MODE = 0;
constexpr uint32_t ONE_DIMS = 1;
constexpr uint32_t TWO_DIMS = 2;
constexpr uint32_t THREE_DIMS = 3;
constexpr uint32_t MIN_TOKEN_LENGTH = 512;
constexpr uint32_t MAX_TOKEN_LENGTH = 7168;
constexpr uint32_t MIN_GMM1_HIDDEN = 1024;
constexpr uint32_t MAX_GMM1_HIDDEN = 6144;
constexpr uint32_t GMM1_REDUCE_WIDTH_DIVISOR = 4;
// Per-token absmax folds a quant tile of gmm1HLen/2 columns in half, so each row of the
// folded buffer holds gmm1HLen/GMM1_REDUCE_WIDTH_DIVISOR floats, and that row is what one
// ReduceMax consumes. The row must be a whole number of 64-float vector repeats: a trailing
// partial repeat is silently mis-reduced and the per-token scale comes out wrong, which the
// shape checks below are the only guard against. 4 * 64 = 256. The routed and share paths
// run the same reduction, so the same alignment applies to both.
constexpr uint32_t GMM1_REDUCE_ALIGN = 256;
constexpr uint32_t TENSOR_HIDDEN_INDEX = 1;
constexpr uint32_t SINGLE_HIDDEN_INDEX = 2;
constexpr uint32_t MAX_TENSOR_COUNT = 256;
constexpr uint32_t MB_SIZE = 1024 * 1024;
constexpr uint32_t DOUBLE_BUFFER = 2;
constexpr int32_t CONSTANT_TWO = 2;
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
    if (!tensorExist) {
        return false;
    }
    // For DYNAMIC (TensorList) inputs, check if list has actual tensors
    uint32_t listLen = CountTensorListLen(context, descIndex);
    if (listLen == 0) {
        return false;
    }
    // W8A8: check if the first tensor is empty (size=0 dummy tensor)
    auto firstTensor = context.GetDynamicInputTensor(descIndex, 0);
    if (firstTensor != nullptr) {
        auto storageShape = firstTensor->GetStorageShape();
        // Check if total element count is 0
        size_t totalElements = 1;
        for (uint32_t i = 0; i < storageShape.GetDimNum(); ++i) {
            totalElements *= storageShape.GetDim(i);
        }
        if (totalElements == 0) {
            return false;
        }
    }
    return true;
}

// The quantization mode is selected by the presence of the gmm bias inputs, never by the weight
// dtype, and both the hidden dimension derived below and the kernel's WeightElem follow that
// selection: W4A8 scales the hidden dimension by INT4_WEIGHT_HIDDEN_SCALE and reads the weights as
// packed int4, W8A8 reads them as int8. Accepting either dtype would therefore let a weight through
// that the device reads at the wrong element width, so pin the dtype to the selected mode. The op
// prototype binds one dtype to a whole tensor list, so the first element speaks for the rest.
static ge::graphStatus CheckWeightDataType(const gert::TilingContext &context, const char *nodeName,
                                           const gert::Tensor *weightTensor, const char *weightName)
{
    const ge::DataType expectedType =
        CheckOptionalInputExist(context, INPUT_GMM1_BIAS_INDEX) ? ge::DT_INT32 : ge::DT_INT8;
    OPS_ERR_IF(weightTensor->GetDataType() != expectedType,
        OPS_LOG_E(nodeName, "%s datatype must be %d for the selected quantization mode, but got %d.",
            weightName, static_cast<int32_t>(expectedType),
            static_cast<int32_t>(weightTensor->GetDataType())),
        return ge::GRAPH_FAILED);
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus CheckGmm1Shape(gert::TilingContext &context, FusedDeepMoeZbTilingData &tilingData)
{
    const char *nodeName = context.GetNodeName();
    uint32_t moeExpertNumPerRank = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.moeExpertNumPerRank;
    uint32_t h = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.h;
    uint32_t gmm1ListLen = CountTensorListLen(context, INPUT_GMM1_WEIGHT_INDEX);
    auto gmm1FirstTensorElement = context.GetDynamicInputTensor(INPUT_GMM1_WEIGHT_INDEX, 0);
    OPS_ERR_IF(gmm1FirstTensorElement == nullptr,
        OPS_LOG_E(nodeName, "gmm1Weight is null."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(CheckWeightDataType(context, nodeName, gmm1FirstTensorElement, "gmm1Weight") != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "gmm1Weight datatype check failed."), return ge::GRAPH_FAILED);
    auto gmm1FirstTensorElementShape = gmm1FirstTensorElement->GetOriginShape();
    uint32_t elementDims = gmm1FirstTensorElementShape.GetDimNum();
    uint32_t epRankId = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.epRankId;
    uint32_t localExpertNum = moeExpertNumPerRank;

    // W4A8: detect by bias input existence
    bool isW4a8 = CheckOptionalInputExist(context, INPUT_GMM1_BIAS_INDEX);
    uint64_t weightScale = isW4a8 ? INT4_WEIGHT_HIDDEN_SCALE : 1;

    OPS_ERR_IF(elementDims != TWO_DIMS && elementDims != THREE_DIMS,
        OPS_LOG_E(nodeName, "gmm1Weight shape is invalid."), return ge::GRAPH_FAILED);
    if (gmm1ListLen > 1) { // List
        OPS_ERR_IF(gmm1ListLen != localExpertNum,
            OPS_LOG_E(nodeName, "gmm1 listlen does not equals to localExpertNum."), return ge::GRAPH_FAILED);
        OPS_ERR_IF(h != gmm1FirstTensorElementShape.GetDim(0),
            OPS_LOG_E(nodeName, "gmm1Weight input length does not equals to token hidden size."),
            return ge::GRAPH_FAILED);
        tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.gmm1HLen = static_cast<uint64_t>(
            gmm1FirstTensorElementShape.GetDim(TENSOR_HIDDEN_INDEX)) * weightScale;
        tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.isTensorList = true;
    } else { // Single
        if (elementDims == TWO_DIMS) {  // one localExpert perRank
            OPS_ERR_IF(h != gmm1FirstTensorElementShape.GetDim(0),
                OPS_LOG_E(nodeName, "gmm1Weight input length does not equals to token hidden size."),
                return ge::GRAPH_FAILED);
            tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.gmm1HLen = static_cast<uint64_t>(
                gmm1FirstTensorElementShape.GetDim(SINGLE_HIDDEN_INDEX - 1)) * weightScale;
        } else {    // multi localExperts perRank
            OPS_ERR_IF(localExpertNum != gmm1FirstTensorElementShape.GetDim(0),
                OPS_LOG_E(nodeName, "gmm1Weight does not match local expert number per rank."),
                return ge::GRAPH_FAILED);
            OPS_ERR_IF(h != gmm1FirstTensorElementShape.GetDim(1),
                OPS_LOG_E(nodeName, "gmm1Weight input length does not equals to token hidden size."),
                return ge::GRAPH_FAILED);
            tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.gmm1HLen = static_cast<uint64_t>(
                gmm1FirstTensorElementShape.GetDim(SINGLE_HIDDEN_INDEX)) * weightScale;
        }
        tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.isTensorList = false;
    }
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus CheckShareExpertShapes(gert::TilingContext &context, FusedDeepMoeZbTilingData &tilingData)
{
    const char *nodeName = context.GetNodeName();
    uint32_t h = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.h;

    // W4A8: weight is INT32 (int4 packed), hidden dim in shape needs to be scaled
    bool isW4a8 = CheckOptionalInputExist(context, INPUT_GMM1_BIAS_INDEX);
    uint64_t weightScale = isW4a8 ? INT4_WEIGHT_HIDDEN_SCALE : 1;

    // Check share_gmm1_weight: [h, shareGmm1HLen] (2D) or [1, h, shareGmm1HLen] (3D)
    const gert::StorageShape* shareGmm1WeightStorageShape =
        context.GetOptionalInputShape(INPUT_SHARE_GMM1_WEIGHT_INDEX);
    auto shareGmm1OriginShape = shareGmm1WeightStorageShape->GetOriginShape();
    uint32_t gmm1WeightDims = shareGmm1OriginShape.GetDimNum();
    OPS_ERR_IF(gmm1WeightDims != TWO_DIMS && gmm1WeightDims != THREE_DIMS,
        OPS_LOG_E(nodeName, "shareGmm1Weight shape is invalid."), return ge::GRAPH_FAILED);

    uint64_t shareGmm1HLen = 0;
    if (gmm1WeightDims == TWO_DIMS) {  // [h, shareGmm1HLen] format
        OPS_ERR_IF(h != shareGmm1OriginShape.GetDim(0),
            OPS_LOG_E(nodeName, "shareGmm1Weight dim0 should be h(%u), but got %ld.",
                h, shareGmm1OriginShape.GetDim(0)), return ge::GRAPH_FAILED);
        shareGmm1HLen = static_cast<uint64_t>(shareGmm1OriginShape.GetDim(1)) * weightScale;
    } else {    // [1, h, shareGmm1HLen] format (three dims)
        OPS_ERR_IF(1 != shareGmm1OriginShape.GetDim(0),
            OPS_LOG_E(nodeName, "shareGmm1Weight dim0 should be 1 for shared expert, but got %ld.",
                shareGmm1OriginShape.GetDim(0)), return ge::GRAPH_FAILED);
        OPS_ERR_IF(h != shareGmm1OriginShape.GetDim(1),
            OPS_LOG_E(nodeName, "shareGmm1Weight dim1 should be h(%u), but got %ld.",
                h, shareGmm1OriginShape.GetDim(1)), return ge::GRAPH_FAILED);
        shareGmm1HLen = static_cast<uint64_t>(shareGmm1OriginShape.GetDim(SINGLE_HIDDEN_INDEX)) * weightScale;
    }
    tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.shareGmm1HLen = shareGmm1HLen;
    OPS_ERR_IF(
        shareGmm1HLen < MIN_GMM1_HIDDEN || shareGmm1HLen > MAX_GMM1_HIDDEN,
        OPS_LOG_E(nodeName, "shareGmm1 hidden size is invalid. Only support [%u, %u].",
            MIN_GMM1_HIDDEN, MAX_GMM1_HIDDEN),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(shareGmm1HLen % GMM1_REDUCE_ALIGN != 0,
        OPS_LOG_E(nodeName, "shareGmm1 hidden size must be divisible by %u, but got %lu.",
            GMM1_REDUCE_ALIGN, shareGmm1HLen),
        return ge::GRAPH_FAILED);

    // Check share_gmm1_weight_scale: [shareGmm1HLen] (1D) or [1, shareGmm1HLen] (2D)
    const gert::StorageShape* shareGmm1ScaleStorageShape =
        context.GetOptionalInputShape(INPUT_SHARE_GMM1_WEIGHT_SCALE_INDEX);
    OPS_ERR_IF(shareGmm1ScaleStorageShape == nullptr,
        OPS_LOG_E(nodeName, "shareGmm1Scale is null."), return ge::GRAPH_FAILED);
    auto shareGmm1ScaleOriginShape = shareGmm1ScaleStorageShape->GetOriginShape();
    uint32_t gmm1ScaleDims = shareGmm1ScaleOriginShape.GetDimNum();
    OPS_ERR_IF(gmm1ScaleDims != ONE_DIMS && gmm1ScaleDims != TWO_DIMS,
        OPS_LOG_E(nodeName, "shareGmm1Scale shape dims must be 1 or 2, but current dim num is %u.",
            gmm1ScaleDims), return ge::GRAPH_FAILED);
    if (gmm1ScaleDims == ONE_DIMS) {  // [shareGmm1HLen] format
        OPS_ERR_IF(static_cast<uint64_t>(shareGmm1ScaleOriginShape.GetDim(0)) != shareGmm1HLen,
            OPS_LOG_E(nodeName, "shareGmm1Scale length should be shareGmm1HLen(%lu), but got %ld.",
                shareGmm1HLen, shareGmm1ScaleOriginShape.GetDim(0)), return ge::GRAPH_FAILED);
    } else {    // [1, shareGmm1HLen] format (2D)
        OPS_ERR_IF(1 != shareGmm1ScaleOriginShape.GetDim(0),
            OPS_LOG_E(nodeName, "shareGmm1Scale dim0 should be 1, but got %ld.",
                shareGmm1ScaleOriginShape.GetDim(0)), return ge::GRAPH_FAILED);
        OPS_ERR_IF(static_cast<uint64_t>(shareGmm1ScaleOriginShape.GetDim(1)) != shareGmm1HLen,
            OPS_LOG_E(nodeName, "shareGmm1Scale dim1 should be shareGmm1HLen(%lu), but got %ld.",
                shareGmm1HLen, shareGmm1ScaleOriginShape.GetDim(1)), return ge::GRAPH_FAILED);
    }

    // Check share_gmm2_weight: [shareGmm1HLen/2, h] (2D) or [1, shareGmm1HLen/2, h] (3D)
    const gert::StorageShape* shareGmm2WeightStorageShape =
        context.GetOptionalInputShape(INPUT_SHARE_GMM2_WEIGHT_INDEX);
    OPS_ERR_IF(shareGmm2WeightStorageShape == nullptr,
        OPS_LOG_E(nodeName, "shareGmm2Weight is null."), return ge::GRAPH_FAILED);
    auto shareGmm2OriginShape = shareGmm2WeightStorageShape->GetOriginShape();
    uint32_t gmm2WeightDims = shareGmm2OriginShape.GetDimNum();
    OPS_ERR_IF(gmm2WeightDims != TWO_DIMS && gmm2WeightDims != THREE_DIMS,
        OPS_LOG_E(nodeName, "shareGmm2Weight shape is invalid."), return ge::GRAPH_FAILED);

    uint64_t shareGmm2InputDim = shareGmm1HLen / 2;
    if (gmm2WeightDims == TWO_DIMS) {  // [shareGmm1HLen/2, h] format
        OPS_ERR_IF(static_cast<uint64_t>(shareGmm2OriginShape.GetDim(0)) != shareGmm2InputDim,
            OPS_LOG_E(nodeName, "shareGmm2Weight dim0 should be shareGmm1HLen/2(%lu), but got %ld.",
                shareGmm2InputDim, shareGmm2OriginShape.GetDim(0)), return ge::GRAPH_FAILED);
        OPS_ERR_IF(h != shareGmm2OriginShape.GetDim(1) * weightScale,
            OPS_LOG_E(nodeName, "shareGmm2Weight dim1 should be h(%u), but got %ld.",
                h, shareGmm2OriginShape.GetDim(1)), return ge::GRAPH_FAILED);
    } else {    // [1, shareGmm1HLen/2, h] format (three dims)
        OPS_ERR_IF(1 != shareGmm2OriginShape.GetDim(0),
            OPS_LOG_E(nodeName, "shareGmm2Weight dim0 should be 1 for shared expert, but got %ld.",
                shareGmm2OriginShape.GetDim(0)), return ge::GRAPH_FAILED);
        OPS_ERR_IF(static_cast<uint64_t>(shareGmm2OriginShape.GetDim(1)) != shareGmm2InputDim,
            OPS_LOG_E(nodeName, "shareGmm2Weight dim1 should be shareGmm1HLen/2(%lu), but got %ld.",
                shareGmm2InputDim, shareGmm2OriginShape.GetDim(1)), return ge::GRAPH_FAILED);
        OPS_ERR_IF(h != shareGmm2OriginShape.GetDim(2),
            OPS_LOG_E(nodeName, "shareGmm2Weight dim2 should be h(%u), but got %ld.",
                h, shareGmm2OriginShape.GetDim(2)), return ge::GRAPH_FAILED);
    }

    // Check share_gmm2_weight_scale: [h] (1D) or [1, h] (2D)
    const gert::StorageShape* shareGmm2ScaleStorageShape =
        context.GetOptionalInputShape(INPUT_SHARE_GMM2_WEIGHT_SCALE_INDEX);
    OPS_ERR_IF(shareGmm2ScaleStorageShape == nullptr,
        OPS_LOG_E(nodeName, "shareGmm2Scale is null."), return ge::GRAPH_FAILED);
    auto shareGmm2ScaleOriginShape = shareGmm2ScaleStorageShape->GetOriginShape();
    uint32_t gmm2ScaleDims = shareGmm2ScaleOriginShape.GetDimNum();
    OPS_ERR_IF(gmm2ScaleDims != ONE_DIMS && gmm2ScaleDims != TWO_DIMS,
        OPS_LOG_E(nodeName, "shareGmm2Scale shape dims must be 1 or 2, but current dim num is %u.",
            gmm2ScaleDims), return ge::GRAPH_FAILED);
    if (gmm2ScaleDims == ONE_DIMS) {  // [h] format
        OPS_ERR_IF(h != shareGmm2ScaleOriginShape.GetDim(0),
            OPS_LOG_E(nodeName, "shareGmm2Scale length should be h(%u), but got %ld.",
                h, shareGmm2ScaleOriginShape.GetDim(0)), return ge::GRAPH_FAILED);
    } else {    // [1, h] format (2D)
        OPS_ERR_IF(1 != shareGmm2ScaleOriginShape.GetDim(0),
            OPS_LOG_E(nodeName, "shareGmm2Scale dim0 should be 1, but got %ld.",
                shareGmm2ScaleOriginShape.GetDim(0)), return ge::GRAPH_FAILED);
        OPS_ERR_IF(h != shareGmm2ScaleOriginShape.GetDim(1),
            OPS_LOG_E(nodeName, "shareGmm2Scale dim1 should be h(%u), but got %ld.",
                h, shareGmm2ScaleOriginShape.GetDim(1)), return ge::GRAPH_FAILED);
    }

    // W4A8 share epilogue always loads share bias; null/short bias → AIV MTE DDR OOR.
    // Host-only gate (no kernel branch). Share bias is OPTIONAL, not DYNAMIC — do not use
    // CheckOptionalInputExist.
    if (isW4a8) {
        const gert::StorageShape *shareGmm1BiasShape =
            context.GetOptionalInputShape(INPUT_SHARE_GMM1_BIAS_INDEX);
        OPS_ERR_IF(shareGmm1BiasShape == nullptr ||
            shareGmm1BiasShape->GetOriginShape().GetDimNum() != ONE_DIMS ||
            static_cast<uint64_t>(shareGmm1BiasShape->GetOriginShape().GetDim(0)) != shareGmm1HLen,
            OPS_LOG_E(nodeName, "W4A8 shared expert requires shareGmm1Bias shape [%lu].",
                shareGmm1HLen),
            return ge::GRAPH_FAILED);
        const gert::StorageShape *shareGmm2BiasShape =
            context.GetOptionalInputShape(INPUT_SHARE_GMM2_BIAS_INDEX);
        OPS_ERR_IF(shareGmm2BiasShape == nullptr ||
            shareGmm2BiasShape->GetOriginShape().GetDimNum() != ONE_DIMS ||
            shareGmm2BiasShape->GetOriginShape().GetDim(0) != static_cast<int64_t>(h),
            OPS_LOG_E(nodeName, "W4A8 shared expert requires shareGmm2Bias shape [%u].", h),
            return ge::GRAPH_FAILED);
    }

    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus CheckShareExpertDtypes(gert::TilingContext &context, FusedDeepMoeZbTilingData &tilingData)
{
    const char *nodeName = context.GetNodeName();
    auto gmm1ScaleTensor = context.GetDynamicInputTensor(INPUT_GMM1_WEIGHT_SCALE_INDEX, 0);
    auto gmm2ScaleTensor = context.GetDynamicInputTensor(INPUT_GMM2_WEIGHT_SCALE_INDEX, 0);
    auto shareGmm1ScaleTensor = context.GetOptionalInputTensor(INPUT_SHARE_GMM1_WEIGHT_SCALE_INDEX);
    auto shareGmm2ScaleTensor = context.GetOptionalInputTensor(INPUT_SHARE_GMM2_WEIGHT_SCALE_INDEX);
    auto shareGmm1WeightTensor = context.GetOptionalInputTensor(INPUT_SHARE_GMM1_WEIGHT_INDEX);
    auto shareGmm2WeightTensor = context.GetOptionalInputTensor(INPUT_SHARE_GMM2_WEIGHT_INDEX);
    OPS_ERR_IF(CheckWeightDataType(context, nodeName, shareGmm1WeightTensor, "shareGmm1Weight") != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "shareGmm1Weight datatype check failed."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(CheckWeightDataType(context, nodeName, shareGmm2WeightTensor, "shareGmm2Weight") != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "shareGmm2Weight datatype check failed."), return ge::GRAPH_FAILED);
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
                                           const FusedDeepMoeZbTilingData &tilingData)
{
    const char *nodeName = context.GetNodeName();
    uint32_t moeExpertNumPerRank = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.moeExpertNumPerRank;
    uint32_t n = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.gmm1HLen;
    uint32_t epRankId = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.epRankId;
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
    OPS_ERR_IF(listFlag != tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.isTensorList,
        OPS_LOG_E(nodeName, "gmm1Scale listFlag does not match gmm1Weight listFlag."), return ge::GRAPH_FAILED);

    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus CheckGmm2Shape(const gert::TilingContext &context, const FusedDeepMoeZbTilingData &tilingData)
{
    const char *nodeName = context.GetNodeName();
    uint32_t moeExpertNumPerRank = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.moeExpertNumPerRank;
    uint32_t h = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.h;
    uint32_t n = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.gmm1HLen;
    uint32_t epRankId = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.epRankId;
    uint32_t localExpertNum = moeExpertNumPerRank;
    bool listFlag = false;

    // W4A8: weight is INT32 (int4 packed), hidden dim in shape needs to be scaled
    bool isW4a8 = CheckOptionalInputExist(context, INPUT_GMM1_BIAS_INDEX);
    uint64_t weightScale = isW4a8 ? INT4_WEIGHT_HIDDEN_SCALE : 1;

    uint32_t gmm2ListLen = CountTensorListLen(context, INPUT_GMM2_WEIGHT_INDEX);
    auto gmm2FirstTensorElement = context.GetDynamicInputTensor(INPUT_GMM2_WEIGHT_INDEX, 0);
    OPS_ERR_IF(gmm2FirstTensorElement == nullptr,
        OPS_LOG_E(nodeName, "gmm2Weight is null."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(CheckWeightDataType(context, nodeName, gmm2FirstTensorElement, "gmm2Weight") != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "gmm2Weight datatype check failed."), return ge::GRAPH_FAILED);
    auto gmm2FirstTensorElementShape = gmm2FirstTensorElement->GetOriginShape();
    uint32_t elementDims = gmm2FirstTensorElementShape.GetDimNum();
    OPS_ERR_IF(elementDims != 2 && elementDims != 3, OPS_LOG_E(nodeName, "gmm2Weight shape is invalid."),
        return ge::GRAPH_FAILED);
    if (gmm2ListLen > 1) { // List
        OPS_ERR_IF(gmm2ListLen != localExpertNum,
            OPS_LOG_E(nodeName, "gmm2 does not match local expert number perRank."), return ge::GRAPH_FAILED);
        OPS_ERR_IF(n / 2 != gmm2FirstTensorElementShape.GetDim(0),
            OPS_LOG_E(nodeName, "gmm2 does not match half of gmm1 hidden size."), return ge::GRAPH_FAILED);
        OPS_ERR_IF(h != gmm2FirstTensorElementShape.GetDim(1) * weightScale,
            OPS_LOG_E(nodeName, "gmm2 does not match token hidden size."), return ge::GRAPH_FAILED);
        listFlag = true;
    } else { // Single
        if (elementDims == TWO_DIMS) { // one localExpert perRank
            OPS_ERR_IF(n / 2 != gmm2FirstTensorElementShape.GetDim(0),
                OPS_LOG_E(nodeName, "gmm2 does not match half of gmm1 hidden size."), return ge::GRAPH_FAILED);
            OPS_ERR_IF(h != gmm2FirstTensorElementShape.GetDim(1) * weightScale,
                OPS_LOG_E(nodeName, "gmm2 does not match token hidden size."), return ge::GRAPH_FAILED);
        } else { // multi localExperts perRank
            OPS_ERR_IF(localExpertNum != gmm2FirstTensorElementShape.GetDim(0),
                OPS_LOG_E(nodeName, "gmm2 does not match local expert num perRank."), return ge::GRAPH_FAILED);
            OPS_ERR_IF(n / 2 != gmm2FirstTensorElementShape.GetDim(1),
                OPS_LOG_E(nodeName, "gmm2 does not match half of gmm1 hidden size."), return ge::GRAPH_FAILED);
            OPS_ERR_IF(h != gmm2FirstTensorElementShape.GetDim(2) * weightScale,
                OPS_LOG_E(nodeName, "gmm2 does not match token hidden size."), return ge::GRAPH_FAILED);
        }
    }
    OPS_ERR_IF(listFlag != tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.isTensorList,
        OPS_LOG_E(nodeName, "gmm2 listFlag does not match gmm1Weight listFlag."), return ge::GRAPH_FAILED);

    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus CheckGmm2ScaleShape(gert::TilingContext &context,
                                           const FusedDeepMoeZbTilingData &tilingData)
{
    const char *nodeName = context.GetNodeName();
    uint32_t moeExpertNumPerRank = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.moeExpertNumPerRank;
    uint32_t h = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.h;
    uint32_t epRankId = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.epRankId;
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
    OPS_ERR_IF(listFlag != tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.isTensorList,
        OPS_LOG_E(nodeName, "gmm2Scale listFlag does not match gmm1Weight listFlag."), return ge::GRAPH_FAILED);

    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus CheckWeightTensorList(gert::TilingContext &context,
                                             FusedDeepMoeZbTilingData &tilingData)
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
                                      const FusedDeepMoeZbTilingData &tilingData)
{
    uint32_t batchSize = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.bs;
    const gert::StorageShape* xActiveMaskStorageShape = context.GetOptionalInputShape(
        INPUT_SHARE_X_ACTIVE_MASK_INDEX);
    auto xActiveMaskTensor = context.GetOptionalInputTensor(INPUT_SHARE_X_ACTIVE_MASK_INDEX);
    OPS_ERR_IF(xActiveMaskTensor == nullptr, OPS_LOG_E(nodeName, "xActiveMask tensor is null."),
        return ge::GRAPH_FAILED);
    // The kernel binds this buffer as __gm__ bool* and copies exactly batchSize bytes from it, so
    // a wider dtype is read one byte per element at a stride the kernel never learns about: the
    // mask comes out scrambled, activeMaskBsCnt with it, and dispatch and combine then plan their
    // rounds from a token count that was never sent. Nothing faults, since bool is the narrowest
    // dtype and anything wider only under-reads its own allocation.
    OPS_ERR_IF((xActiveMaskTensor->GetDataType() != ge::DT_BOOL),
        OPS_LOG_E(nodeName, "xActiveMask datatype is invalid, datatype should be bool, but is %d.",
            static_cast<ge::DataType>(xActiveMaskTensor->GetDataType())), return ge::GRAPH_FAILED);
    OPS_ERR_IF(xActiveMaskStorageShape->GetStorageShape().GetDimNum() != ONE_DIMS,
        OPS_LOG_E(nodeName, " xActiveMask scale shape dims must be 1, but current dim num is %lu.",
            xActiveMaskStorageShape->GetStorageShape().GetDimNum()), return ge::GRAPH_FAILED);
    const int64_t xActiveMaskDim0 = xActiveMaskStorageShape->GetStorageShape().GetDim(0);
    OPS_ERR_IF(xActiveMaskDim0 != batchSize, OPS_LOG_E(nodeName,
        "xActiveMask Dim0 must be batchSize(%u), but current dim is %ld.", batchSize, xActiveMaskDim0),
        return ge::GRAPH_FAILED);
    return ge::GRAPH_SUCCESS;
}

ge::graphStatus CheckSmoothScales(const gert::TilingContext &context, const char *nodeName,
    const FusedDeepMoeZbTilingData &tilingData, bool calShareExpert)
{
    uint32_t moeExpertNum = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.moeExpertNum;
    uint32_t h = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.h;
    auto expertSmoothScalesTensor = context.GetOptionalInputTensor(INPUT_SMOOTH_SCALE_INDEX);
    const gert::StorageShape* expertSmoothScalesStorageShape = context.GetOptionalInputShape(
        INPUT_SMOOTH_SCALE_INDEX);
    auto expertSmoothScalesOriginShape = expertSmoothScalesStorageShape->GetOriginShape();
    OPS_ERR_IF((expertSmoothScalesTensor->GetDataType() != ge::DT_FLOAT),
        OPS_LOG_E(nodeName,
            "expertSmoothScales datatype is invalid, datatype should be float32, but is %d.",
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
        OPS_ERR_IF(!shareSmoothScalesExist, OPS_LOG_E(nodeName,
            "When routed expert smooth scales exist, shared expert smooth scales must exist, too."),
            return ge::GRAPH_FAILED);
        auto shareSmoothScalesTensor = context.GetOptionalInputTensor(INPUT_SHARE_SMOOTH_SCALE_INDEX);
        const gert::StorageShape* shareSmoothScalesStorageShape = context.GetOptionalInputShape(
            INPUT_SHARE_SMOOTH_SCALE_INDEX);
        auto shareSmoothScalesOriginShape = shareSmoothScalesStorageShape->GetOriginShape();
        OPS_ERR_IF((shareSmoothScalesTensor->GetDataType() != ge::DT_FLOAT),
            OPS_LOG_E(nodeName,
                "shareSmoothScales datatype is invalid, datatype should be float32, but is %d.",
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

// globalBs is only ever consumed as globalBs / epRankSize, the per-rank token capacity that
// combine turns into its shared window stride, which makes it the same quantity the batchSize
// limits constrain, under the same shmemWorkspacePtr split. The bound has to be applied after the
// branch that derives globalBs from batchSize, because a derived value meets no limit otherwise
// and passing 0 would end up more permissive than passing a large number outright. This runs while
// the attrs are being read rather than from CheckData, because CheckHcclBufferSize sits in between
// and sizes the window from globalBs: left underived it reads 0 there and the demand it compares
// collapses to 0 as well, so the window never gets checked in the common case of a caller passing
// global_bs = 0.
static ge::graphStatus CheckGlobalBatchSize(const char *nodeName, FusedDeepMoeZbTilingData &tilingData)
{
    uint64_t shmemWorkspacePtr = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.shmemWorkspacePtr;
    uint64_t globalBatchSize = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.globalBs;
    uint32_t epRankSize = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.epRankSize;
    if (globalBatchSize == 0) {
        // bs reaches its own range check in CheckData, which now runs later, so derive in 64 bit
        // and let the limit below reject an oversized product instead of letting it wrap into a
        // plausible one.
        globalBatchSize = static_cast<uint64_t>(epRankSize) * tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.bs;
    } else {
        OPS_ERR_IF(globalBatchSize % epRankSize > 0,
            OPS_LOG_E(nodeName, "globalBatchSize must be divisible by epRankSize."),
            return ge::GRAPH_FAILED);
    }
    uint32_t maxBatchSizeLimit = (shmemWorkspacePtr == 0) ? MAX_BATCH_SIZE : ZB_MAX_BATCH_SIZE;
    OPS_ERR_IF(globalBatchSize / epRankSize > maxBatchSizeLimit,
        OPS_LOG_E(nodeName, "globalBs / epRankSize must <= %u, but got globalBs=%lu, epRankSize=%u.",
            maxBatchSizeLimit, globalBatchSize, epRankSize),
        return ge::GRAPH_FAILED);
    tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.globalBs = static_cast<uint32_t>(globalBatchSize);
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus CheckData(const char *nodeName, FusedDeepMoeZbTilingData &tilingData)
{
    uint32_t batchSize = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.bs;
    OPS_ERR_IF(batchSize < MIN_BATCH_SIZE, OPS_LOG_E(nodeName, "batchSize(bs) must >= %u.", MIN_BATCH_SIZE),
        return ge::GRAPH_FAILED);
    uint64_t shmemWorkspacePtr = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.shmemWorkspacePtr;
    if (shmemWorkspacePtr == 0) {
        OPS_ERR_IF(batchSize > MAX_BATCH_SIZE, OPS_LOG_E(nodeName, "batchSize(bs) must <= %u.", MAX_BATCH_SIZE),
            return ge::GRAPH_FAILED);
    } else {
        OPS_ERR_IF(batchSize > ZB_MAX_BATCH_SIZE, OPS_LOG_E(nodeName, "batchSize(bs) must <= %u.", ZB_MAX_BATCH_SIZE),
            return ge::GRAPH_FAILED);
    }
    uint32_t tokenLength = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.h;
    OPS_ERR_IF(
        tokenLength < MIN_TOKEN_LENGTH || tokenLength > MAX_TOKEN_LENGTH,
        OPS_LOG_E(nodeName, "tokenLength(h) is invalid. Only support [%u, %u].", MIN_TOKEN_LENGTH, MAX_TOKEN_LENGTH),
        return ge::GRAPH_FAILED);
    uint32_t gmm1HLen = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.gmm1HLen;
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
    uint32_t topK = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.k;
    OPS_ERR_IF(topK > SUPPORT_TOP_K, OPS_LOG_E(nodeName, "topK(k) must <= %u.", SUPPORT_TOP_K),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(topK > tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.moeExpertNum,
        OPS_LOG_E(nodeName, "topK(k) must <= moeExpertNum(%u).",
            tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.moeExpertNum),
        return ge::GRAPH_FAILED);
    return ge::GRAPH_SUCCESS;
}

// Every attr is ranged while it is still int64_t, before the caller narrows it to uint32_t: a
// negative value would otherwise arrive here as a large positive one, so the lower bounds below
// could never fire and the value would instead trip whichever unrelated upper bound it happened to
// exceed, reporting a cause that has nothing to do with what the caller actually passed.
static ge::graphStatus CheckAttrValues(const char *nodeName, int64_t epRankSize, int64_t epRankId,
    int64_t moeExpertNum, int64_t quantMode, int64_t globalBs)
{
    OPS_ERR_IF(epRankSize <= 0, OPS_LOG_E(nodeName, "epRankSize must > 0."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(epRankId < 0, OPS_LOG_E(nodeName, "epRankId must >= 0."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(epRankId >= epRankSize, OPS_LOG_E(nodeName, "epRankId must < epRankSize."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(moeExpertNum > MAX_MOE_EXERT_NUM,
        OPS_LOG_E(nodeName, "moeExpertNum must <= %ld.", static_cast<int64_t>(MAX_MOE_EXERT_NUM)),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(moeExpertNum <= 0, OPS_LOG_E(nodeName, "moeExpertNum must > 0."), return ge::GRAPH_FAILED);
    OPS_ERR_IF((moeExpertNum % epRankSize) != 0,
        OPS_LOG_E(nodeName, "moeExpertNum must be divisible by epRankSize."),
        return ge::GRAPH_FAILED);
    // quantMode is reserved: it is carried into the tiling data and the kernel params and then
    // read by nothing, so today every value behaves like 0 and an out-of-range one costs nothing.
    // Reject it anyway, because the moment a second mode is implemented the callers that have
    // been passing garbage would silently start taking the other branch.
    OPS_ERR_IF(quantMode != SUPPORT_QUANT_MODE,
        OPS_LOG_E(nodeName, "quantMode is invalid, only support %ld, but got quantMode=%ld.",
            SUPPORT_QUANT_MODE, quantMode),
        return ge::GRAPH_FAILED);
    // Range globalBs while it is still int64_t, so the cast in the caller cannot turn a negative
    // or an oversized value into a plausible one and strip the evidence out of the error message.
    // This is only the outer bound: globalBs may legitimately be 0, meaning CheckGlobalBatchSize
    // derives it, so the per-rank limit that actually matters is applied there.
    const int64_t globalBsUpperBound = static_cast<int64_t>(ZB_MAX_BATCH_SIZE) * epRankSize;
    OPS_ERR_IF(globalBs < 0 || globalBs > globalBsUpperBound,
        OPS_LOG_E(nodeName, "globalBs is invalid, only support [0, %ld], but got globalBs=%ld.",
            globalBsUpperBound, globalBs),
        return ge::GRAPH_FAILED);
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus GetAttrAndSetTilingData(const gert::TilingContext &context, const char *nodeName,
                                               FusedDeepMoeZbTilingData &tilingData, std::string &groupEp,
                                               uint64_t &shmemWorkspaceSize)
{
    auto attrs = context.GetAttrs();
    OPS_ERR_IF(attrs == nullptr, OPS_LOG_E(nodeName, "attrs is nullptr."), return ge::GRAPH_FAILED);

    auto groupEpPtr = attrs->GetAttrPointer<char>(static_cast<int>(ATTR_GROUP_EP_INDEX));
    auto epRankSizePtr = attrs->GetAttrPointer<int64_t>(ATTR_EP_RANK_SIZE_INDEX);
    auto epRankIdPtr = attrs->GetAttrPointer<int64_t>(ATTR_EP_RANK_ID_INDEX);
    auto moeExpertNumPtr = attrs->GetAttrPointer<int64_t>(ATTR_MOE_EXPERT_NUM_INDEX);
    auto quantModePtr = attrs->GetAttrPointer<int64_t>(ATTR_QUANT_MODE_INDEX);
    auto globalBsPtr = attrs->GetAttrPointer<int64_t>(ATTR_GLOBAL_BS_INDEX);
    auto extInfoPtr = attrs->GetAttrPointer<int64_t>(ATTR_EXT_INFO_INDEX);
    auto shmemWorkspacePtr = attrs->GetAttrPointer<int64_t>(ATTR_SHMEM_WORKSPACE_INDEX);
    auto shmemWorkspaceSizePtr = attrs->GetAttrPointer<int64_t>(ATTR_SHMEM_WORKSPACE_SIZE_INDEX);

    OPS_ERR_IF(CheckAttrValues(nodeName, *epRankSizePtr, *epRankIdPtr, *moeExpertNumPtr, *quantModePtr,
        *globalBsPtr) != ge::GRAPH_SUCCESS, OPS_LOG_E(nodeName, "CheckAttrValues failed."),
        return ge::GRAPH_FAILED);
    uint32_t epRankSize = static_cast<uint32_t>(*epRankSizePtr);
    uint32_t epRankId = static_cast<uint32_t>(*epRankIdPtr);
    uint32_t moeExpertNum = static_cast<uint32_t>(*moeExpertNumPtr);
    uint32_t moeExpertNumPerRank = moeExpertNum / epRankSize;

    const uint32_t batchSize = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.bs;
    // Same contract as moe_combine: 0 means every rank has this batchSize; otherwise the value is
    // maxBs * epRankSize and must be identical on every rank. Checked on the original int64, before
    // the narrowing cast. CheckGlobalBatchSize derives 0 in 64 bits.
    OPS_ERR_IF(
        (*globalBsPtr != 0) && ((*globalBsPtr < static_cast<int64_t>(epRankSize) * batchSize) ||
            ((*globalBsPtr) % static_cast<int64_t>(epRankSize) != 0)),
        OPS_LOG_E(nodeName,
            "globalBs is invalid, only "
            "support 0 or maxBs(maxBs is the largest bs on all ranks) * epRankSize, but got globalBs=%ld, "
            "bs=%u, epRankSize=%u.",
            *globalBsPtr, batchSize, epRankSize),
        return ge::GRAPH_FAILED);

    groupEp = std::string(groupEpPtr);
    tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.epRankSize = epRankSize;
    tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.epRankId = epRankId;
    tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.moeExpertNum = moeExpertNum;
    tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.quantMode = static_cast<uint32_t>(*quantModePtr);
    tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.globalBs = static_cast<uint32_t>(*globalBsPtr);
    tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.moeExpertNumPerRank = moeExpertNumPerRank;
    tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.metaInfoPtr = static_cast<uint64_t>(*extInfoPtr);
    tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.shmemWorkspacePtr = static_cast<uint64_t>(*shmemWorkspacePtr);
    OPS_ERR_IF(CheckGlobalBatchSize(nodeName, tilingData) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "CheckGlobalBatchSize failed."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(*shmemWorkspaceSizePtr < 0,
        OPS_LOG_E(nodeName, "shmemWorkspaceSize must be non-negative, but got %ld.", *shmemWorkspaceSizePtr),
        return ge::GRAPH_FAILED);
    shmemWorkspaceSize = static_cast<uint64_t>(*shmemWorkspaceSizePtr);
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus SetRoundRecvTokenNum(const char *nodeName, FusedDeepMoeZbTilingData &tilingData,
                                            uint64_t shmemWorkspaceSize)
{
    auto &info = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo;
    if (info.shmemWorkspacePtr == 0) {
        info.roundRecvTokenNum = GMM2_EPIM;
        return ge::GRAPH_SUCCESS;
    }

    OPS_ERR_IF(shmemWorkspaceSize == 0,
        OPS_LOG_E(nodeName, "shmemWorkspaceSize must be positive when shmemWorkspace is set."),
        return ge::GRAPH_FAILED);

    const uint64_t gmm2InputDim = info.gmm1HLen / 2;
    const uint64_t allExpertTokenNumsSize = static_cast<uint64_t>(info.epRankSize) * info.epRankSize *
        info.moeExpertNumPerRank * sizeof(int64_t);
    // Reserve from globalBs / epRankSize, the same max batch on every rank. A per-rank bs here
    // would make the round length differ when token counts differ.
    const uint32_t maxBatchSize = info.globalBs / info.epRankSize;
    const uint64_t combineSendSize = static_cast<uint64_t>(maxBatchSize) * info.k *
        info.h * TOKEN_DTYPE_BYTE_SIZE;
    const uint64_t fixedWorkspaceSize = CeilUp(allExpertTokenNumsSize, GM_ALIGN_SIZE) +
        CeilUp(combineSendSize, GM_ALIGN_SIZE) +
        CeilUp(static_cast<uint64_t>(ROUND_INFO_WORKSPACE_SIZE), GM_ALIGN_SIZE) +
        SHMEM_WORKSPACE_SAFETY_MARGIN;
    const uint64_t alignmentSlack = 3 * (GM_ALIGN_SIZE - 1);
    const uint64_t fixedSize = fixedWorkspaceSize + alignmentSlack;

    OPS_ERR_IF(shmemWorkspaceSize < fixedSize,
        OPS_LOG_E(nodeName, "SHMEM workspace is too small: size=%lu, fixedSize=%lu.",
            shmemWorkspaceSize, fixedSize),
        return ge::GRAPH_FAILED);

    const uint64_t commonPerTokenSize = sizeof(float) + TOKEN_FLAG_SLOT_SIZE;
    const uint64_t x1PerTokenSize = info.h * sizeof(int8_t) + commonPerTokenSize;
    const uint64_t x2PerTokenSize = gmm2InputDim * sizeof(int8_t) + commonPerTokenSize;
    const uint64_t x1RoundRecvTokenNum = (shmemWorkspaceSize - fixedSize) / x1PerTokenSize;
    const uint64_t x2RoundRecvTokenNum = (shmemWorkspaceSize - fixedSize) / x2PerTokenSize;
    uint64_t shmemRoundTokens = std::min(x1RoundRecvTokenNum, x2RoundRecvTokenNum);
    shmemRoundTokens = shmemRoundTokens / ROUND_RECV_TOKEN_ALIGN * ROUND_RECV_TOKEN_ALIGN;
    OPS_ERR_IF(shmemRoundTokens < ROUND_RECV_TOKEN_ALIGN,
        OPS_LOG_E(nodeName, "SHMEM workspace leaves fewer than %u tokens for the round buffer.",
            ROUND_RECV_TOKEN_ALIGN),
        return ge::GRAPH_FAILED);

    // GMM2 writes its output at the global receive index, into a buffer of
    // roundRecvTokenNum rows. That index stops at globalBs * k: globalBs covers
    // every rank's batch, and each token has k selections. A longer round is only
    // the empty tail of the SHMEM pool, and its fp32 swiglu allocation is what
    // exceeds HBM. Keep one round that long so the output index stays in range.
    uint64_t recvTokens = static_cast<uint64_t>(info.globalBs) * static_cast<uint64_t>(info.k);
    if (recvTokens < ROUND_RECV_TOKEN_ALIGN) {
        recvTokens = ROUND_RECV_TOKEN_ALIGN;
    }
    const uint64_t recvRoundTokens = CeilUp(static_cast<size_t>(recvTokens), ROUND_RECV_TOKEN_ALIGN);
    const uint64_t roundRecvTokenNum = std::min(shmemRoundTokens, recvRoundTokens);
    info.roundRecvTokenNum = static_cast<int32_t>(roundRecvTokenNum);
    const uint64_t reservedSize = fixedSize +
        roundRecvTokenNum * std::max(x1PerTokenSize, x2PerTokenSize);
    OPS_LOG_D(nodeName,
        "SHMEM round buffer: workspaceSize=%lu, fixedSize=%lu, reservedSize=%lu, "
        "shmemTokens=%lu, recvTokens=%lu, roundRecvTokenNum=%d.",
        shmemWorkspaceSize, fixedSize, reservedSize, shmemRoundTokens, recvRoundTokens,
        info.roundRecvTokenNum);
    return ge::GRAPH_SUCCESS;
}

static void SetHcommCfg(const gert::TilingContext &context, FusedDeepMoeZbTilingData &tiling, const std::string groupEp)
{
    const char *nodeName = context.GetNodeName();
    OPS_LOG_D(nodeName, "FusedDeepMoeZb groupEp = %s", groupEp.c_str());
    uint32_t opType = OP_TYPE_ALL_TO_ALL;
    std::string algConfigAllToAllStr = "AlltoAll=level0:fullmesh;level1:pairwise";
    std::string algConfigAllGatherStr = "AllGather=level0:ring";

    AscendC::Mc2CcTilingConfig mc2CcTilingConfig(groupEp, opType, algConfigAllToAllStr);
    mc2CcTilingConfig.GetTiling(tiling.mc2InitTiling);
    mc2CcTilingConfig.GetTiling(tiling.mc2CcTiling);
}

static ge::graphStatus CheckHcclBufferSize(const char *nodeName, const FusedDeepMoeZbTilingData &tilingData)
{
    uint64_t shmemWorkspacePtr = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.shmemWorkspacePtr;
    if (shmemWorkspacePtr != 0) {
        return ge::GRAPH_SUCCESS;
    }
    uint32_t moeExpertNumPerRank = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.moeExpertNumPerRank;
    uint32_t globalBatchSize = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.globalBs;
    uint32_t h = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.h;
    uint64_t bufferDemand =
        static_cast<uint64_t>(moeExpertNumPerRank) * globalBatchSize * h * TOKEN_DTYPE_BYTE_SIZE * DOUBLE_BUFFER;
    uint64_t maxWindowSize = Mc2TilingUtils::GetMaxWindowSize();
    OPS_ERR_IF(bufferDemand > maxWindowSize,
        OPS_LOG_E(nodeName,
            "HCCL_BUFFSIZE is too SMALL, globalBatchSize = %u, h = %u, moeExpertNumPerRank = %u,"
            " NEEDED_HCCL_BUFFSIZE(moeExpertNumPerRank * globalBatchSize * h *"
            " TOKEN_DTYPE_BYTE_SIZE * doubleBuffer) B=%luMB, HCCL_BUFFSIZE=%luMB.",
            globalBatchSize, h, moeExpertNumPerRank, (bufferDemand + MB_SIZE - 1) / MB_SIZE,
            maxWindowSize / MB_SIZE),
        return ge::GRAPH_FAILED);
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus SetWorkSpace(gert::TilingContext &context, const char *nodeName,
                                    FusedDeepMoeZbTilingData &tilingData, bool calShareExpert)
{
    size_t *workSpaces = context.GetWorkspaceSizes(1);
    OPS_ERR_IF(workSpaces == nullptr, OPS_LOG_E(nodeName, "workSpaces is nullptr."), return ge::GRAPH_FAILED);
    uint64_t shmemWorkspacePtr = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.shmemWorkspacePtr;
    size_t maxTokenNum;
    size_t maxHandleTokenNum;
    uint32_t epRankSize = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.epRankSize;
    uint32_t batchSize = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.bs;
    uint32_t topK = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.k;
    uint32_t moeExpertNumPerRank = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.moeExpertNumPerRank;
    uint32_t h = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.h;
    uint32_t shareExpertTokenNum = calShareExpert ? batchSize : 0;
    uint64_t shareGmm1HLen = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.shareGmm1HLen;
    uint64_t shareGmm2HLen = shareGmm1HLen / 2;
    uint64_t gmm1HLen = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.gmm1HLen;
    uint64_t gmm2HLen = gmm1HLen / 2;
    maxTokenNum = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.roundRecvTokenNum;
    maxHandleTokenNum = shareExpertTokenNum + maxTokenNum;

    size_t x1TokenSize = maxHandleTokenNum * h * sizeof(int8_t);
    size_t x2TokenSize = (maxTokenNum * gmm2HLen + shareExpertTokenNum * shareGmm2HLen) * sizeof(int8_t);
    size_t maxTokenSize = x1TokenSize < x2TokenSize ? x2TokenSize : x1TokenSize;
    maxTokenSize = CeilUp(maxTokenSize, GM_ALIGN_SIZE);
    size_t tokenScaleSize = CeilUp(maxHandleTokenNum * sizeof(float), GM_ALIGN_SIZE);
    size_t shareX1TokenSize = shareExpertTokenNum * h * sizeof(int8_t);
    size_t shareX2TokenSize = shareExpertTokenNum * shareGmm2HLen * sizeof(int8_t);
    size_t shareTokenSize = CeilUp(std::max(shareX1TokenSize, shareX2TokenSize), GM_ALIGN_SIZE);
    size_t shareTokenScaleSize = CeilUp(shareExpertTokenNum * sizeof(float), GM_ALIGN_SIZE);
    size_t swigluOutSize = (maxTokenNum * gmm1HLen + shareExpertTokenNum * shareGmm1HLen) * sizeof(float);
    size_t gmm2DepOutSize = maxTokenNum * h * TOKEN_DTYPE_BYTE_SIZE;
    size_t maxSwigluGmm2Size = swigluOutSize < gmm2DepOutSize ? gmm2DepOutSize : swigluOutSize;
    maxSwigluGmm2Size = CeilUp(maxSwigluGmm2Size, GM_ALIGN_SIZE);
    
    // W4A8: C矩阵需要独立的workspace区域，避免与swiglu输出同时使用导致数据覆盖
    // 布局：[0, batchSize*shareGmm1HLen) 共享专家 C（所有 bs 个 token，M 翻倍）
    //       [batchSize*shareGmm1HLen, ...) 路由专家 C，按轮复用（roundRecvTokenNum 个 token，M 翻倍）
    bool isW4a8 = CheckOptionalInputExist(context, INPUT_GMM1_BIAS_INDEX);
    size_t gmm1CSize = 0;
    if (isW4a8) {
        uint64_t cvSwapElems = (static_cast<uint64_t>(batchSize) * shareGmm1HLen +
            static_cast<uint64_t>(maxTokenNum) * gmm1HLen) * CONSTANT_TWO;
        gmm1CSize = CeilUp(static_cast<size_t>(cvSwapElems * sizeof(int32_t)), GM_ALIGN_SIZE);
    }
    
    size_t groupListSize = CeilUp(moeExpertNumPerRank * sizeof(int64_t), GM_ALIGN_SIZE);
    size_t expandIdxSize = CeilUp(batchSize * topK * sizeof(int32_t), GM_ALIGN_SIZE);
    size_t epSendCountSize = CeilUp(epRankSize * epRankSize * moeExpertNumPerRank * sizeof(int32_t), GM_ALIGN_SIZE);
    size_t resveredSize = CeilUp(RESERVED_WORKSPACE_SIZE, GM_ALIGN_SIZE);
    size_t allEpRecvCountSize = CeilUp(epRankSize * epRankSize * moeExpertNumPerRank * sizeof(int32_t), GM_ALIGN_SIZE);
    if (shmemWorkspacePtr == 0) {
        size_t usrSize = maxTokenSize + tokenScaleSize + maxSwigluGmm2Size + gmm1CSize + groupListSize +
            expandIdxSize + epSendCountSize + resveredSize;

        workSpaces[0] = SYSTEM_NEED_WORKSPACE + usrSize;
    } else {
        size_t usrSize = maxSwigluGmm2Size + gmm1CSize + groupListSize +
            expandIdxSize + epSendCountSize + resveredSize + allEpRecvCountSize +
            shareTokenSize + shareTokenScaleSize;
        workSpaces[0] = SYSTEM_NEED_WORKSPACE + usrSize;
    }
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus FusedDeepMoeZbTilingFuncImpl(gert::TilingContext &context)
{
    const char *nodeName = context.GetNodeName();
    OPS_ERR_IF(nodeName == nullptr, OPS_LOG_E("unKnownNodeName", "nodeName is nullptr."), return ge::GRAPH_FAILED);
    FusedDeepMoeZbTilingData *tilingData = context.GetTilingData<FusedDeepMoeZbTilingData>();
    OPS_ERR_IF(tilingData == nullptr, OPS_LOG_E(nodeName, "tilingData is nullptr."), return ge::GRAPH_FAILED);
    std::string groupEp = "";
    uint64_t shmemWorkspaceSize = 0;

    const gert::StorageShape *xStorageShape = context.GetInputShape(INPUT_X_INDEX);
    OPS_ERR_IF(xStorageShape == nullptr, OPS_LOG_E(nodeName, "x shape is null."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(xStorageShape->GetStorageShape().GetDimNum() != TWO_DIMS,
        OPS_LOG_E(nodeName, "x shape dims must be 2, but current dim num is %lu.",
            xStorageShape->GetStorageShape().GetDimNum()),
        return ge::GRAPH_FAILED);
    const int64_t batchSize = xStorageShape->GetStorageShape().GetDim(0);
    tilingData->disGmmDeqSwigluQuantGmmDeqComInfo.bs = batchSize;
    const int64_t hiddenSize = xStorageShape->GetStorageShape().GetDim(1);
    tilingData->disGmmDeqSwigluQuantGmmDeqComInfo.h = hiddenSize;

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
    tilingData->disGmmDeqSwigluQuantGmmDeqComInfo.k = topK;

    // The four gmm weight inputs ahead of expertScales are DYNAMIC, so each of them takes as many
    // slots in GetInputShape's flattened index space as the tensor list holds. Only the IR indexed
    // accessors stay correct once a list carries more than one tensor, which is the separate expert
    // layout; x and expertIds above sit before those lists and so are unaffected.
    const gert::StorageShape *expertScalesStorageShape = context.GetOptionalInputShape(INPUT_EXPERT_SCALE_INDEX);
    OPS_ERR_IF(expertScalesStorageShape == nullptr, OPS_LOG_E(nodeName, "expertScales shape is null."),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(expertScalesStorageShape->GetStorageShape().GetDimNum() != TWO_DIMS,
        OPS_LOG_E(nodeName, "expertScales shape dims must be 2, but current dim num is %lu.",
            expertScalesStorageShape->GetStorageShape().GetDimNum()),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(expertScalesStorageShape->GetStorageShape().GetDim(0) != batchSize,
        OPS_LOG_E(nodeName, "expertScales dim 0 must be batchSize(%ld), but get %ld.",
            batchSize, expertScalesStorageShape->GetStorageShape().GetDim(0)),
        return ge::GRAPH_FAILED);
    // Combine reads expertScales with topK as its row stride, so a second dimension that merely
    // differs from topK shifts every row instead of overrunning the buffer: nothing faults and the
    // weights silently come from the wrong slots. This check is the only place that catches it.
    OPS_ERR_IF(expertScalesStorageShape->GetStorageShape().GetDim(1) != topK,
        OPS_LOG_E(nodeName, "expertScales dim 1 must be topK(%ld), but get %ld.",
            topK, expertScalesStorageShape->GetStorageShape().GetDim(1)),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(GetAttrAndSetTilingData(context, nodeName, *tilingData, groupEp, shmemWorkspaceSize) !=
        ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "Get attr and set tiling data failed."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(CheckWeightTensorList(context, *tilingData) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "CheckWeightTensorList failed."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(CheckHcclBufferSize(nodeName, *tilingData) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "CheckHcclBuffSize failed."), return ge::GRAPH_FAILED);
    auto ascendcPlatform = platform_ascendc::PlatformAscendC(context.GetPlatformInfo());
    uint32_t aicNum = ascendcPlatform.GetCoreNumAic();
    uint32_t aivNum = ascendcPlatform.GetCoreNumAiv();
    tilingData->disGmmDeqSwigluQuantGmmDeqComInfo.aicNum = aicNum;
    tilingData->disGmmDeqSwigluQuantGmmDeqComInfo.aivNum = aivNum;
    OPS_ERR_IF(CheckData(nodeName, *tilingData) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "CheckData failed."), return ge::GRAPH_FAILED);
    const gert::StorageShape* xActiveMaskStorageShape = context.GetOptionalInputShape(
        INPUT_SHARE_X_ACTIVE_MASK_INDEX);
    bool xActiveMaskEnable = (xActiveMaskStorageShape != nullptr);
    if (xActiveMaskEnable) {
        OPS_ERR_IF(CheckXActiveMaskShape(context, nodeName, *tilingData) != ge::GRAPH_SUCCESS,
            OPS_LOG_E(nodeName, "CheckXActiveMaskShape failed."), return ge::GRAPH_FAILED);
    }
    // The shared expert needs all four tensors to describe one gmm1/gmm2 weight-scale pair, so a
    // partial set has no meaningful interpretation. It also must be rejected here rather than left
    // to the checks below: share_gmm1_weight alone used to decide whether the shared expert runs,
    // so omitting it while passing the other three silently skipped the shared expert, and omitting
    // any of the other three let CheckShareExpertDtypes dereference a null tensor.
    const bool shareGmm1WeightExist =
        context.GetOptionalInputShape(INPUT_SHARE_GMM1_WEIGHT_INDEX) != nullptr;
    const bool shareGmm1ScaleExist =
        context.GetOptionalInputShape(INPUT_SHARE_GMM1_WEIGHT_SCALE_INDEX) != nullptr;
    const bool shareGmm2WeightExist =
        context.GetOptionalInputShape(INPUT_SHARE_GMM2_WEIGHT_INDEX) != nullptr;
    const bool shareGmm2ScaleExist =
        context.GetOptionalInputShape(INPUT_SHARE_GMM2_WEIGHT_SCALE_INDEX) != nullptr;
    OPS_ERR_IF(shareGmm1WeightExist != shareGmm1ScaleExist ||
        shareGmm1WeightExist != shareGmm2WeightExist ||
        shareGmm1WeightExist != shareGmm2ScaleExist,
        OPS_LOG_E(nodeName, "shareGmm1Weight, shareGmm1WeightScale, shareGmm2Weight and "
            "shareGmm2WeightScale must be all present or all absent, "
            "but got present=%d, %d, %d, %d.",
            static_cast<int32_t>(shareGmm1WeightExist),
            static_cast<int32_t>(shareGmm1ScaleExist),
            static_cast<int32_t>(shareGmm2WeightExist),
            static_cast<int32_t>(shareGmm2ScaleExist)),
        return ge::GRAPH_FAILED);
    bool calShareExpert = shareGmm1WeightExist;
    if (calShareExpert) {
        OPS_ERR_IF(CheckShareExpertDtypes(context, *tilingData) != ge::GRAPH_SUCCESS,
            OPS_LOG_E(nodeName, "CheckShareExpertDtypes failed."), return ge::GRAPH_FAILED);
        OPS_ERR_IF(CheckShareExpertShapes(context, *tilingData) != ge::GRAPH_SUCCESS,
            OPS_LOG_E(nodeName, "CheckShareExpertShapes failed."), return ge::GRAPH_FAILED);
    }
    OPS_ERR_IF(SetRoundRecvTokenNum(nodeName, *tilingData, shmemWorkspaceSize) !=
        ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "Set round receive token number failed."), return ge::GRAPH_FAILED);
    bool expertSmoothScalesExist = CheckOptionalInputExist(context, INPUT_SMOOTH_SCALE_INDEX);
    bool shareSmoothScalesExist = CheckOptionalInputExist(context, INPUT_SHARE_SMOOTH_SCALE_INDEX);
    // Smooth quant is driven by the routed scales, and the shared expert can only apply its own
    // scales when it runs at all. CheckSmoothScales below covers the forward direction only, and
    // it is reached just when the routed scales are present, so without these two guards both
    // reverse combinations arrive as a shareSmoothScales that nothing validates and nothing reads.
    OPS_ERR_IF(shareSmoothScalesExist && !expertSmoothScalesExist,
        OPS_LOG_E(nodeName, "shareSmoothScales requires expertSmoothScales to be provided, too."),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(shareSmoothScalesExist && !calShareExpert,
        OPS_LOG_E(nodeName, "shareSmoothScales is only valid when the shared expert weights are "
            "provided, but they are absent."),
        return ge::GRAPH_FAILED);
    if (expertSmoothScalesExist) {
        OPS_ERR_IF(CheckSmoothScales(context, nodeName, *tilingData, calShareExpert) != ge::GRAPH_SUCCESS,
            OPS_LOG_E(nodeName, "CheckSmoothScales failed."), return ge::GRAPH_FAILED);
    }
    OPS_ERR_IF(SetWorkSpace(context, nodeName, *tilingData, calShareExpert) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "Tiling set workspace failed."), return ge::GRAPH_FAILED);
    SetHcommCfg(context, *tilingData, groupEp);
    uint64_t tilingKey = 0;
    if (xActiveMaskEnable) {
        tilingKey |= EXEC_FLAG_X_ACTIVE_MASK;
    }
    if (calShareExpert) {
        tilingKey |= EXEC_FLAG_SHARED_EXPERT;
    }
    if (tilingData->disGmmDeqSwigluQuantGmmDeqComInfo.isTensorList) {
        tilingKey |= EXEC_FLAG_TENSOR_LIST;
    }
    if (expertSmoothScalesExist) {
        tilingKey |= EXEC_FLAG_SMOOTH_QUANT;
    }
    // ZERO_BUFFER 为唯一支持的模式，默认不支持非 ZERO_BUFFER 的 tiling
    OPS_ERR_IF(tilingData->disGmmDeqSwigluQuantGmmDeqComInfo.shmemWorkspacePtr == 0,
        OPS_LOG_E(nodeName, "shmemWorkspacePtr must be non-zero, only ZERO_BUFFER mode is supported."),
        return ge::GRAPH_FAILED);
    // W4A8: detect by bias input existence
    if (CheckOptionalInputExist(context, INPUT_GMM1_BIAS_INDEX)) {
        tilingKey |= EXEC_FLAG_W4A8;
    }
    context.SetTilingKey(tilingKey);
    context.SetBlockDim(aicNum);
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus FusedDeepMoeZbTilingFunc(gert::TilingContext *context)
{
    ge::graphStatus ret = FusedDeepMoeZbTilingFuncImpl(*context);
    return ret;
}

struct FusedDeepMoeZbCompileInfo {};
ge::graphStatus TilingParseForFusedDeepMoeZb(gert::TilingParseContext *context)
{
    (void)context;
    return ge::GRAPH_SUCCESS;
}

IMPL_OP_OPTILING(FusedDeepMoeZb)
    .Tiling(FusedDeepMoeZbTilingFunc)
    .TilingParse<FusedDeepMoeZbCompileInfo>(TilingParseForFusedDeepMoeZb);
}  // namespace optiling
