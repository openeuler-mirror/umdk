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
#include "../op_kernel/fused_deep_moe_zb_tiling.h"

using namespace ge;
using namespace Cam;
namespace {
constexpr const char *OPS_UTILS_LOG_SUB_MOD_NAME = "FUSED_DEEP_MOE_ZB";
constexpr const char *OPS_UTILS_LOG_PACKAGE_TYPE = "CAM_OPS";
constexpr uint32_t OP_TYPE_ALL_TO_ALL = 8;
constexpr uint32_t SYSTEM_NEED_WORKSPACE = 16 * 1024 * 1024;
constexpr uint32_t GM_ALIGN_SIZE = Cam::GM_ALIGN_BYTE;
constexpr uint32_t TOKEN_DTYPE_BYTE_SIZE = 2;
constexpr uint32_t RESERVED_WORKSPACE_SIZE = 256 * 1024;
constexpr uint32_t ROUND_INFO_WORKSPACE_SIZE = 16 * 1024;
constexpr uint32_t SHMEM_WORKSPACE_SAFETY_MARGIN = 16 * 1024 * 1024;
constexpr uint32_t ROUND_RECV_TOKEN_ALIGN = GMM1_EPIM;
constexpr uint32_t SMALL_BATCH_SIZE = 1024;
constexpr uint64_t UB_ALIGN_SIZE = 32;
constexpr uint32_t MAX_COMBINE_TOKEN_CHUNK = 512;
constexpr uint32_t MIN_COMBINE_TOKEN_CHUNK = 32;
constexpr uint32_t COMBINE_TOKEN_CHUNK_ALIGN = 32;
constexpr uint64_t COMBINE_UB_SAFETY_MARGIN = 4 * 1024;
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
constexpr uint32_t ATTR_BUFFER_MAX_BS_INDEX = 9;

constexpr uint32_t MIN_BATCH_SIZE = 0;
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
// Routed and shared ReduceMax both process gmm1HLen / 4 floats per folded row.
// A partial 64-float repeat gives an incorrect per-token scale, so require 4 * 64 columns.
constexpr uint32_t GMM1_REDUCE_ALIGN = 256;
constexpr uint32_t TENSOR_HIDDEN_INDEX = 1;
constexpr uint32_t SINGLE_HIDDEN_INDEX = 2;
constexpr uint32_t MAX_TENSOR_COUNT = 256;
constexpr uint32_t DOUBLE_BUFFER = 2;
}  // namespace

namespace optiling {
static size_t CeilUp(size_t x, size_t y)
{
    return (x + y - 1) / y * y;
}

static uint64_t AlignUb(uint64_t size)
{
    return CeilUp(size, UB_ALIGN_SIZE);
}

static ge::graphStatus CheckGmm2UbSize(const char *nodeName, const FusedDeepMoeZbInfo &info, bool w4a8, bool fp32Scale)
{
    // Mirror BlockEpilogue's C, D, two FP32 tiles, scales, broadcast and optional W4A8 bias.
    constexpr uint64_t rows = GMM2_EPIM;
    constexpr uint64_t cols = GMM2_L1N;
    const uint64_t tileBytes = rows * cols * (sizeof(int32_t) + TOKEN_DTYPE_BYTE_SIZE + 2 * sizeof(float)) +
        cols * (sizeof(float) + (fp32Scale ? 0 : sizeof(uint16_t)) + (w4a8 ? sizeof(float) : 0)) +
        rows * (sizeof(float) + UB_ALIGN_SIZE);
    // ShmemCalRecv computes prefixes in place. allEpRecvCountLocal_ reuses the same UB table.
    const uint64_t rowBytes = info.moeExpertNum * sizeof(int32_t);
    const uint64_t required = AlignUb(tileBytes) + AlignUb(rowBytes) + AlignUb(info.epRankSize * rowBytes);
    OPS_ERR_IF(required > info.totalUbSize,
        OPS_LOG_E(nodeName, "GMM2 UB insufficient: required=%lu, capacity=%lu, epSize=%u, experts=%u.",
            required, info.totalUbSize, info.epRankSize, info.moeExpertNum),
        return ge::GRAPH_FAILED);
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus SetCombineTokenChunk(const char *nodeName, FusedDeepMoeZbInfo &info, uint32_t maxBs)
{
    OPS_ERR_IF(info.aicNum == 0U || info.k == 0U,
        OPS_LOG_E(nodeName, "aicNum and topK must be non-zero when sizing combine UB, but got %u and %u.",
            info.aicNum, info.k),
        return ge::GRAPH_FAILED);

    const uint64_t maxSendRankNum = (info.epRankSize + info.aicNum - 1U) / info.aicNum;
    const uint64_t tokenRowBytes = AlignUb(static_cast<uint64_t>(info.h) * TOKEN_DTYPE_BYTE_SIZE);
    const uint64_t rowBuffers = (1U + DOUBLE_BUFFER) * tokenRowBytes +
        3U * AlignUb(static_cast<uint64_t>(info.h) * sizeof(float));
    const uint64_t countAndStateBuffers = (1U + maxSendRankNum) * UB_ALIGN_SIZE +
        AlignUb(static_cast<uint64_t>(info.epRankSize) * sizeof(float)) +
        AlignUb(sizeof(uint32_t)) +
        AlignUb(sizeof(float)) +
        2U * AlignUb(info.moeExpertNum * sizeof(int32_t)); // Local prefix row and cleanup buffer.
    const uint64_t fixedUbSize = rowBuffers + countAndStateBuffers;
    auto fits = [&](uint64_t bufferTokenNum) {
        // InitBuffer does not accept zero bytes on idle cores, so the kernel reserves one UB block.
        const uint64_t perIndexBufferSize = std::max<uint64_t>(
            UB_ALIGN_SIZE, AlignUb(bufferTokenNum * info.k * sizeof(uint32_t)));
        return fixedUbSize + 3U * perIndexBufferSize + COMBINE_UB_SAFETY_MARGIN <= info.totalUbSize;
    };
    // Every rank must fit the minimum chunk. Select the fastest fitting chunk for this rank only.
    const uint64_t peakTokens = (static_cast<uint64_t>(maxBs) + info.aicNum - 1U) / info.aicNum;
    OPS_ERR_IF(!fits(std::min<uint64_t>(MIN_COMBINE_TOKEN_CHUNK, peakTokens)),
        OPS_LOG_E(nodeName, "Combine UB insufficient: capacity=%lu, fixed=%lu, maxBs=%u.",
            info.totalUbSize, fixedUbSize, maxBs),
        return ge::GRAPH_FAILED);
    const uint64_t localTokens = (static_cast<uint64_t>(info.bs) + info.aicNum - 1U) / info.aicNum;
    for (uint32_t chunk = MAX_COMBINE_TOKEN_CHUNK; chunk > MIN_COMBINE_TOKEN_CHUNK;
         chunk -= COMBINE_TOKEN_CHUNK_ALIGN) {
        if (fits(std::min<uint64_t>(chunk, localTokens))) {
            info.combineTokenChunk = chunk;
            return ge::GRAPH_SUCCESS;
        }
    }
    info.combineTokenChunk = MIN_COMBINE_TOKEN_CHUNK;
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus CheckDispatchUbSize(const char *nodeName, const FusedDeepMoeZbInfo &info, uint32_t maxBs,
                                          bool smooth, bool w4a8, bool mask)
{
    const uint64_t h = info.h;
    const uint64_t ub = std::min<uint64_t>(info.totalUbSize, ROUTE_UB_BYTES);
    const uint64_t rowBuffers = DOUBLE_BUFFER * (AlignUb(h * TOKEN_DTYPE_BYTE_SIZE) +
        AlignUb(h + ROUTE_TOKEN_PADDING) + (smooth ? AlignUb(h * sizeof(float)) : 0));
    const uint64_t expertBytes = AlignUb(info.moeExpertNum * sizeof(int32_t));
    const uint64_t countTable = AlignUb(static_cast<uint64_t>(info.epRankSize) * info.moeExpertNum * sizeof(int32_t));
    // SendCoreLayoutFunc reserves IDs for half the AIVs (one per AIC). A mask can leave a full-copy batch.
    const uint64_t fullIds = static_cast<uint64_t>(std::min(maxBs, ROUTE_FULL_COPY_BS)) * info.k;
    const uint64_t splitIds = (static_cast<uint64_t>(maxBs) * info.k + info.aicNum - 1) / info.aicNum;
    const uint64_t notify = AlignUb(std::max(fullIds, splitIds) * sizeof(int32_t)) + countTable +
        2 * (expertBytes + UB_ALIGN_SIZE);
    OPS_ERR_IF(notify > ub,
        OPS_LOG_E(nodeName, "Dispatch notify UB too small: required=%lu, capacity=%lu.", notify, ub),
        return ge::GRAPH_FAILED);

    // SendCoreDataFunc starts at offset zero again, so only its live buffers reduce the quant tile.
    const uint64_t fixed = rowBuffers + expertBytes + UB_ALIGN_SIZE + countTable +
        (w4a8 ? DOUBLE_BUFFER * AlignUb(h / 2) : 0);
    // The int4 outputs stay live across MTE3. Packing then reuses the quant scratch for
    // one half row, one packed byte row and a 128-lane int16 mask.
    const uint64_t packBytes = w4a8 ? AlignUb(h * TOKEN_DTYPE_BYTE_SIZE) + AlignUb(h) + 128 * sizeof(int16_t) : 0;
    const uint64_t minScratch = std::max<uint64_t>(packBytes,
        UB_ALIGN_SIZE + 2 * ROUTE_QUANT_ALIGN * sizeof(float));
    const uint32_t cores = info.moeExpertNumPerRank > 1 ? ROUTE_SEND_CORES : info.aicNum * 2;
    // Uneven batches and masks can both hit the full-copy peak even when maxBs exceeds it.
    const bool checkFullCopy = (mask || info.epRankSize > 1) && maxBs > ROUTE_FULL_COPY_BS;
    for (uint32_t active : {info.bs, maxBs != info.bs ? maxBs : 0U, checkFullCopy ? ROUTE_FULL_COPY_BS : 0U}) {
        if (active == 0) {
            continue;
        }
        const uint64_t routes = static_cast<uint64_t>(active) * info.k;
        const uint64_t local = (routes + cores - 1) / cores;
        const bool fullCopy = active <= ROUTE_FULL_COPY_BS;
        const uint64_t ids = AlignUb((fullCopy ? routes : local) * sizeof(int32_t));
        const uint64_t live = fixed + ids + AlignUb(local * sizeof(int32_t));
        OPS_ERR_IF(live + std::max(minScratch, fullCopy ? ids : 0UL) > ub,
            OPS_LOG_E(nodeName, "Dispatch UB too small: capacity=%lu live=%lu active=%u.", ub, live, active),
            return ge::GRAPH_FAILED);
    }
    return ge::GRAPH_SUCCESS;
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
    const uint32_t localExpertNum = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.moeExpertNumPerRank;
    uint32_t h = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.h;
    uint32_t gmm1ListLen = CountTensorListLen(context, INPUT_GMM1_WEIGHT_INDEX);
    auto gmm1FirstTensorElement = context.GetDynamicInputTensor(INPUT_GMM1_WEIGHT_INDEX, 0);
    OPS_ERR_IF(gmm1FirstTensorElement == nullptr,
        OPS_LOG_E(nodeName, "gmm1Weight is null."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(CheckWeightDataType(context, nodeName, gmm1FirstTensorElement, "gmm1Weight") != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "gmm1Weight datatype check failed."), return ge::GRAPH_FAILED);
    auto gmm1FirstTensorElementShape = gmm1FirstTensorElement->GetOriginShape();
    uint32_t elementDims = gmm1FirstTensorElementShape.GetDimNum();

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
    const uint32_t localExpertNum = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.moeExpertNumPerRank;
    uint32_t n = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.gmm1HLen;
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
    const uint32_t localExpertNum = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.moeExpertNumPerRank;
    uint32_t h = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.h;
    uint32_t n = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.gmm1HLen;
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
    const uint32_t localExpertNum = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.moeExpertNumPerRank;
    uint32_t h = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.h;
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

static ge::graphStatus CheckData(const char *nodeName, FusedDeepMoeZbTilingData &tilingData)
{
    uint32_t gmm1HLen = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.gmm1HLen;
    OPS_ERR_IF(
        gmm1HLen < MIN_GMM1_HIDDEN || gmm1HLen > MAX_GMM1_HIDDEN,
        OPS_LOG_E(nodeName, "gmm1 hidden size is invalid. Only support [%u, %u].", MIN_GMM1_HIDDEN, MAX_GMM1_HIDDEN),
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
    const int64_t globalBsUpperBound = static_cast<int64_t>(ZB_MAX_BATCH_SIZE) * epRankSize;
    OPS_ERR_IF(globalBs < 0 || globalBs > globalBsUpperBound,
        OPS_LOG_E(nodeName, "globalBs is invalid, only support [0, %ld], but got globalBs=%ld.",
            globalBsUpperBound, globalBs),
        return ge::GRAPH_FAILED);
    return ge::GRAPH_SUCCESS;
}

static uint64_t TargetRoundTokens(uint32_t maxBs, uint32_t topK)
{
    // Allow 2x load for small batches. Cap that allowance so capacity never drops at the
    // crossover and the original 4/3 target takes over at 1.5x SMALL_BATCH_SIZE.
    const uint64_t avgRecvTokens = static_cast<uint64_t>(maxBs) * topK;
    const uint64_t smallBatchTokens = 2ULL * std::min(maxBs, SMALL_BATCH_SIZE) * topK;
    return CeilUp(
        std::max<uint64_t>({ROUND_RECV_TOKEN_ALIGN, smallBatchTokens, (avgRecvTokens * 4 + 2) / 3}),
        ROUND_RECV_TOKEN_ALIGN);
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
    // Zero denotes uniform batches. Otherwise every rank supplies maxBs * epRankSize.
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
    tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.globalBs =
        *globalBsPtr == 0 ? epRankSize * batchSize : static_cast<uint32_t>(*globalBsPtr);
    tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.moeExpertNumPerRank = moeExpertNumPerRank;
    tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.metaInfoPtr = static_cast<uint64_t>(*extInfoPtr);
    OPS_ERR_IF(shmemWorkspacePtr == nullptr || *shmemWorkspacePtr == 0,
        OPS_LOG_E(nodeName, "shmemWorkspacePtr must be non-zero, only ZERO_BUFFER mode is supported."),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(shmemWorkspaceSizePtr == nullptr || *shmemWorkspaceSizePtr <= 0,
        OPS_LOG_E(nodeName, "shmemWorkspaceSize must be positive."), return ge::GRAPH_FAILED);
    tilingData.disGmmDeqSwigluQuantGmmDeqComInfo.shmemWorkspacePtr = static_cast<uint64_t>(*shmemWorkspacePtr);
    shmemWorkspaceSize = static_cast<uint64_t>(*shmemWorkspaceSizePtr);

    // Legacy ACLNN callers supply no capacity. Use the operator limit for their entire buffer lifetime.
    const auto *capacity = attrs->GetAttrPointer<int64_t>(ATTR_BUFFER_MAX_BS_INDEX);
    const int64_t bufferMaxBs = (capacity == nullptr || *capacity == 0) ? ZB_MAX_BATCH_SIZE : *capacity;
    auto &info = tilingData.disGmmDeqSwigluQuantGmmDeqComInfo;
    OPS_ERR_IF(bufferMaxBs < info.globalBs / epRankSize,
        OPS_LOG_E(nodeName, "buffer_max_bs=%ld is smaller than the requested batch size %u.",
            bufferMaxBs, info.globalBs / epRankSize), return ge::GRAPH_FAILED);
    // Both BS and topK may change between replays. Bound all possible round targets once per layout.
    const uint32_t maxBs = static_cast<uint32_t>(std::min<int64_t>(bufferMaxBs, ZB_MAX_BATCH_SIZE));
    const uint64_t flagTokens = TargetRoundTokens(maxBs, SUPPORT_TOP_K);
    info.tokenFlagBytes = static_cast<uint32_t>(CeilUp(flagTokens * sizeof(int32_t), GM_ALIGN_SIZE));
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus SetRoundRecvTokenNum(const char *nodeName, FusedDeepMoeZbInfo &info, uint32_t maxBs,
                                            uint64_t shmemWorkspaceSize)
{
    const uint64_t gmm2InputDim = info.gmm1HLen / 2;
    const uint64_t allExpertTokenNumsSize = static_cast<uint64_t>(info.epRankSize) * info.epRankSize *
        info.moeExpertNumPerRank * sizeof(int64_t);
    const uint64_t combineSendSize = static_cast<uint64_t>(maxBs) * info.k *
        info.h * TOKEN_DTYPE_BYTE_SIZE;
    const uint64_t fixedWorkspaceSize = CeilUp(allExpertTokenNumsSize, GM_ALIGN_SIZE) +
        CeilUp(combineSendSize, GM_ALIGN_SIZE) +
        CeilUp(static_cast<uint64_t>(ROUND_INFO_WORKSPACE_SIZE), GM_ALIGN_SIZE) +
        info.tokenFlagBytes + SHMEM_WORKSPACE_SAFETY_MARGIN;
    const uint64_t alignmentSlack = 2 * (GM_ALIGN_SIZE - 1);
    const uint64_t fixedSize = fixedWorkspaceSize + alignmentSlack;

    OPS_ERR_IF(shmemWorkspaceSize < fixedSize,
        OPS_LOG_E(nodeName, "SHMEM workspace is too small: size=%lu, fixedSize=%lu.",
            shmemWorkspaceSize, fixedSize),
        return ge::GRAPH_FAILED);

    const uint64_t perTokenSize = std::max<uint64_t>(info.h, gmm2InputDim) * sizeof(int8_t) +
        sizeof(float);
    uint64_t shmemRoundTokens = (shmemWorkspaceSize - fixedSize) / perTokenSize;
    shmemRoundTokens = shmemRoundTokens / ROUND_RECV_TOKEN_ALIGN * ROUND_RECV_TOKEN_ALIGN;
    OPS_ERR_IF(shmemRoundTokens < ROUND_RECV_TOKEN_ALIGN,
        OPS_LOG_E(nodeName, "SHMEM workspace leaves fewer than %u tokens for the round buffer.",
            ROUND_RECV_TOKEN_ALIGN),
        return ge::GRAPH_FAILED);

    // Each token selects distinct valid experts, so at most this many routes reach one rank.
    // globalBs bounds the total input tokens across all source ranks, including skewed routing.
    const uint32_t maxLocalRoutesPerToken = std::min(info.k, info.moeExpertNumPerRank);
    const uint64_t recvTokens = static_cast<uint64_t>(info.globalBs) * maxLocalRoutesPerToken;
    const uint64_t recvRoundTokens = CeilUp(std::max<uint64_t>(recvTokens, ROUND_RECV_TOKEN_ALIGN),
                                            ROUND_RECV_TOKEN_ALIGN);
    const uint64_t targetRoundTokens = TargetRoundTokens(maxBs, info.k);
    const uint64_t roundRecvTokenNum = std::min({shmemRoundTokens, recvRoundTokens, targetRoundTokens});
    info.roundRecvTokenNum = static_cast<int32_t>(roundRecvTokenNum);
    const uint64_t reservedSize = fixedSize + roundRecvTokenNum * perTokenSize;
    OPS_LOG_D(nodeName,
        "SHMEM round buffer: workspaceSize=%lu, fixedSize=%lu, reservedSize=%lu, "
        "shmemTokens=%lu, recvTokens=%lu, targetTokens=%lu, roundRecvTokenNum=%d.",
        shmemWorkspaceSize, fixedSize, reservedSize, shmemRoundTokens, recvRoundTokens, targetRoundTokens,
        info.roundRecvTokenNum);
    return ge::GRAPH_SUCCESS;
}

static void SetHcommCfg(const gert::TilingContext &context, FusedDeepMoeZbTilingData &tiling, const std::string groupEp)
{
    const char *nodeName = context.GetNodeName();
    OPS_LOG_D(nodeName, "FusedDeepMoeZb groupEp = %s", groupEp.c_str());
    uint32_t opType = OP_TYPE_ALL_TO_ALL;
    std::string algConfigAllToAllStr = "AlltoAll=level0:fullmesh;level1:pairwise";

    AscendC::Mc2CcTilingConfig mc2CcTilingConfig(groupEp, opType, algConfigAllToAllStr);
    mc2CcTilingConfig.GetTiling(tiling.mc2InitTiling);
    mc2CcTilingConfig.GetTiling(tiling.mc2CcTiling);
}

static size_t WorkspaceBytes(const FusedDeepMoeZbInfo &info, bool calShareExpert, bool isW4a8)
{
    const uint32_t batchSize = info.bs;
    const uint32_t epRankSize = info.epRankSize;
    const uint32_t topK = info.k;
    const uint32_t moeExpertNumPerRank = info.moeExpertNumPerRank;
    const uint32_t h = info.h;
    const size_t shareTokens = calShareExpert ? batchSize : 0;
    const size_t roundTokens = info.roundRecvTokenNum;
    const size_t shareWidth = std::max<uint64_t>(h, info.shareGmm1HLen / 2);
    const size_t shareTokenSize = CeilUp(shareTokens * shareWidth * sizeof(int8_t), GM_ALIGN_SIZE);
    const size_t shareTokenScaleSize = CeilUp(shareTokens * sizeof(float), GM_ALIGN_SIZE);
    const uint64_t gmm1Elements = roundTokens * info.gmm1HLen + shareTokens * info.shareGmm1HLen;
    const size_t swigluOutSize = gmm1Elements * sizeof(float);
    const size_t gmm2DepOutSize = roundTokens * h * TOKEN_DTYPE_BYTE_SIZE;
    const size_t maxSwigluGmm2Size = CeilUp(std::max(swigluOutSize, gmm2DepOutSize), GM_ALIGN_SIZE);
    // W4A8 needs separate high and low int32 results while the SwiGLU output is live.
    const size_t gmm1CSize = isW4a8 ? CeilUp(gmm1Elements * 2 * sizeof(int32_t), GM_ALIGN_SIZE) : 0;
    // GMM2 reuses both GMM1 regions after quantization. Its stage count is independent of batch size.
    const size_t gmm2CSize = info.aicNum * GMM2_C_BYTES_PER_CORE;
    const size_t gemmWorkspaceSize = std::max(maxSwigluGmm2Size + gmm1CSize, gmm2CSize);

    size_t groupListSize = CeilUp(moeExpertNumPerRank * sizeof(int64_t), GM_ALIGN_SIZE);
    size_t expandIdxSize = CeilUp(batchSize * topK * sizeof(int32_t), GM_ALIGN_SIZE);
    size_t epSendCountSize = CeilUp(epRankSize * epRankSize * moeExpertNumPerRank * sizeof(int32_t), GM_ALIGN_SIZE);
    size_t reservedSize = CeilUp(RESERVED_WORKSPACE_SIZE, GM_ALIGN_SIZE);
    // Send and receive counts occupy two equally sized GM tables.
    return SYSTEM_NEED_WORKSPACE + gemmWorkspaceSize + groupListSize + expandIdxSize +
        2 * epSendCountSize + reservedSize + shareTokenSize + shareTokenScaleSize;
}

static ge::graphStatus SetWorkSpace(gert::TilingContext &context, const char *nodeName,
    const FusedDeepMoeZbInfo &info, bool calShareExpert, bool w4a8)
{
    size_t *workSpaces = context.GetWorkspaceSizes(1);
    OPS_ERR_IF(workSpaces == nullptr, OPS_LOG_E(nodeName, "workSpaces is nullptr."), return ge::GRAPH_FAILED);
    workSpaces[0] = WorkspaceBytes(info, calShareExpert, w4a8);
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus FusedDeepMoeZbTilingFuncImpl(gert::TilingContext &context)
{
    const char *nodeName = context.GetNodeName();
    OPS_ERR_IF(nodeName == nullptr, OPS_LOG_E("unKnownNodeName", "nodeName is nullptr."), return ge::GRAPH_FAILED);
    FusedDeepMoeZbTilingData *tilingData = context.GetTilingData<FusedDeepMoeZbTilingData>();
    OPS_ERR_IF(tilingData == nullptr, OPS_LOG_E(nodeName, "tilingData is nullptr."), return ge::GRAPH_FAILED);
    auto &info = tilingData->disGmmDeqSwigluQuantGmmDeqComInfo;
    std::string groupEp;
    uint64_t shmemWorkspaceSize = 0;

    const gert::StorageShape *xStorageShape = context.GetInputShape(INPUT_X_INDEX);
    OPS_ERR_IF(xStorageShape == nullptr, OPS_LOG_E(nodeName, "x shape is null."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(xStorageShape->GetStorageShape().GetDimNum() != TWO_DIMS,
        OPS_LOG_E(nodeName, "x shape dims must be 2, but current dim num is %lu.",
            xStorageShape->GetStorageShape().GetDimNum()),
        return ge::GRAPH_FAILED);
    const int64_t batchSize = xStorageShape->GetStorageShape().GetDim(0);
    OPS_ERR_IF(batchSize < MIN_BATCH_SIZE || batchSize > ZB_MAX_BATCH_SIZE,
        OPS_LOG_E(nodeName, "batchSize must be in [%u, %u], got %ld.", MIN_BATCH_SIZE, ZB_MAX_BATCH_SIZE, batchSize),
        return ge::GRAPH_FAILED);
    info.bs = static_cast<uint32_t>(batchSize);
    const int64_t hiddenSize = xStorageShape->GetStorageShape().GetDim(1);
    const bool w4a8 = CheckOptionalInputExist(context, INPUT_GMM1_BIAS_INDEX);
    // Dispatch copies H bytes for W8A8 or two H/2-byte rows for W4A8. Each copy needs whole UB blocks.
    const uint32_t hAlign = w4a8 ? 2 * UB_ALIGN_SIZE : UB_ALIGN_SIZE;
    OPS_ERR_IF(hiddenSize < MIN_TOKEN_LENGTH || hiddenSize > MAX_TOKEN_LENGTH || hiddenSize % hAlign != 0,
        OPS_LOG_E(nodeName, "tokenLength(h) must be in [%u, %u] and divisible by %u for %s, got %lld.",
            MIN_TOKEN_LENGTH, MAX_TOKEN_LENGTH, hAlign, w4a8 ? "W4A8" : "W8A8", static_cast<long long>(hiddenSize)),
        return ge::GRAPH_FAILED);
    info.h = static_cast<uint32_t>(hiddenSize);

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
    info.k = topK;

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
    auto ascendcPlatform = platform_ascendc::PlatformAscendC(context.GetPlatformInfo());
    info.aicNum = ascendcPlatform.GetCoreNumAic();
    info.aivNum = ascendcPlatform.GetCoreNumAiv();
    info.totalUbSize = 0;
    ascendcPlatform.GetCoreMemSize(platform_ascendc::CoreMemType::UB, info.totalUbSize);
    OPS_ERR_IF(CheckData(nodeName, *tilingData) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "CheckData failed."), return ge::GRAPH_FAILED);
    // Use the same maximum batch across ranks for UB checks and SHMEM round sizing.
    const uint32_t maxBs = info.globalBs / info.epRankSize;
    const auto *gmm2Scale = context.GetDynamicInputTensor(INPUT_GMM2_WEIGHT_SCALE_INDEX, 0);
    if (CheckGmm2UbSize(nodeName, info, w4a8, gmm2Scale->GetDataType() == ge::DT_FLOAT) != ge::GRAPH_SUCCESS) {
        return ge::GRAPH_FAILED;
    }
    OPS_ERR_IF(SetCombineTokenChunk(nodeName, info, maxBs) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "Set combine token chunk failed."), return ge::GRAPH_FAILED);
    const gert::StorageShape* xActiveMaskStorageShape = context.GetOptionalInputShape(
        INPUT_SHARE_X_ACTIVE_MASK_INDEX);
    bool xActiveMaskEnable = (xActiveMaskStorageShape != nullptr);
    if (xActiveMaskEnable) {
        OPS_ERR_IF(CheckXActiveMaskShape(context, nodeName, *tilingData) != ge::GRAPH_SUCCESS,
            OPS_LOG_E(nodeName, "CheckXActiveMaskShape failed."), return ge::GRAPH_FAILED);
        const uint64_t alignedBs = AlignUb(maxBs);
        const uint64_t maskBytes = alignedBs * (sizeof(bool) + sizeof(uint16_t)) +
            std::min<uint64_t>(alignedBs, COMBINE_MASK_CHUNK) * sizeof(uint16_t);
        OPS_ERR_IF(maskBytes + COMBINE_UB_SAFETY_MARGIN > info.totalUbSize,
            OPS_LOG_E(nodeName, "Combine mask UB too small: capacity=%lu maskBytes=%lu.", info.totalUbSize, maskBytes),
            return ge::GRAPH_FAILED);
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
    } else {
        info.shareGmm1HLen = 0;
    }
    OPS_ERR_IF(SetRoundRecvTokenNum(nodeName, info, maxBs, shmemWorkspaceSize) !=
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
    OPS_ERR_IF(CheckDispatchUbSize(nodeName, info, maxBs, expertSmoothScalesExist, w4a8, xActiveMaskEnable) !=
        ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "Check dispatch UB size failed."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(SetWorkSpace(context, nodeName, info, calShareExpert, w4a8) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "Tiling set workspace failed."), return ge::GRAPH_FAILED);
    SetHcommCfg(context, *tilingData, groupEp);
    uint64_t tilingKey = 0;
    if (xActiveMaskEnable) {
        tilingKey |= EXEC_FLAG_X_ACTIVE_MASK;
    }
    if (calShareExpert) {
        tilingKey |= EXEC_FLAG_SHARED_EXPERT;
    }
    if (info.isTensorList) {
        tilingKey |= EXEC_FLAG_TENSOR_LIST;
    }
    if (expertSmoothScalesExist) {
        tilingKey |= EXEC_FLAG_SMOOTH_QUANT;
    }
    // W4A8: detect by bias input existence
    if (w4a8) {
        tilingKey |= EXEC_FLAG_W4A8;
    }
    context.SetTilingKey(tilingKey);
    context.SetBlockDim(info.aicNum);
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus FusedDeepMoeZbTilingFunc(gert::TilingContext *context)
{
    return FusedDeepMoeZbTilingFuncImpl(*context);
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
