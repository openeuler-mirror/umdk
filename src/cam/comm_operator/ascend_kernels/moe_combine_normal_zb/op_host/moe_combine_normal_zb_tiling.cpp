/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 * Description: MoeCombineNormalZb tiling function implementation file
 * Create: 2026-06-10
 * Note:
 * History: 2026-06-10 create MoeCombineNormalZb tiling function implementation file
 */
#include <queue>
#include <vector>
#include <dlfcn.h>
#include <fcntl.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <cmath>
#include <cstdint>
#include <string>
#include <type_traits>

#include "register/tilingdata_base.h"
#include "tiling/tiling_api.h"
#include "error_log.h"
#include "graph/utils/type_utils.h"
#include "register/op_def_registry.h"
#include "tiling_args.h"
#include "../op_kernel/moe_combine_normal_zb_tiling.h"

using namespace AscendC;
using namespace ge;
using namespace Moe;

namespace {
constexpr uint32_t RECV_X_INDEX = 0;
constexpr uint32_t EP_RECV_COUNTS_INDEX = 1;
constexpr uint32_t TOPK_WEIGHTS_INDEX = 2;
constexpr uint32_t TOPK_IDX_INDEX = 3;
constexpr uint32_t SEND_TOPKEN_IDX_INDEX = 4;

constexpr uint32_t OUTPUT_X_INDEX = 0;
constexpr uint32_t OUTPUT_SEND_COST_INDEX = 1;

constexpr uint32_t ATTR_COMM_META_PTR_INDEX = 0;
constexpr uint32_t ATTR_EP_WORLD_SIZE_INDEX = 1;
constexpr uint32_t ATTR_EP_RANK_ID_INDEX = 2;
constexpr uint32_t ATTR_TP_WORLD_SIZE_INDEX = 3;
constexpr uint32_t ATTR_TP_RANK_ID_INDEX = 4;
constexpr uint32_t ATTR_MOE_EXPERT_NUM_INDEX = 5;
constexpr uint32_t ATTR_GLOBAL_BS_INDEX = 6;

constexpr uint32_t TWO_DIMS = 2U;
constexpr uint32_t ONE_DIM = 1U;
constexpr uint32_t OP_TYPE_ALL_TO_ALL = 8U;      // numeric representation of AlltoAll
constexpr uint32_t OP_TYPE_REDUCE_SCATTER = 7U;  // numeric representation of ReduceScatter

constexpr int64_t MAX_EP_WORLD_SIZE = 384;
constexpr int64_t MIN_EP_WORLD_SIZE = 2;
constexpr int64_t MAX_TP_WORLD_SIZE = 2;

constexpr uint32_t SYSTEM_NEED_WORKSPACE = 16 * 1024 * 1024;
constexpr int64_t MOE_EXPERT_MAX_NUM = 512;
constexpr int64_t K_MAX = 16;
constexpr int64_t H_MIN = 1024;
constexpr int64_t H_MAX = 7168;
constexpr uint64_t MB_SIZE = 1024UL * 1024UL;
constexpr uint64_t TRIPLE = 3;
constexpr uint64_t SCALE_RECV_IDX_BUFFER = 44UL;  // scale32B + 3*4 src info
constexpr uint64_t DOUBLE_DATA_BUFFER = 2UL;
constexpr uint64_t MAX_OUT_DTYPE_SIZE = 2UL;
constexpr uint64_t UB_256_ALIGN = 256UL;
constexpr uint64_t TOPK_BUFFER_NUM = 3UL;
constexpr int64_t DISPATCH_STATUS_MAX_SUPPORT_NUM = 1280UL;

enum class CommQuantMode : int32_t { NON_QUANT = 0, INT12_QUANT = 1, INT8_QUANT = 2 };
using CommQuantModeType = std::underlying_type<CommQuantMode>;
}  // namespace

namespace optiling {

// A3-specific
static void PrintTilingDataInfo(const char *nodeName, MoeCombineNormalZbTilingData &tilingData)
{
    OP_LOGD(nodeName, "epWorldSize is %u.", tilingData.moeCombineNormalInfo.epWorldSize);
    OP_LOGD(nodeName, "tpWorldSize is %u.", tilingData.moeCombineNormalInfo.tpWorldSize);
    OP_LOGD(nodeName, "epRankId is %u.", tilingData.moeCombineNormalInfo.epRankId);
    OP_LOGD(nodeName, "tpRankId is %u.", tilingData.moeCombineNormalInfo.tpRankId);
    OP_LOGD(nodeName, "expertShardType is %u.", tilingData.moeCombineNormalInfo.expertShardType);
    OP_LOGD(nodeName, "moeExpertNum is %u.", tilingData.moeCombineNormalInfo.moeExpertNum);
    OP_LOGD(nodeName, "moeExpertPerRankNum is %u.", tilingData.moeCombineNormalInfo.moeExpertPerRankNum);
    OP_LOGD(nodeName, "globalBs is %u.", tilingData.moeCombineNormalInfo.globalBs);
    OP_LOGD(nodeName, "bs is %u.", tilingData.moeCombineNormalInfo.bs);
    OP_LOGD(nodeName, "k is %u.", tilingData.moeCombineNormalInfo.k);
    OP_LOGD(nodeName, "h is %u.", tilingData.moeCombineNormalInfo.h);
    OP_LOGD(nodeName, "aivNum is %u.", tilingData.moeCombineNormalInfo.aivNum);
    OP_LOGD(nodeName, "totalUbSize is %lu.", tilingData.moeCombineNormalInfo.totalUbSize);
    OP_LOGD(nodeName, "totalWinSize is %lu.", tilingData.moeCombineNormalInfo.totalWinSize);
}

static ge::graphStatus GetAttrAndSetTilingData(gert::TilingContext *context,
    MoeCombineNormalZbTilingData &tilingData, const char *nodeName)
{
    auto attrs = context->GetAttrs();
    OP_TILING_CHECK(attrs == nullptr, OP_LOGE(nodeName, "attrs is null."), return ge::GRAPH_FAILED);
    auto commMetaPtrPtr = attrs->GetAttrPointer<uint64_t>(ATTR_COMM_META_PTR_INDEX);
    auto epWorldSizePtr = attrs->GetAttrPointer<int64_t>(ATTR_EP_WORLD_SIZE_INDEX);
    auto tpWorldSizePtr = attrs->GetAttrPointer<int64_t>(ATTR_TP_WORLD_SIZE_INDEX);
    auto epRankIdPtr = attrs->GetAttrPointer<int64_t>(ATTR_EP_RANK_ID_INDEX);
    auto tpRankIdPtr = attrs->GetAttrPointer<int64_t>(ATTR_TP_RANK_ID_INDEX);
    auto moeExpertNumPtr = attrs->GetAttrPointer<int64_t>(ATTR_MOE_EXPERT_NUM_INDEX);
    // Null checks
    OP_TILING_CHECK(commMetaPtrPtr == nullptr, OP_LOGE(nodeName, "commMetaPtr is null."), return ge::GRAPH_FAILED);
    OP_TILING_CHECK(epWorldSizePtr == nullptr, OP_LOGE(nodeName, "epWorldSize is null."), return ge::GRAPH_FAILED);
    OP_TILING_CHECK(tpWorldSizePtr == nullptr, OP_LOGE(nodeName, "tpWorldSize is null."), return ge::GRAPH_FAILED);
    OP_TILING_CHECK(epRankIdPtr == nullptr, OP_LOGE(nodeName, "epRankId is null."), return ge::GRAPH_FAILED);
    OP_TILING_CHECK(tpRankIdPtr == nullptr, OP_LOGE(nodeName, "tpRankId is null."), return ge::GRAPH_FAILED);
    OP_TILING_CHECK(moeExpertNumPtr == nullptr, OP_LOGE(nodeName, "moeExpertNum is null."), return ge::GRAPH_FAILED);

    // Check uint32_t range and other limits
    int64_t moeExpertNum = *moeExpertNumPtr;
    int64_t epWorldSize = *epWorldSizePtr;
    OP_TILING_CHECK((epWorldSize < MIN_EP_WORLD_SIZE) || (epWorldSize > MAX_EP_WORLD_SIZE),
        OP_LOGE(nodeName, "epWorldSize is invalid, only support [%ld, %ld], but got epWorldSize=%ld.",
            MIN_EP_WORLD_SIZE, MAX_EP_WORLD_SIZE, epWorldSize),
        return ge::GRAPH_FAILED);
    OP_TILING_CHECK((*tpWorldSizePtr < 0) || (*tpWorldSizePtr > MAX_TP_WORLD_SIZE),
        OP_LOGE(nodeName, "tpWorldSize is invalid, only support [0, %ld], but got tpWorldSize=%ld.",
            MAX_TP_WORLD_SIZE, *tpWorldSizePtr),
        return ge::GRAPH_FAILED);
    OP_TILING_CHECK((*epRankIdPtr < 0) || (*epRankIdPtr >= epWorldSize),
        OP_LOGE(nodeName, "epRankId is invalid, only support [0, %ld), but got epRankId=%ld.", epWorldSize,
        *epRankIdPtr),
        return ge::GRAPH_FAILED);
    if (*tpWorldSizePtr > 1) {
        OP_TILING_CHECK((*tpRankIdPtr < 0) || (*tpRankIdPtr >= *tpWorldSizePtr),
            OP_LOGE(nodeName, "tpRankId is invalid, only support [0, %ld), but got tpRankId=%ld.",
            *tpWorldSizePtr, *tpRankIdPtr),
            return ge::GRAPH_FAILED);
    } else {
        OP_TILING_CHECK(
            *tpRankIdPtr != 0,
            OP_LOGE(nodeName, "tpRankId is invalid, NoTp mode only support 0, but got tpRankId=%ld.", *tpRankIdPtr),
            return ge::GRAPH_FAILED);
    }
    OP_TILING_CHECK((moeExpertNum <= 0) || (moeExpertNum > MOE_EXPERT_MAX_NUM),
        OP_LOGE(nodeName, "moeExpertNum is invalid, only support (0, %ld], but got moeExpertNum=%ld.",
            MOE_EXPERT_MAX_NUM, moeExpertNum),
        return ge::GRAPH_FAILED);
    int64_t moePerRankNum = moeExpertNum / epWorldSize;
    int64_t curDispatchStatusNum = moePerRankNum * epWorldSize;
    OP_TILING_CHECK((curDispatchStatusNum > DISPATCH_STATUS_MAX_SUPPORT_NUM),
        OP_LOGE(nodeName,
            "The moe experts num must meet the conditions,"
            " (moeExpertNum / epWorldSize) * epWorldSize <= 1280, but cur is %ld.",
            curDispatchStatusNum),
        return ge::GRAPH_FAILED);

    tilingData.commMetaPtr = static_cast<uint64_t>(*commMetaPtrPtr);
    tilingData.moeCombineNormalInfo.epWorldSize = static_cast<uint32_t>(epWorldSize);
    tilingData.moeCombineNormalInfo.tpWorldSize = static_cast<uint32_t>(*tpWorldSizePtr);
    tilingData.moeCombineNormalInfo.epRankId = static_cast<uint32_t>(*epRankIdPtr);
    tilingData.moeCombineNormalInfo.tpRankId = static_cast<uint32_t>(*tpRankIdPtr);
    tilingData.moeCombineNormalInfo.moeExpertNum = static_cast<uint32_t>(moeExpertNum);
    return ge::GRAPH_SUCCESS;
}

static bool CheckInputTensorDim(gert::TilingContext *context, const char *nodeName)
{
    const gert::StorageShape *recvXStorageShape = context->GetInputShape(RECV_X_INDEX);
    OP_TILING_CHECK(recvXStorageShape == nullptr, OP_LOGE(nodeName, "recvX is null."), return false);
    OP_TILING_CHECK(recvXStorageShape->GetStorageShape().GetDimNum() != TWO_DIMS,
        OP_LOGE(nodeName, "recvX must be 2-dimension, but got %lu dim",
            recvXStorageShape->GetStorageShape().GetDimNum()),
        return false);
    OP_LOGD(nodeName, "recvX dim0 = %ld", recvXStorageShape->GetStorageShape().GetDim(0));
    OP_LOGD(nodeName, "recvX dim1 = %ld", recvXStorageShape->GetStorageShape().GetDim(1));
    const gert::StorageShape *epRecvCountStorageShape = context->GetInputShape(EP_RECV_COUNTS_INDEX);
    OP_TILING_CHECK(epRecvCountStorageShape == nullptr, OP_LOGE(nodeName, "epRecvCount is null."), return false);
    OP_TILING_CHECK(epRecvCountStorageShape->GetStorageShape().GetDimNum() != TWO_DIMS,
        OP_LOGE(nodeName, "epRecvCount must be 2-dimension, but got %lu dim",
            epRecvCountStorageShape->GetStorageShape().GetDimNum()),
        return false);
    OP_LOGD(nodeName, "epRecvCount dim0 = %ld", epRecvCountStorageShape->GetStorageShape().GetDim(0));
    OP_LOGD(nodeName, "epRecvCount dim1 = %ld", epRecvCountStorageShape->GetStorageShape().GetDim(1));
    const gert::StorageShape *topkWeightsStorageShape = context->GetInputShape(TOPK_WEIGHTS_INDEX);
    OP_TILING_CHECK(topkWeightsStorageShape == nullptr, OP_LOGE(nodeName, "topkWeights is null."), return false);
    OP_TILING_CHECK(topkWeightsStorageShape->GetStorageShape().GetDimNum() != TWO_DIMS,
        OP_LOGE(nodeName, "topkWeights must be 2-dimension, but got %lu dim",
            topkWeightsStorageShape->GetStorageShape().GetDimNum()),
        return false);
    OP_LOGD(nodeName, "topkWeights dim0 = %ld", topkWeightsStorageShape->GetStorageShape().GetDim(0));
    OP_LOGD(nodeName, "topkWeights dim1 = %ld", topkWeightsStorageShape->GetStorageShape().GetDim(1));
    // Both index tensors use the same [bs, k] stride as topkWeights.
    const auto &weights = topkWeightsStorageShape->GetStorageShape();
    auto matchesWeights = [&](const gert::StorageShape *shape) {
        return shape != nullptr && shape->GetStorageShape().GetDimNum() == TWO_DIMS &&
            shape->GetStorageShape().GetDim(0) == weights.GetDim(0) &&
            shape->GetStorageShape().GetDim(1) == weights.GetDim(1);
    };
    OP_TILING_CHECK(!matchesWeights(context->GetInputShape(TOPK_IDX_INDEX)),
        OP_LOGE(nodeName, "topkIdx must match topkWeights [%ld, %ld].", weights.GetDim(0), weights.GetDim(1)),
        return false);
    const auto *sendTokenIdx = context->GetOptionalInputShape(SEND_TOPKEN_IDX_INDEX);
    OP_TILING_CHECK(sendTokenIdx != nullptr && !matchesWeights(sendTokenIdx),
        OP_LOGE(nodeName, "sendTokenIdx must match topkWeights [%ld, %ld].", weights.GetDim(0), weights.GetDim(1)),
        return false);
    return true;
}

static bool CheckOutputTensorDim(gert::TilingContext *context, const char *nodeName, const bool isEnableDiagnose)
{
    const gert::StorageShape *xStorageShape = context->GetOutputShape(OUTPUT_X_INDEX);
    OP_TILING_CHECK(xStorageShape == nullptr, OP_LOGE(nodeName, "x is null."), return false);
    OP_TILING_CHECK(
        xStorageShape->GetStorageShape().GetDimNum() != TWO_DIMS,
        OP_LOGE(nodeName, "x must be 2-dimension, but got %lu dim", xStorageShape->GetStorageShape().GetDimNum()),
        return false);
    OP_LOGD(nodeName, "x dim0 = %ld", xStorageShape->GetStorageShape().GetDim(0));
    OP_LOGD(nodeName, "x dim1 = %ld", xStorageShape->GetStorageShape().GetDim(1));
    if (isEnableDiagnose) {
        const gert::StorageShape *sendCostStatsStorageShape = context->GetOutputShape(OUTPUT_SEND_COST_INDEX);
        OP_TILING_CHECK(sendCostStatsStorageShape == nullptr, OP_LOGE(nodeName, "combine sendCostStatsShape is null."),
            return false);
        OP_TILING_CHECK(sendCostStatsStorageShape->GetStorageShape().GetDimNum() != ONE_DIM,
            OP_LOGE(nodeName, "combine sendCostStatsShape must be 1-dimension, but got %lu dim",
                sendCostStatsStorageShape->GetStorageShape().GetDimNum()),
            return false);
    }
    return true;
}

static bool CheckTensorDim(gert::TilingContext *context, const char *nodeName, const bool isEnableDiagnose)
{
    OP_TILING_CHECK(!CheckInputTensorDim(context, nodeName),
        OP_LOGE(nodeName, "param shape of input tensor is invalid"), return false);
    OP_TILING_CHECK(!CheckOutputTensorDim(context, nodeName, isEnableDiagnose),
        OP_LOGE(nodeName, "param shape of output tensor is invalid"), return false);
    return true;
}

// Validate data types
static bool CheckTensorDataType(gert::TilingContext *context, const char *nodeName, const bool isEnableDiagnose)
{
    auto recvXDesc = context->GetInputDesc(RECV_X_INDEX);
    OP_TILING_CHECK(recvXDesc == nullptr, OP_LOGE(nodeName, "recvXDesc is null."), return false);
    OP_TILING_CHECK((recvXDesc->GetDataType() != ge::DT_BF16) && (recvXDesc->GetDataType() != ge::DT_FLOAT16),
        OP_LOGE(nodeName, "recvX dataType is invalid, dataType should be bf16 or float16, but is "),
        return false);
    auto epRecvCountsDesc = context->GetOptionalInputDesc(EP_RECV_COUNTS_INDEX);
    OP_TILING_CHECK(epRecvCountsDesc == nullptr, OP_LOGE(nodeName, "epRecvCountsDesc is null."), return false);
    OP_TILING_CHECK((epRecvCountsDesc->GetDataType() != ge::DT_INT32),
        OP_LOGE(nodeName, "epRecvCounts dataType is invalid, dataType should be int32, but is %d",
            static_cast<ge::DataType>(epRecvCountsDesc->GetDataType())),
        return false);
    auto topkWeightsDesc = context->GetInputDesc(TOPK_WEIGHTS_INDEX);
    OP_TILING_CHECK(topkWeightsDesc == nullptr, OP_LOGE(nodeName, "topkWeightsDesc is null."), return false);
    OP_TILING_CHECK((topkWeightsDesc->GetDataType() != ge::DT_FLOAT),
        OP_LOGE(nodeName, "topkWeights dataType is invalid, dataType should be float, but is "),
        return false);
    const auto *topkIdx = context->GetInputDesc(TOPK_IDX_INDEX);
    OP_TILING_CHECK(topkIdx == nullptr || topkIdx->GetDataType() != ge::DT_INT32,
        OP_LOGE(nodeName, "topkIdx must be an int32 tensor."), return false);
    const auto *sendTokenIdx = context->GetOptionalInputDesc(SEND_TOPKEN_IDX_INDEX);
    OP_TILING_CHECK(sendTokenIdx != nullptr && sendTokenIdx->GetDataType() != ge::DT_INT32,
        OP_LOGE(nodeName, "sendTokenIdx must have dtype int32."), return false);
    auto xDesc = context->GetOutputDesc(OUTPUT_X_INDEX);
    OP_TILING_CHECK(xDesc == nullptr, OP_LOGE(nodeName, "xDesc is null."), return false);
    OP_TILING_CHECK((xDesc->GetDataType() != recvXDesc->GetDataType()),
        OP_LOGE(nodeName, "x dataType is invalid, dataType should be equal to recvX dataType , but is "),
        return false);
    if (isEnableDiagnose) {
        auto sendCostStatsDesc = context->GetOutputDesc(OUTPUT_SEND_COST_INDEX);
        OP_TILING_CHECK(sendCostStatsDesc == nullptr, OP_LOGE(nodeName, "combine sendCostStatsDesc is null."),
            return false);
        OP_TILING_CHECK(
            sendCostStatsDesc->GetDataType() != ge::DT_INT32,
            OP_LOGE(nodeName, "combine sendCostStatsDesc dataType is invalid, dataType should be int32, but is ."),
            return false);
    }
    return true;
}

static bool CheckTensorFormat(gert::TilingContext *context, const char *nodeName, const bool isEnableDiagnose)
{
    auto recvXDesc = context->GetInputDesc(RECV_X_INDEX);
    OP_TILING_CHECK(recvXDesc == nullptr, OP_LOGE(nodeName, "recvXDesc is null."), return false);
    OP_TILING_CHECK(
        static_cast<ge::Format>(ge::GetPrimaryFormat(recvXDesc->GetStorageFormat())) == ge::FORMAT_FRACTAL_NZ,
        OP_LOGE(nodeName, "recvXFormat is invalid"), return false);
    auto epRecvCountsDesc = context->GetOptionalInputDesc(EP_RECV_COUNTS_INDEX);
    OP_TILING_CHECK(epRecvCountsDesc == nullptr, OP_LOGE(nodeName, "epRecvCountsDesc is null."), return false);
    OP_TILING_CHECK(
        static_cast<ge::Format>(ge::GetPrimaryFormat(epRecvCountsDesc->GetStorageFormat())) == ge::FORMAT_FRACTAL_NZ,
        OP_LOGE(nodeName, "epRecvCountsFormat is invalid"), return false);
    auto topkWeightsDesc = context->GetInputDesc(TOPK_WEIGHTS_INDEX);
    OP_TILING_CHECK(topkWeightsDesc == nullptr, OP_LOGE(nodeName, "topkWeightsDesc is null."), return false);
    OP_TILING_CHECK(
        static_cast<ge::Format>(ge::GetPrimaryFormat(topkWeightsDesc->GetStorageFormat())) == ge::FORMAT_FRACTAL_NZ,
        OP_LOGE(nodeName, "topkWeightsFormat is invalid"), return false);
    auto xDesc = context->GetOutputDesc(OUTPUT_X_INDEX);
    OP_TILING_CHECK(xDesc == nullptr, OP_LOGE(nodeName, "xDesc is null."), return false);
    OP_TILING_CHECK(static_cast<ge::Format>(ge::GetPrimaryFormat(xDesc->GetStorageFormat())) == ge::FORMAT_FRACTAL_NZ,
        OP_LOGE(nodeName, "xFormat is invalid"), return false);
    if (isEnableDiagnose) {
        auto sendCostStatsDesc = context->GetOutputDesc(OUTPUT_SEND_COST_INDEX);
        OP_TILING_CHECK(sendCostStatsDesc == nullptr, OP_LOGE(nodeName, "combine sendCostStatsDesc is null."),
            return false);
        OP_TILING_CHECK(static_cast<ge::Format>(ge::GetPrimaryFormat(sendCostStatsDesc->GetStorageFormat())) ==
            ge::FORMAT_FRACTAL_NZ,
            OP_LOGE(nodeName, "combine sendCostStatsDesc format is invalid"), return false);
    }
    return true;
}

static bool CheckTensorShape(gert::TilingContext *context, MoeCombineNormalZbTilingData &tilingData,
    const char *nodeName, uint32_t localExpertNum)
{
    const gert::StorageShape *topkWeightsStorageShape = context->GetInputShape(TOPK_WEIGHTS_INDEX);
    int64_t topkWeightsDim0 = topkWeightsStorageShape->GetStorageShape().GetDim(0);
    int64_t topkWeightsDim1 = topkWeightsStorageShape->GetStorageShape().GetDim(1);
    int64_t moeExpertNum = static_cast<int64_t>(tilingData.moeCombineNormalInfo.moeExpertNum);
    OP_TILING_CHECK((topkWeightsDim1 <= 0) || (topkWeightsDim1 > K_MAX || (topkWeightsDim1 > moeExpertNum)),
        OP_LOGE(nodeName, "topkWeights's dim1(K) should be in (0, min(%ld, moeExpertNum %ld)], "
            "but got topkWeights's dim1=%ld.", K_MAX, moeExpertNum, topkWeightsDim1), return false);
    tilingData.moeCombineNormalInfo.k = static_cast<uint32_t>(topkWeightsDim1);

    // Validate recvX dims and set h
    int64_t tpWorldSize = static_cast<int64_t>(tilingData.moeCombineNormalInfo.tpWorldSize);
    const gert::StorageShape *recvXStorageShape = context->GetInputShape(RECV_X_INDEX);
    int64_t recvXDim1 = recvXStorageShape->GetStorageShape().GetDim(1);
    OP_TILING_CHECK((recvXDim1 < H_MIN) || (recvXDim1 > H_MAX),
        OP_LOGE(nodeName, "recvX's dim1(H) should be in [%ld, %ld], but got %ld.", H_MIN, H_MAX, recvXDim1),
        return false);  // 32-byte aligned
    tilingData.moeCombineNormalInfo.h = static_cast<uint32_t>(recvXDim1);
    // Validate epRecvCount and tpRecvCount dims
    int64_t epWorldSize = static_cast<int64_t>(tilingData.moeCombineNormalInfo.epWorldSize);
    int64_t moeExpertPerRankNum = static_cast<int64_t>(tilingData.moeCombineNormalInfo.moeExpertPerRankNum);
    // Validate x dims
    const gert::StorageShape *xStorageShape = context->GetOutputShape(OUTPUT_X_INDEX);
    int64_t xDim0 = xStorageShape->GetStorageShape().GetDim(0);
    int64_t xDim1 = xStorageShape->GetStorageShape().GetDim(1);
    OP_TILING_CHECK(xDim0 != topkWeightsDim0,
        OP_LOGE(nodeName, "x's dim0 not equal to bs, bs = %ld, x's dim0 = %ld", topkWeightsDim0, xDim0),
        return false);
    OP_TILING_CHECK(xDim1 != recvXDim1,
        OP_LOGE(nodeName, "x's dim1 not equal to h, x's dim1 = %ld, h = %ld", xDim1, recvXDim1),
        return false);
    return true;
}

static bool CheckAttrs(gert::TilingContext *context, MoeCombineNormalZbTilingData &tilingData,
    const char *nodeName, uint32_t &localMoeExpertNum)
{
    uint32_t epWorldSize = tilingData.moeCombineNormalInfo.epWorldSize;
    uint32_t tpWorldSize = tilingData.moeCombineNormalInfo.tpWorldSize;
    uint32_t moeExpertNum = tilingData.moeCombineNormalInfo.moeExpertNum;

    // moeExpertNum must be evenly divisible across ranks
    OP_TILING_CHECK(moeExpertNum % epWorldSize != 0,
        OP_LOGE(nodeName, "moeExpertNum should be divisible by epWorldSize, "
            "but got moeExpertNum=%d, epWorldSize=%d.", moeExpertNum, epWorldSize), return false);
    localMoeExpertNum = moeExpertNum / epWorldSize;
    OP_TILING_CHECK(localMoeExpertNum <= 0,
        OP_LOGE(nodeName, "localMoeExpertNum is invalid, localMoeExpertNum = %d", localMoeExpertNum),
        return false);

    // When tp=2, experts per MoE rank must equal 1
    OP_TILING_CHECK((localMoeExpertNum > 1) && (tpWorldSize > 1),
        OP_LOGE(nodeName, "Cannot support multi-moeExpert %d in a rank when tpWorldSize = %d > 1",
            localMoeExpertNum, tpWorldSize),
        return false);
    tilingData.moeCombineNormalInfo.moeExpertPerRankNum = localMoeExpertNum;

    // Validate topkWeights dim0 and set bs
    const gert::StorageShape *topkWeightsStorageShape = context->GetInputShape(TOPK_WEIGHTS_INDEX);
    int64_t topkWeightsDim0 = topkWeightsStorageShape->GetStorageShape().GetDim(0);
    tilingData.moeCombineNormalInfo.bs = static_cast<uint32_t>(topkWeightsDim0);

    // Validate globalBS
    auto attrs = context->GetAttrs();
    OP_TILING_CHECK(attrs == nullptr, OP_LOGE(nodeName, "attrs is null."), return false);
    auto globalBsPtr = attrs->GetAttrPointer<int64_t>(ATTR_GLOBAL_BS_INDEX);
    OP_TILING_CHECK(globalBsPtr == nullptr, OP_LOGE(nodeName, "globalBs is null."), return false);
    OP_TILING_CHECK(
        (*globalBsPtr != 0) && ((*globalBsPtr < static_cast<int64_t>(epWorldSize) * topkWeightsDim0) ||
        ((*globalBsPtr) % (static_cast<int64_t>(epWorldSize)) != 0)),
        OP_LOGE(nodeName,
            "globalBS is invalid, only "
            "support 0 or maxBs(maxBs is the largest bs on all ranks) * epWorldSize, but got globalBS=%ld, "
            "bs=%ld, epWorldSize=%u.",
            *globalBsPtr, topkWeightsDim0, epWorldSize),
        return false);
    tilingData.moeCombineNormalInfo.globalBs = static_cast<uint32_t>(*globalBsPtr);
    OP_LOGD(nodeName, "*globalBsPtr = %ld, bs = %ld, epWorldSize = %u\n", *globalBsPtr, topkWeightsDim0, epWorldSize);
    if (*globalBsPtr == 0) {
        tilingData.moeCombineNormalInfo.globalBs = static_cast<uint32_t>(topkWeightsDim0) * epWorldSize;
    }

    return true;
}

static ge::graphStatus TilingCheckMoeCombineNormalZb(gert::TilingContext *context, const char *nodeName,
    const bool isEnableDiagnose)
{
    // Check parameter shapes
    OP_TILING_CHECK(!CheckTensorDim(context, nodeName, isEnableDiagnose), OP_LOGE(nodeName, "param shape is invalid"),
        return ge::GRAPH_FAILED);

    // Check parameter data types
    OP_TILING_CHECK(!CheckTensorDataType(context, nodeName, isEnableDiagnose),
        OP_LOGE(nodeName, "param dataType is invalid"), return ge::GRAPH_FAILED);

    // Check parameter formats
    OP_TILING_CHECK(!CheckTensorFormat(context, nodeName, isEnableDiagnose),
        OP_LOGE(nodeName, "param Format is invalid"), return ge::GRAPH_FAILED);
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus SetWorkspace(gert::TilingContext *context, const char *nodeName)
{
    size_t *workspace = context->GetWorkspaceSizes(1);
    OP_TILING_CHECK(workspace == nullptr, VECTOR_INNER_ERR_REPORT_TILIING(nodeName, "get workspace failed"),
        return ge::GRAPH_FAILED);

    workspace[0] = SYSTEM_NEED_WORKSPACE;
    OP_LOGD(nodeName, "workspace[0] size is %ld", workspace[0]);
    return ge::GRAPH_SUCCESS;
}

// ReadBufferFromRemote holds the per-token buffers, which follow h, and the whole ranks-by-experts
// count table at the same time. Each one fits on its own, only the sum tells whether the core does.
static ge::graphStatus CheckUbCapacity(const char *nodeName, const MoeCombineNormalZbTilingData &tilingData,
    uint64_t ubSize)
{
    const uint64_t h = static_cast<uint64_t>(tilingData.moeCombineNormalInfo.h);
    const uint64_t k = static_cast<uint64_t>(tilingData.moeCombineNormalInfo.k);
    const uint64_t epWorldSize = static_cast<uint64_t>(tilingData.moeCombineNormalInfo.epWorldSize);
    const uint64_t moeExpertNum = static_cast<uint64_t>(tilingData.moeCombineNormalInfo.moeExpertNum);
    const uint64_t hRecvXBytes = Moe::AlignUbBytes(h * MAX_OUT_DTYPE_SIZE);
    const uint64_t ubNeed = hRecvXBytes * (1UL + DOUBLE_DATA_BUFFER) +
        Moe::AlignUbBytes(h * sizeof(float)) * 2UL +
        Moe::AlignUbBytes(h * sizeof(float), UB_256_ALIGN) + Moe::AlignUbBytes(k * sizeof(float)) * TOPK_BUFFER_NUM +
        Moe::AlignUbBytes(epWorldSize * moeExpertNum * sizeof(int32_t));
    OP_TILING_CHECK(ubNeed > ubSize,
        OP_LOGE(nodeName,
            "UB size is too small for combine, need=%lu, ubSize=%lu, h=%lu, k=%lu, epWorldSize=%lu, moeExpertNum=%lu.",
            ubNeed, ubSize, h, k, epWorldSize, moeExpertNum),
        return ge::GRAPH_FAILED);
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus MoeCombineNormalZbA3TilingFuncImpl(gert::TilingContext *context)
{
    const char *nodeName = context->GetNodeName();
    OP_LOGD(nodeName, "Enter MoeCombineNormalZb Tiling func");
    MoeCombineNormalZbTilingData *tilingData = context->GetTilingData<MoeCombineNormalZbTilingData>();
    OP_TILING_CHECK(tilingData == nullptr, OP_LOGE(nodeName, "tilingData is nullptr."), return ge::GRAPH_FAILED);
    uint32_t localMoeExpertNum = 1;
    // Read attrs and fill tiling data
    OP_TILING_CHECK(GetAttrAndSetTilingData(context, *tilingData, nodeName) == ge::GRAPH_FAILED,
        OP_LOGE(nodeName, "Getting attr failed."), return ge::GRAPH_FAILED);
    auto sendCostStatsStorageShape = context->GetOutputShape(OUTPUT_SEND_COST_INDEX);
    bool isEnableDiagnose = (sendCostStatsStorageShape != nullptr);
    tilingData->moeCombineNormalInfo.isEnableDiagnose = isEnableDiagnose;
    // Check I/O dim, format, and dataType
    OP_TILING_CHECK(TilingCheckMoeCombineNormalZb(context, nodeName, isEnableDiagnose) != ge::GRAPH_SUCCESS,
        OP_LOGE(nodeName, "Tiling check params failed"), return ge::GRAPH_FAILED);

    // Validate attribute values
    OP_TILING_CHECK(!CheckAttrs(context, *tilingData, nodeName, localMoeExpertNum),
        OP_LOGE(nodeName, "attr check failed."), return ge::GRAPH_FAILED);

    // Check shape dims and assign h, k
    OP_TILING_CHECK(!CheckTensorShape(context, *tilingData, nodeName, localMoeExpertNum),
        OP_LOGE(nodeName, "param dim check failed."), return ge::GRAPH_FAILED);

    OP_TILING_CHECK(SetWorkspace(context, nodeName) != ge::GRAPH_SUCCESS,
        VECTOR_INNER_ERR_REPORT_TILIING(context->GetNodeName(), "Tiling set workspace Failed"),
        return ge::GRAPH_FAILED);
    uint32_t blockDim = 1U;
    auto ascendcPlatform = platform_ascendc::PlatformAscendC(context->GetPlatformInfo());
    uint64_t aivNum = ascendcPlatform.GetCoreNumAiv();
    uint64_t ubSize = 0UL;
    ascendcPlatform.GetCoreMemSize(platform_ascendc::CoreMemType::UB, ubSize);
    // recvX is bf16 or float16, both two bytes wide.
    if (CheckUbCapacity(nodeName, *tilingData, ubSize) != ge::GRAPH_SUCCESS) {
        return ge::GRAPH_FAILED;
    }
    blockDim = ascendcPlatform.CalcTschBlockDim(aivNum, 0, aivNum);
    context->SetBlockDim(blockDim);
    tilingData->moeCombineNormalInfo.aivNum = aivNum;
    tilingData->moeCombineNormalInfo.totalUbSize = ubSize;
    context->SetScheduleMode(1);  // batch mode: all cores start together
    OP_LOGD(nodeName, "blockdim = %u, aivNum = %lu, ubsize = %lu", blockDim, aivNum, ubSize);
    PrintTilingDataInfo(nodeName, *tilingData);
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus MoeCombineNormalZbTilingFunc(gert::TilingContext *context)
{
    // recvX data type int32 is not supported
    auto recvXDesc = context->GetInputDesc(RECV_X_INDEX);
    const char *nodeName = context->GetNodeName();
    OP_TILING_CHECK(recvXDesc == nullptr, OP_LOGE(nodeName, "recvXDesc is null."), return ge::GRAPH_FAILED);
    // Reject recvX when data type is DT_INT32
    OP_TILING_CHECK((recvXDesc->GetDataType() == ge::DT_INT32),
        OP_LOGE(nodeName, "recvX dataType is invalid, dataType should be bf16 or float16, but is "),
        return ge::GRAPH_FAILED);

    ge::graphStatus ret = MoeCombineNormalZbA3TilingFuncImpl(context);
    return ret;
}

struct MoeCombineNormalZbCompileInfo {};
ge::graphStatus TilingParseForMoeCombineNormalZb(gert::TilingParseContext *context)
{
    (void)context;
    return ge::GRAPH_SUCCESS;
}

IMPL_OP_OPTILING(MoeCombineNormalZb)
    .Tiling(MoeCombineNormalZbTilingFunc)
    .TilingParse<MoeCombineNormalZbCompileInfo>(TilingParseForMoeCombineNormalZb);
}  // namespace optiling
