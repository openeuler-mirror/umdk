/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 * Description: notify dispatch tiling function implementation file
 * Create: 2026-01-05
 * Note:
 * History: 2026-01-05 create notify dispatch tiling function file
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
#include "mc2_tiling_utils.h"
#include "register/op_def_registry.h"
#include "tiling/hccl/hccl_tiling.h"
#include "tiling/platform/platform_ascendc.h"
#include "tiling_args.h"
#include "../op_kernel/notify_dispatch_tiling.h"

#ifdef USE_CANN83_PATH
#include "platform/platform_infos_def.h"
#elif defined(USE_CANN82_PATH)
#include "experiment/platform/platform/platform_infos_def.h"
#else
#error "CANN version not supported or platform_infos_def.h not found. Check CANN_VERSION_MACRO definition."
#endif

using namespace ge;
using namespace Cam;
using namespace Util;

namespace {
constexpr const char *OPS_UTILS_LOG_SUB_MOD_NAME = "DISPATCH_LAYOUT";
constexpr const char *OPS_UTILS_LOG_PACKAGE_TYPE = "CAM_OPS";
constexpr uint32_t OP_TYPE_ALL_TO_ALL = 8U; // numeric representation of AlltoAll

constexpr uint32_t INPUT_SEND_DATA_INDEX = 0;
constexpr uint32_t INPUT_TOKEN_PER_EXPERT_INDEX = 1;

constexpr uint32_t OUTPUT_SEND_DATA_OFFSET_INDEX = 0;
constexpr uint32_t OUTPUT_RECV_DATA_INDEX = 1;

constexpr uint32_t ATTR_SEND_COUNT_INDEX = 0;
constexpr uint32_t ATTR_NUM_TOKENS_INDEX = 1;
constexpr uint32_t ATTR_COMM_GROUP_INDEX = 2;
constexpr uint32_t ATTR_RANK_SIZE_INDEX = 3;
constexpr uint32_t ATTR_RANK_ID_INDEX = 4;
constexpr uint32_t ATTR_LOCAL_RANK_SIZE_INDEX = 5;
constexpr uint32_t ATTR_LOCAL_RANK_ID_INDEX = 6;

const size_t MAX_GROUP_NAME_LENGTH = 128UL;
const int64_t MAX_COMM_WORLD_SIZE = 384;

constexpr uint32_t SYSTEM_NEED_WORKSPACE = 16 * 1024 * 1024;
constexpr uint32_t KERNEL_USE_WORKSPACE = 1 * 1024 * 1024;
constexpr uint32_t KERNEL_A2_ARG_SIZE = 1 * 1024 * 1024;
constexpr int32_t HCCL_BUFFER_SIZE_DEFAULT = 200 * 1024 * 1024; // Bytes
constexpr uint64_t MB_SIZE = 1024UL * 1024UL;
constexpr uint64_t SIZE_TWO = 2;
constexpr uint64_t SIZE_FOUR = 4;
constexpr uint64_t UB_FLAG_BYTES = 8 * 1024;
constexpr uint64_t SEND_PER_GROUP = 3;

constexpr static int TILING_KEY_FLOAT16 = 20;
constexpr static int TILING_KEY_BFLOAT16 = 21;
constexpr static int TILING_KEY_FLOAT = 22;
constexpr static int TILING_KEY_INT = 23;
constexpr static int TILING_KEY_A2_TYPE = 100;

constexpr static int ALL_TO_ALL_CORE_NUM = 32;
} // namespace

namespace optiling {
static void PrintTilingDataInfo(const char *nodeName, const NotifyDispatchTilingData &tilingData)
{
    OPS_LOG_D(nodeName, "rankSize is %u.", tilingData.notifyDispatchInfo.rankSize);
    OPS_LOG_D(nodeName, "rankId is %u.", tilingData.notifyDispatchInfo.rankId);
    OPS_LOG_D(nodeName, "localRankSize is %u.", tilingData.notifyDispatchInfo.localRankSize);
    OPS_LOG_D(nodeName, "localRankId is %u.", tilingData.notifyDispatchInfo.localRankId);
    OPS_LOG_D(nodeName, "sendCount is %u.", tilingData.notifyDispatchInfo.sendCount);
    OPS_LOG_D(nodeName, "numTokens is %u.", tilingData.notifyDispatchInfo.numTokens);
    OPS_LOG_D(nodeName, "aivNum is %u.", tilingData.notifyDispatchInfo.aivNum);
    OPS_LOG_D(nodeName, "totalUbSize is %lu.", tilingData.notifyDispatchInfo.totalUbSize);
}

static ge::graphStatus GetAttrAndSetTilingData(const gert::TilingContext &context, const char *nodeName,
                                               NotifyDispatchTilingData &tilingData, std::string &commGroup)
{
    auto attrs = context.GetAttrs();
    OPS_ERR_IF(attrs == nullptr, OPS_LOG_E(nodeName, "attrs is nullptr."), return ge::GRAPH_FAILED);

    auto sendCountPtr = attrs->GetAttrPointer<int64_t>(ATTR_SEND_COUNT_INDEX);
    auto numTokenPtr = attrs->GetAttrPointer<int64_t>(ATTR_NUM_TOKENS_INDEX);
    auto commGroupPtr = attrs->GetAttrPointer<char>(static_cast<int>(ATTR_COMM_GROUP_INDEX));
    auto rankSizePtr = attrs->GetAttrPointer<int64_t>(ATTR_RANK_SIZE_INDEX);
    auto rankIdPtr = attrs->GetAttrPointer<int64_t>(ATTR_RANK_ID_INDEX);
    auto localRankSizePtr = attrs->GetAttrPointer<int64_t>(ATTR_LOCAL_RANK_SIZE_INDEX);
    auto localRankIdPtr = attrs->GetAttrPointer<int64_t>(ATTR_LOCAL_RANK_ID_INDEX);

    OPS_ERR_IF((commGroupPtr == nullptr) || (strnlen(commGroupPtr, MAX_GROUP_NAME_LENGTH) == 0) ||
        (strnlen(commGroupPtr, MAX_GROUP_NAME_LENGTH) == MAX_GROUP_NAME_LENGTH),
            OPS_LOG_E(nodeName, "commGroupPtr is null."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(sendCountPtr == nullptr, OPS_LOG_E(nodeName, "sendCountPtr is null."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(numTokenPtr == nullptr, OPS_LOG_E(nodeName, "numTokenPtr is null."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(rankSizePtr == nullptr, OPS_LOG_E(nodeName, "rankSizePtr is null."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(rankIdPtr == nullptr, OPS_LOG_E(nodeName, "rankIdPtr is null."), return ge::GRAPH_FAILED);
    OPS_ERR_IF(localRankSizePtr == nullptr, OPS_LOG_E(nodeName, "localRankSizePtr is null."),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(localRankIdPtr == nullptr, OPS_LOG_E(nodeName, "localRankIdPtr is null."), return ge::GRAPH_FAILED);

    OPS_ERR_IF((*rankSizePtr <= 0) || (*rankSizePtr > MAX_COMM_WORLD_SIZE),
        OPS_LOG_E(nodeName, "rankSize is invalid, only support (0, %ld], but got rankSize=%ld.",
            MAX_COMM_WORLD_SIZE, *rankSizePtr),
            return ge::GRAPH_FAILED);
    OPS_ERR_IF(
        (*rankIdPtr < 0) || (*rankIdPtr >= *rankSizePtr),
        OPS_LOG_E(nodeName, "rankId is invalid, only support [0, %ld), but got rankId=%ld.", *rankSizePtr, *rankIdPtr),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF((*sendCountPtr <= 0),
        OPS_LOG_E(nodeName,
            "sendCount is invalid, only support > 0, but got sendCount=%ld.", *sendCountPtr),
        return ge::GRAPH_FAILED);
    OPS_ERR_IF(
        (*numTokenPtr <= 0),
        OPS_LOG_E(nodeName, "numTokenPtr is invalid, only support > 0, but got numTokenPtr=%ld.", *numTokenPtr),
        return ge::GRAPH_FAILED);

    commGroup = std::string(commGroupPtr);
    tilingData.notifyDispatchInfo.rankSize = static_cast<uint32_t>(*rankSizePtr);
    tilingData.notifyDispatchInfo.rankId = static_cast<uint32_t>(*rankIdPtr);
    tilingData.notifyDispatchInfo.localRankSize = static_cast<uint32_t>(*localRankSizePtr);
    tilingData.notifyDispatchInfo.localRankId = static_cast<uint32_t>(*localRankIdPtr);
    tilingData.notifyDispatchInfo.sendCount = static_cast<uint32_t>(*sendCountPtr);
    tilingData.notifyDispatchInfo.numTokens = static_cast<uint32_t>(*numTokenPtr);

    return ge::GRAPH_SUCCESS;
}

static void SetHcommCfg(const gert::TilingContext &context, NotifyDispatchTilingData &tiling,
                        const std::string commGroup)
{
    const char *nodeName = context.GetNodeName();
    OPS_LOG_D(nodeName, "NotifyDispatch commGroup = %s", commGroup.c_str());
    uint32_t opType1 = OP_TYPE_ALL_TO_ALL;
    std::string algConfigAllToAllStr = "AlltoAll=level0:fullmesh;level1:pairwise";

    AscendC::Mc2CcTilingConfig mc2CcTilingConfig(commGroup, opType1, algConfigAllToAllStr);
    mc2CcTilingConfig.GetTiling(tiling.mc2InitTiling);
    mc2CcTilingConfig.GetTiling(tiling.mc2CcTiling1);
}

static ge::graphStatus SetWorkSpace(gert::TilingContext &context, const char *nodeName)
{
    size_t *workSpaces = context.GetWorkspaceSizes(1);
    OPS_ERR_IF(workSpaces == nullptr, OPS_LOG_E(nodeName, "workSpaces is nullptr."), return ge::GRAPH_FAILED);
    workSpaces[0] = SYSTEM_NEED_WORKSPACE + KERNEL_USE_WORKSPACE + KERNEL_A2_ARG_SIZE;
    return ge::GRAPH_SUCCESS;
}

static bool CheckTensorDataType(gert::TilingContext &context, const char *nodeName, ge::DataType &sendDtype)
{
    const auto *sendData = context.GetInputDesc(INPUT_SEND_DATA_INDEX);
    auto checkType = [nodeName](decltype(sendData) desc, const char *name) {
        OPS_ERR_IF(desc == nullptr, OPS_LOG_E(nodeName, "%s is null.", name), return false);
        const auto dtype = desc->GetDataType();
        OPS_ERR_IF(dtype != ge::DT_BF16 && dtype != ge::DT_FLOAT16 && dtype != ge::DT_FLOAT && dtype != ge::DT_INT32,
            OPS_LOG_E(nodeName, "%s must be bf16, float16, float or int32, got %d.", name, static_cast<int>(dtype)),
            return false);
        return true;
    };
    if (!checkType(sendData, "sendData") ||
        !checkType(context.GetInputDesc(INPUT_TOKEN_PER_EXPERT_INDEX), "tokenPerExpertData") ||
        !checkType(context.GetOutputDesc(OUTPUT_SEND_DATA_OFFSET_INDEX), "sendDataOffset") ||
        !checkType(context.GetOutputDesc(OUTPUT_RECV_DATA_INDEX), "recvData")) {
        return false;
    }
    sendDtype = sendData->GetDataType();
    return true;
}

// Block 0 holds the Init tables plus the AssembleSendData and BuildTotalRecvTokens tables,
// so it is the peak. The send data and its offsets follow the input width, the rest are int32.
static ge::graphStatus CheckUbCapacity(const char *nodeName, const NotifyDispatchTilingData &tilingData,
                                       uint64_t dataSize, uint64_t ubSize)
{
    const uint64_t numExperts = tilingData.notifyDispatchInfo.sendCount / SEND_PER_GROUP;
    const uint64_t expertIntBytes = Moe::AlignUbBytes(numExperts * SIZE_FOUR);
    const uint64_t initBytes = expertIntBytes * 2 + Moe::AlignUbBytes(numExperts * SEND_PER_GROUP * SIZE_FOUR);
    const uint64_t assembleBytes = expertIntBytes + Moe::AlignUbBytes(numExperts * SEND_PER_GROUP * dataSize) +
        Moe::AlignUbBytes(numExperts * dataSize);
    const uint64_t ubNeed = UB_FLAG_BYTES + initBytes + assembleBytes + expertIntBytes * 4;
    OPS_ERR_IF(ubNeed > ubSize,
               OPS_LOG_E(nodeName,
                         "UB size is too small for notify dispatch, need=%lu, ubSize=%lu, numExperts=%lu, "
                         "sendCount=%u, dataSize=%lu.",
                         ubNeed, ubSize, numExperts, tilingData.notifyDispatchInfo.sendCount, dataSize),
               return ge::GRAPH_FAILED);
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus NotifyDispatchTilingFuncImpl(gert::TilingContext &context)
{
    const char *nodeName = context.GetNodeName();
    OPS_ERR_IF(nodeName == nullptr, OPS_LOG_E("unKnownNodeName", "nodeName is nullptr."), return ge::GRAPH_FAILED);
    NotifyDispatchTilingData *tilingData = context.GetTilingData<NotifyDispatchTilingData>();
    OPS_ERR_IF(tilingData == nullptr, OPS_LOG_E(nodeName, "tilingData is nullptr."), return ge::GRAPH_FAILED);
    std::string commGroup = "";
    OPS_LOG_I(nodeName, "Enter NotifyDispatch tiling check func.");

    OPS_ERR_IF(GetAttrAndSetTilingData(context, nodeName, *tilingData, commGroup) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "Get attr and set tiling data failed."), return ge::GRAPH_FAILED);

    ge::DataType sendDtype = ge::DT_INT32;
    if (!CheckTensorDataType(context, nodeName, sendDtype)) {
        return ge::GRAPH_FAILED;
    }
    const uint64_t dataSize = (sendDtype == ge::DT_BF16 || sendDtype == ge::DT_FLOAT16) ? SIZE_TWO : SIZE_FOUR;
    const uint64_t maxWindowSize = Mc2TilingUtils::GetMaxWindowSize();
    const uint64_t actualSize = dataSize * tilingData->notifyDispatchInfo.sendCount + 2 * MB_SIZE; // Flag bits
    OPS_ERR_IF(actualSize > maxWindowSize,
        OPS_LOG_E(nodeName, "HCCL_BUFFSIZE is too SMALL, should larger than %luMB.", actualSize / MB_SIZE),
        return ge::GRAPH_FAILED);

    OPS_ERR_IF(SetWorkSpace(context, nodeName) != ge::GRAPH_SUCCESS,
        OPS_LOG_E(nodeName, "Tiling set workspace failed."), return ge::GRAPH_FAILED);
    SetHcommCfg(context, *tilingData, commGroup);

    int tilingKey = TILING_KEY_INT;
    if (sendDtype == ge::DT_FLOAT16) {
        tilingKey = TILING_KEY_FLOAT16;
    } else if (sendDtype == ge::DT_BF16) {
        tilingKey = TILING_KEY_BFLOAT16;
    } else if (sendDtype == ge::DT_FLOAT) {
        tilingKey = TILING_KEY_FLOAT;
    }

    fe::PlatFormInfos *platformInfoPtr = context.GetPlatformInfo();
    OPS_ERR_IF(platformInfoPtr == nullptr, OPS_LOG_E(nodeName, "platformInfoPtr is nullptr."),
        return ge::GRAPH_FAILED);
    fe::PlatFormInfos &platformInfo = *platformInfoPtr;

    std::string socVersion;
    (void)platformInfo.GetPlatformResWithLock("version", "Short_SoC_version", socVersion);

    if (socVersion == "Ascend910B") {
        tilingKey = tilingKey + TILING_KEY_A2_TYPE;
    }
    context.SetTilingKey(tilingKey);

    auto ascendcPlatform = platform_ascendc::PlatformAscendC(context.GetPlatformInfo());
    uint32_t blockDim;
    uint32_t aivNum = ascendcPlatform.GetCoreNumAiv();
    uint64_t ubSize = 0UL;
    ascendcPlatform.GetCoreMemSize(platform_ascendc::CoreMemType::UB, ubSize);

    if (CheckUbCapacity(nodeName, *tilingData, dataSize, ubSize) != ge::GRAPH_SUCCESS) {
        return ge::GRAPH_FAILED;
    }

    blockDim = aivNum;
    context.SetBlockDim(blockDim);
    tilingData->notifyDispatchInfo.totalUbSize = ubSize;
    tilingData->notifyDispatchInfo.aivNum = aivNum;
    OPS_LOG_D(nodeName, "blockDim=%u, aivNum=%u, ubSize=%lu", blockDim, aivNum, ubSize);
    PrintTilingDataInfo(nodeName, *tilingData);
    return ge::GRAPH_SUCCESS;
}

static ge::graphStatus NotifyDispatchTilingFunc(gert::TilingContext *context)
{
    ge::graphStatus ret = NotifyDispatchTilingFuncImpl(*context);
    return ret;
}

struct NotifyDispatchCompileInfo {};
ge::graphStatus TilingParseForNotifyDispatch(gert::TilingParseContext *context)
{
    (void)context;
    return ge::GRAPH_SUCCESS;
}

IMPL_OP_OPTILING(NotifyDispatch)
    .Tiling(NotifyDispatchTilingFunc)
    .TilingParse<NotifyDispatchCompileInfo>(TilingParseForNotifyDispatch);
} // namespace optiling