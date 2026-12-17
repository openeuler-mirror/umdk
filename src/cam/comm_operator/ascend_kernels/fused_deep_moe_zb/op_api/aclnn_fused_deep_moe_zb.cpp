/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 * Description: add fused deep moe interface cpp file.
 * Create: 2025-07-21
 * Note:
 * History: 2025-07-21 add fused deep moe interface cpp file.
 */

#include <string.h>
#include "graph/types.h"
#include "aclnn/opdev/platform.h"
#include "aclnnInner_fused_deep_moe_zb.h"
#include "aclnn_fused_deep_moe_zb.h"

namespace {
static constexpr int32_t NNOPBASE_HCCL_SERVER_TYPE_AICPU = 0;
static constexpr int32_t NNOPBASE_HCCL_SERVER_TYPE_MTE = 1;
static constexpr int32_t NNOPBASE_HCCL_SERVER_TYPE_END = 2;
} // namespace
extern "C" void __attribute__((weak)) NnopbaseSetHcclServerType(void *executor, int32_t sType);

#ifdef __cplusplus
extern "C" {
#endif

aclnnStatus aclnnFusedDeepMoeZbGetWorkspaceSize(
    const aclTensor *x,
    const aclTensor *expertIds,
    const aclTensorList *gmm1Weight,
    const aclTensorList *gmm1WeightScale,
    const aclTensorList *gmm2Weight,
    const aclTensorList *gmm2WeightScale,
    const aclTensor *expertScales,
    const aclTensor *shareGmm1WeightOptional,
    const aclTensor *shareGmm1WeightScaleOptional,
    const aclTensor *shareGmm2WeightOptional,
    const aclTensor *shareGmm2WeightScaleOptional,
    const aclTensor *expertSmoothScalesOptional,
    const aclTensor *shareSmoothScalesOptional,
    const aclTensor *xActiveMaskOptional,
    const aclTensorList *gmm1BiasOptional,
    const aclTensorList *gmm2BiasOptional,
    const aclTensor *shareGmm1BiasOptional,
    const aclTensor *shareGmm2BiasOptional,
    char *groupEp,
    int64_t epRankSize,
    int64_t epRankId,
    int64_t moeExpertNum,
    int64_t quantMode,
    int64_t globalBs,
    int64_t extInfo,
    int64_t shmemWorkspace,
    int64_t shmemWorkspaceSize,
    const aclTensor *output,
    const aclTensor *shareOutput,
    const aclTensor *expertTokenNums,
    uint64_t *workspaceSize,
    aclOpExecutor **executor)
{
    return aclnnFusedDeepMoeZbV2GetWorkspaceSize(x, expertIds, gmm1Weight, gmm1WeightScale,
        gmm2Weight, gmm2WeightScale, expertScales,
        shareGmm1WeightOptional, shareGmm1WeightScaleOptional,
        shareGmm2WeightOptional, shareGmm2WeightScaleOptional,
        expertSmoothScalesOptional, shareSmoothScalesOptional, xActiveMaskOptional,
        gmm1BiasOptional, gmm2BiasOptional,
        shareGmm1BiasOptional, shareGmm2BiasOptional,
        groupEp, epRankSize, epRankId, moeExpertNum, quantMode, globalBs,
        extInfo, shmemWorkspace, shmemWorkspaceSize, 0,
        output, shareOutput, expertTokenNums, workspaceSize, executor);
}

aclnnStatus aclnnFusedDeepMoeZbV2GetWorkspaceSize(
    const aclTensor *x, const aclTensor *expertIds, const aclTensorList *gmm1Weight,
    const aclTensorList *gmm1WeightScale, const aclTensorList *gmm2Weight, const aclTensorList *gmm2WeightScale,
    const aclTensor *expertScales,
    const aclTensor *shareGmm1WeightOptional, const aclTensor *shareGmm1WeightScaleOptional,
    const aclTensor *shareGmm2WeightOptional, const aclTensor *shareGmm2WeightScaleOptional,
    const aclTensor *expertSmoothScalesOptional, const aclTensor *shareSmoothScalesOptional,
    const aclTensor *xActiveMaskOptional, const aclTensorList *gmm1BiasOptional, const aclTensorList *gmm2BiasOptional,
    const aclTensor *shareGmm1BiasOptional, const aclTensor *shareGmm2BiasOptional, char *groupEp,
    int64_t epRankSize, int64_t epRankId, int64_t moeExpertNum, int64_t quantMode, int64_t globalBs,
    int64_t extInfo, int64_t shmemWorkspace, int64_t shmemWorkspaceSize, int64_t bufferMaxBs,
    const aclTensor *output, const aclTensor *shareOutput, const aclTensor *expertTokenNums,
    uint64_t *workspaceSize, aclOpExecutor **executor)
{
    return aclnnInnerFusedDeepMoeZbGetWorkspaceSize(x, expertIds, gmm1Weight, gmm1WeightScale,
        gmm2Weight, gmm2WeightScale, expertScales,
        shareGmm1WeightOptional, shareGmm1WeightScaleOptional,
        shareGmm2WeightOptional, shareGmm2WeightScaleOptional,
        expertSmoothScalesOptional, shareSmoothScalesOptional, xActiveMaskOptional,
        gmm1BiasOptional, gmm2BiasOptional,
        shareGmm1BiasOptional, shareGmm2BiasOptional,
        groupEp, epRankSize, epRankId, moeExpertNum, quantMode, globalBs,
        extInfo, shmemWorkspace, shmemWorkspaceSize, bufferMaxBs,
        output, shareOutput, expertTokenNums, workspaceSize, executor);
}

aclnnStatus aclnnFusedDeepMoeZb(
    void *workspace,
    uint64_t workspaceSize,
    aclOpExecutor *executor,
    aclrtStream stream)
{
    if (NnopbaseSetHcclServerType) {
        if (op::GetCurrentPlatformInfo().GetSocVersion() == op::SocVersion::ASCEND910B) {
            NnopbaseSetHcclServerType(executor, NNOPBASE_HCCL_SERVER_TYPE_AICPU);
        } else {
            NnopbaseSetHcclServerType(executor, NNOPBASE_HCCL_SERVER_TYPE_MTE);
        }
    }
    return aclnnInnerFusedDeepMoeZb(workspace, workspaceSize, executor, stream);
}

aclnnStatus aclnnFusedDeepMoeZbV2(
    void *workspace, uint64_t workspaceSize, aclOpExecutor *executor, aclrtStream stream)
{
    return aclnnFusedDeepMoeZb(workspace, workspaceSize, executor, stream);
}

#ifdef __cplusplus
}
#endif