/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 * Description: add fused deep moe interface header file.
 * Create: 2025-07-21
 * Note:
 * History: 2025-07-21 add fused deep moe interface header file.
 */

#ifndef FUSED_DEEP_MOE_ZB
#define FUSED_DEEP_MOE_ZB

#include "aclnn/acl_meta.h"

#ifdef __cplusplus
extern "C" {
#endif

__attribute__((visibility("default"))) aclnnStatus aclnnFusedDeepMoeZbGetWorkspaceSize(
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
    aclOpExecutor **executor);

__attribute__((visibility("default"))) aclnnStatus aclnnFusedDeepMoeZb(
    void *workspace,
    uint64_t workspaceSize,
    aclOpExecutor *executor,
    aclrtStream stream);

// bufferMaxBs is the per-rank capacity and must be constant across all uses of a workspace.
__attribute__((visibility("default"))) aclnnStatus aclnnFusedDeepMoeZbV2GetWorkspaceSize(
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
    uint64_t *workspaceSize, aclOpExecutor **executor);

__attribute__((visibility("default"))) aclnnStatus aclnnFusedDeepMoeZbV2(
    void *workspace, uint64_t workspaceSize, aclOpExecutor *executor, aclrtStream stream);

#ifdef __cplusplus
}
#endif

#endif