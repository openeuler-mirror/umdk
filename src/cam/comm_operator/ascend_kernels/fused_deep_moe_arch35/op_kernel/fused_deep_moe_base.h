/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 * Description: Definition of communication group related structures
 * Create: 2026-08-04
 * Note:
 * History: 2026-08-04 Create a definition file for a distribution group related structure
 */
#ifndef FUSED_DEEP_MOE_BASE_H
#define FUSED_DEEP_MOE_BASE_H

#include "op_kernel/moe_distribute_base.h"

// WeightType is the routed-expert weight; SharedWeightType is the shared-expert one.
// They are separate so that mixed precision (routed W4A8 + shared W8A8) is
// representable: columns 8-9 of the op registration pair an FP4 routed weight with
// an FP8 shared weight. For every other column the two are identical.
#define TemplateMC2TypeClass                                                                      \
        typename ExpandXType, typename WeightType, typename SharedWeightType, bool WEIGHT_NZ, \
        typename ExpandIdxType, bool IsNeedReduceScatter, uint32_t EXEC_FLAG
#define TemplateMC2TypeFunc ExpandXType, WeightType, SharedWeightType, WEIGHT_NZ, ExpandIdxType, \
        IsNeedReduceScatter, EXEC_FLAG

#define TemplateDispatchTypeClass                                                                                  \
            typename XType, typename ExpandXOutType, bool StaticQuant, bool DynamicQuant, bool IsSmoothScaleExist, \
            bool IsNeedAllgater, uint32_t EXEC_FLAG
#define TemplateDispatchTypeFunc                                                  \
            XType, ExpandXOutType, StaticQuant, DynamicQuant, IsSmoothScaleExist, \
            IsNeedAllgater, EXEC_FLAG

constexpr int64_t SLEEP_CYCLE = 50;

__aicore__ inline void SPIN_WAIT_CYCLES()
{
    AscendC::Nop<SLEEP_CYCLE>();
}

#endif  // FUSED_DEEP_MOE_BASE_H
