/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 * Description: FusedDeepMoe operator definition file
 * Create: 2026-08-04
 * Note:
 * History: 2026-08-04 create FusedDeepMoe operator definition file
 */
#include "register/op_def_registry.h"

namespace ops {
namespace {
// 10 variants, matched column-wise by the framework. One binary is generated per
// column, so every list below must stay the same length and stay aligned.
//
//   col | x     | routed weight | shared weight | weight format
//   ----+-------+---------------+---------------+--------------
//    0  | BF16  | FP8 E4M3      | FP8 E4M3      | ND
//    1  | BF16  | FP8 E4M3      | FP8 E4M3      | FRACTAL_NZ
//    2  | FP16  | FP8 E4M3      | FP8 E4M3      | ND
//    3  | FP16  | FP8 E4M3      | FP8 E4M3      | FRACTAL_NZ
//    4  | BF16  | FP8 E5M2      | FP8 E5M2      | ND
//    5  | FP16  | FP8 E5M2      | FP8 E5M2      | ND
//    6  | BF16  | FP4 E2M1      | FP4 E2M1      | ND   <- W4A8, no shared expert
//    7  | FP16  | FP4 E2M1      | FP4 E2M1      | ND   <- W4A8, no shared expert
//    8  | BF16  | FP4 E2M1      | FP8 E4M3      | ND   <- mixed: routed W4A8 + shared W8A8
//    9  | FP16  | FP4 E2M1      | FP8 E4M3      | ND   <- mixed: routed W4A8 + shared W8A8
//
// Columns 6-7 keep the shared weight at FP4 so that "W4A8 without a shared expert"
// still has a column (share_gmm1_weight is a DYNAMIC input and is an empty list when
// absent). A shared expert whose weight is actually FP4 is rejected by the host
// (see CheckW4A8ShareExpertDtypes); mixed precision goes through columns 8-9.
#define FUSED_DEEP_MOE_ACT_DTYPES                                                                               \
    ge::DT_BF16, ge::DT_BF16, ge::DT_FLOAT16, ge::DT_FLOAT16, ge::DT_BF16,                                      \
        ge::DT_FLOAT16, ge::DT_BF16, ge::DT_FLOAT16, ge::DT_BF16, ge::DT_FLOAT16

// Routed-expert weights (gmm1_weight / gmm2_weight).
// In W4A8, ND descriptors carry Weight4BitnZ bytes (16 N by 32 K per fractal).
// The last dimension in the descriptor remains N / 2 for the FP4 x2 dtype.
#define FUSED_DEEP_MOE_GMM_WEIGHT_DTYPES                                                                        \
    ge::DT_FLOAT8_E4M3FN, ge::DT_FLOAT8_E4M3FN, ge::DT_FLOAT8_E4M3FN, ge::DT_FLOAT8_E4M3FN, ge::DT_FLOAT8_E5M2, \
        ge::DT_FLOAT8_E5M2, ge::DT_FLOAT4_E2M1, ge::DT_FLOAT4_E2M1, ge::DT_FLOAT4_E2M1, ge::DT_FLOAT4_E2M1

// Shared-expert weights (share_gmm1_weight / share_gmm2_weight). Deliberately a
// separate list from the routed one: columns 8-9 are where the two differ, which is
// what makes mixed precision expressible at the interface level at all.
#define FUSED_DEEP_MOE_SHARE_WEIGHT_DTYPES                                                                      \
    ge::DT_FLOAT8_E4M3FN, ge::DT_FLOAT8_E4M3FN, ge::DT_FLOAT8_E4M3FN, ge::DT_FLOAT8_E4M3FN, ge::DT_FLOAT8_E5M2, \
        ge::DT_FLOAT8_E5M2, ge::DT_FLOAT4_E2M1, ge::DT_FLOAT4_E2M1, ge::DT_FLOAT8_E4M3FN, ge::DT_FLOAT8_E4M3FN

#define FUSED_DEEP_MOE_GMM_WEIGHT_FORMATS                                                                       \
    ge::FORMAT_ND, ge::FORMAT_FRACTAL_NZ, ge::FORMAT_ND, ge::FORMAT_FRACTAL_NZ, ge::FORMAT_ND,                  \
        ge::FORMAT_ND, ge::FORMAT_ND, ge::FORMAT_ND, ge::FORMAT_ND, ge::FORMAT_ND
}  // namespace

class FusedDeepMoe : public OpDef {
public:
    explicit FusedDeepMoe(const char *name) : OpDef(name)
    {
        this->Input("x")
            .ParamType(REQUIRED)
            .DataType({FUSED_DEEP_MOE_ACT_DTYPES})
            .FormatList({ge::FORMAT_ND})
            .AutoContiguous();
        this->Input("expert_ids")
            .ParamType(REQUIRED)
            .DataTypeList({ge::DT_INT32})
            .FormatList({ge::FORMAT_ND})
            .AutoContiguous();
        this->Input("gmm1_weight")
            .ParamType(DYNAMIC)
            .DataType({FUSED_DEEP_MOE_GMM_WEIGHT_DTYPES})
            .Format({FUSED_DEEP_MOE_GMM_WEIGHT_FORMATS})
            .UnknownShapeFormat({FUSED_DEEP_MOE_GMM_WEIGHT_FORMATS})
            .AutoContiguous();
        this->Input("gmm1_weight_scale")
            .ParamType(DYNAMIC)
            .DataTypeList({ge::DT_FLOAT8_E8M0})
            .FormatList({ge::FORMAT_ND})
            .AutoContiguous();
        this->Input("gmm2_weight")
            .ParamType(DYNAMIC)
            .DataType({FUSED_DEEP_MOE_GMM_WEIGHT_DTYPES})
            .Format({FUSED_DEEP_MOE_GMM_WEIGHT_FORMATS})
            .UnknownShapeFormat({FUSED_DEEP_MOE_GMM_WEIGHT_FORMATS})
            .AutoContiguous();
        this->Input("gmm2_weight_scale")
            .ParamType(DYNAMIC)
            .DataTypeList({ge::DT_FLOAT8_E8M0})
            .FormatList({ge::FORMAT_ND})
            .AutoContiguous();
        this->Input("expert_scales")
            .ParamType(REQUIRED)
            .DataTypeList({ge::DT_FLOAT})
            .FormatList({ge::FORMAT_ND})
            .AutoContiguous();
        // DYNAMIC rather than OPTIONAL on purpose: the binary-generation step
        // de-duplicates kernels by the dtype/format of REQUIRED and DYNAMIC inputs
        // only, so an OPTIONAL share weight cannot distinguish columns 8-9 from
        // 6-7 and the mixed-precision kernel would never be emitted. DYNAMIC keeps
        // the "may be absent" semantics (an empty list, same as
        // gmm1_bias_optional) while still taking part in that de-duplication.
        // Callers still pass one tensor: pybind packs None into an empty list and
        // a single shared-expert weight into a one-element list.
        this->Input("share_gmm1_weight")
            .ParamType(DYNAMIC)
            .DataType({FUSED_DEEP_MOE_SHARE_WEIGHT_DTYPES})
            .Format({FUSED_DEEP_MOE_GMM_WEIGHT_FORMATS})
            .UnknownShapeFormat({FUSED_DEEP_MOE_GMM_WEIGHT_FORMATS})
            .AutoContiguous();
        this->Input("share_gmm1_weight_scale")
            .ParamType(OPTIONAL)
            .DataTypeList({ge::DT_FLOAT8_E8M0})
            .FormatList({ge::FORMAT_ND})
            .AutoContiguous();
        // DYNAMIC for the same reason as share_gmm1_weight above.
        this->Input("share_gmm2_weight")
            .ParamType(DYNAMIC)
            .DataType({FUSED_DEEP_MOE_SHARE_WEIGHT_DTYPES})
            .Format({FUSED_DEEP_MOE_GMM_WEIGHT_FORMATS})
            .UnknownShapeFormat({FUSED_DEEP_MOE_GMM_WEIGHT_FORMATS})
            .AutoContiguous();
        this->Input("share_gmm2_weight_scale")
            .ParamType(OPTIONAL)
            .DataTypeList({ge::DT_FLOAT8_E8M0})
            .FormatList({ge::FORMAT_ND})
            .AutoContiguous();
        this->Input("expert_smooth_scales")
            .ParamType(OPTIONAL)
            .DataTypeList({ge::DT_FLOAT})
            .FormatList({ge::FORMAT_ND})
            .AutoContiguous();
        this->Input("share_smooth_scales")
            .ParamType(OPTIONAL)
            .DataTypeList({ge::DT_FLOAT})
            .FormatList({ge::FORMAT_ND})
            .AutoContiguous();
        this->Input("x_active_mask")
            .ParamType(OPTIONAL)
            .DataTypeList({ge::DT_BOOL})
            .FormatList({ge::FORMAT_ND})
            .AutoContiguous();
        // Bias inputs: framework/pybind alignment only; arch35 kernel does not consume them.
        this->Input("gmm1_bias_optional")
            .ParamType(DYNAMIC)
            .DataTypeList({ge::DT_FLOAT})
            .FormatList({ge::FORMAT_ND})
            .AutoContiguous();
        this->Input("gmm2_bias_optional")
            .ParamType(DYNAMIC)
            .DataTypeList({ge::DT_FLOAT})
            .FormatList({ge::FORMAT_ND})
            .AutoContiguous();
        this->Input("share_gmm1_bias_optional")
            .ParamType(OPTIONAL)
            .DataTypeList({ge::DT_FLOAT})
            .FormatList({ge::FORMAT_ND})
            .AutoContiguous();
        this->Input("share_gmm2_bias_optional")
            .ParamType(OPTIONAL)
            .DataTypeList({ge::DT_FLOAT})
            .FormatList({ge::FORMAT_ND})
            .AutoContiguous();
        this->Output("output")
            .ParamType(REQUIRED)
            .DataType({FUSED_DEEP_MOE_ACT_DTYPES})
            .FormatList({ge::FORMAT_ND});
        this->Output("share_output")
            .ParamType(REQUIRED)
            .DataType({FUSED_DEEP_MOE_ACT_DTYPES})
            .FormatList({ge::FORMAT_ND});
        this->Output("expert_token_nums")
            .ParamType(REQUIRED)
            .DataTypeList({ge::DT_INT64})
            .FormatList({ge::FORMAT_ND});

        this->Attr("group_ep").String();
        this->Attr("ep_rank_size").Int();
        this->Attr("ep_rank_id").Int();
        this->Attr("moe_expert_num").Int();
        this->Attr("quant_mode").Int();
        this->Attr("global_bs").Int();

        OpAICoreConfig aicoreConfig;
        aicoreConfig.DynamicCompileStaticFlag(true)
            .DynamicFormatFlag(true)
            .DynamicRankSupportFlag(true)
            .DynamicShapeSupportFlag(true)
            .NeedCheckSupportFlag(false)
            .PrecisionReduceFlag(true)
            .ExtendCfgInfo("aclnnSupport.value", "support_aclnn")
            .ExtendCfgInfo("jitCompile.flag", "static_true")
            .ExtendCfgInfo("multiKernelSupportDynamicGraph.value", "multi_kernel");

        this->MC2().HcclGroup({"group_ep"});
        this->AICore().AddConfig("ascend950", aicoreConfig);
    }
};

OP_ADD(FusedDeepMoe);
}  // namespace ops
