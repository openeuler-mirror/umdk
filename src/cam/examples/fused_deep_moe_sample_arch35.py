#
# SPDX-License-Identifier: MIT
# Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
# Description: Example/test for fused_deep_moe_arch35 (Ascend950 MX).
# Migrated from a5_umdk a5-init:test_mx_fp_fused_deep_moe.py.
# Create: 2026-08-04
# Note:
# History: 2026-08-04 create example file
#          2026-07-31 adapt for umdk fused_deep_moe_arch35 + bias-arg alignment
#          2026-11-28 W4A8: routed fp4, shared fp8
#

import gc
import os
import sys
from pathlib import Path

import numpy as np
import torch
import torch.distributed as dist
import torch.multiprocessing as mp
import torch_npu
import torchair
import time
import random
import datetime

import umdk_cam_op_lib

torch.manual_seed(42)
torch_npu.npu.config.allow_internal_format = True
LOG_NAME = "fused_deep_moe_sample_arch35_logs"
BASE_KWARGS = {
    "batch_size": 4,
    "token_hidden_size": 7168,
    "moe_intermediate_size": 2048,
    "ep_world_size": 2,
    "moe_expert_num": 16,
    "top_k": 8,
    "test_bfloat16": True,
    "enable_dynamic_bs": False,
    "test_graph": False,
    "with_mc2_mask": False,
    "dynamic_eplb": False,
    "with_share": False,
    "with_smooth": False,
    "enable_nz": False,
    "share_expert_intermediate_size": 2048,
    # These 5 hyperparameters are also passed to child processes via mp.spawn args;
    # otherwise re-import in the child resets them to the debug/once/... defaults below.
    # Changes to globals in the parent __main__ are not visible to children.
    "debug": False,
    "once": False,
    "balance": False,
    "weight_dtype": "fp8_e4m3",   # Options: fp8_e4m3 / fp8_e5m2 / fp4_e2m1
    "act_dtype": "fp8_e4m3",      # Options: fp8_e4m3 / fp8_e5m2 / fp4_e2m1
    "unique_weight_addresses": False,
}

# dtype string -> (quantize dtype, origin dtype for view)
# For fp4, origin uses torch.float4_e2m1fn_x2 (not torch_npu.)
DTYPE_MAP = {
    "fp8_e4m3": (torch.float8_e4m3fn, torch.float8_e4m3fn),
    "fp8_e5m2": (torch.float8_e5m2, torch.float8_e5m2),
    "fp4_e2m1": (torch_npu.float4_e2m1fn_x2, torch.float4_e2m1fn_x2),
}

# Module-level defaults; initialized on child import, overridden by args at start of run_once
debug = False
once = False
balance = False

weight_dtype = torch.float8_e4m3fn
act_dtype = torch.float8_e4m3fn
share_weight_dtype = torch.float8_e4m3fn

torch_origin_weight_dtype = weight_dtype
torch_origin_act_dtype = act_dtype
torch_origin_share_weight_dtype = share_weight_dtype

# 0: weight dtype is the mmad dtype. 1: routed weights stay fp4 and are cast to
# fp8 e4m3 in L1; activations and the shared expert are fp8 e4m3.
quant_mode = 0

round_mode_kwargs = {}

def transpose_packed_fp4(weight):
    """Convert packed [..., A, B/2] FP4 bytes to packed [..., B, A/2] on CPU."""
    packed = weight.detach()
    if packed.dtype != torch.uint8:
        packed = packed.view(torch.uint8)
    packed = packed.cpu()
    low = packed & 0x0F
    high = (packed >> 4) & 0x0F
    unpacked = torch.stack((low, high), dim=-1).reshape(
        *packed.shape[:-2], packed.shape[-2], packed.shape[-1] * 2)
    transposed = unpacked.transpose(-2, -1).contiguous()
    return (transposed[..., 0::2] | (transposed[..., 1::2] << 4)).contiguous()

def fp4_weight_for_fused(weight):
    """Store Weight4BitnZ bytes behind the fused op's FP4 ND shape [..., K, N/2]."""
    packed = transpose_packed_fp4(weight)
    n, packed_k = packed.shape[-2:]
    fractal_n, fractal_k_bytes = 16, 16  # 16 output columns by 32 FP4 K elements
    if n % fractal_n or packed_k % fractal_k_bytes:
        raise ValueError("Weight4BitnZ requires N aligned to 16 and K aligned to 32")
    tiled = packed.reshape(*packed.shape[:-2], n // fractal_n, fractal_n,
                           packed_k // fractal_k_bytes, fractal_k_bytes)
    # GM order: K tile, N tile, N within tile, packed K within tile.
    nz_bytes = tiled.movedim(-2, -4).reshape(weight.shape)
    return nz_bytes.to(weight.device).view(weight.dtype)

def cast_fp4_nd_to_nz(weight):
    """ND fp4 bytes -> FRACTAL_NZ. Shape is unchanged; only the byte order changes."""
    torch_npu.npu.config.allow_internal_format = True
    packed = weight.detach()
    if packed.dtype != torch.uint8:
        packed = packed.view(torch.uint8)
    return torch_npu.npu_format_cast(
        packed.contiguous(), torch_npu.Format.FRACTAL_NZ,
        customize_dtype=torch.float8_e4m3fn,
        input_dtype=torch_npu.float4_e2m1fn_x2)

def fp4_weight_for_grouped_matmul(weight):
    """ND [E, K, N/2] packed on N -> NZ [E, K/2, N] packed on K.

    Grouped matmul only accepts fp8-activation x fp4-weight on the NZ kernel,
    and its N axis is the last dimension. The fused op cannot take this tensor:
    its fp4 columns are FLOAT4 + ND only.
    """
    packed = transpose_packed_fp4(weight).to(weight.device)
    packed = cast_fp4_nd_to_nz(packed)
    return packed.transpose(-1, -2)

def fp4_scale_for_grouped_matmul(scale):
    """Match the transpose of the FP4 NZ weight with an output-major scale view."""
    packed = scale.view(torch.uint8).transpose(-3, -2).contiguous()
    return packed.view(scale.dtype).transpose(-3, -2)

def redirect_output(log_file_path):
    log_path = Path(LOG_NAME) / log_file_path
    log_path.parent.mkdir(parents=True, exist_ok=True)
    f = open(LOG_NAME + "/" + log_file_path, "w")
    os.dup2(f.fileno(), sys.stdout.fileno())
    os.dup2(f.fileno(), sys.stderr.fileno())
    return f

def output_to_file(rank_id):
    return rank_id > 0

def convert_tensor_into_parameter(tensor, trans_nz=False):
    if tensor is None:
        return None
    if trans_nz:
        tensor = torch_npu.npu_format_cast(tensor, torch_npu.Format.FRACTAL_NZ)
    return torch.nn.Parameter(tensor, requires_grad=False)

def gather_tokens_detail(tensors, counts):
    count = torch.stack(counts)
    m, n = count.shape
    total_token_num = count[:, -1].sum()
    token_len = tensors[0].shape[1:]
    dtype = tensors[0].dtype
    device = tensors[0].device
    result = torch.empty(total_token_num, *token_len, dtype = dtype, device = device)
    cur_start = 0
    for j in range(n):
        for i in range(m):
            sub_start = 0 if j == 0 else count[i][j-1]
            cur_token_num = count[i][j] - sub_start
            result[cur_start:cur_start+cur_token_num] = tensors[i][sub_start:count[i][j]]
            cur_start += cur_token_num
            cur_token_num = count[i][j]
    return result.contiguous()

class DecodeMoeOps(torch.nn.Module):

    def __init__(self,
                 ep_hcomm_info,
                 meta_info,
                 weight_datas,
                 share_weight_datas):
        super().__init__()
        self.ep_hcomm_info = ep_hcomm_info
        batch_size, ep_world_size, moe_expert_num, global_rank_id, dynamic_eplb, enable_nz = meta_info
        self.ep_world_size = ep_world_size
        self.moe_expert_num = moe_expert_num
        self.global_rank_id = global_rank_id
        self.dynamic_eplb = dynamic_eplb
        self.enable_nz = enable_nz
        self.global_batch_size = batch_size * ep_world_size
        self.with_share = None
        self.with_smooth = None
        self._checkout_datas(weight_datas, share_weight_datas)

    def _checkout_datas(self, weight_datas, share_weight_datas):
        gmm1_weight, gmm1_weight_scale, gmm2_weight, gmm2_weight_scale, smooth_scales = weight_datas
        share_mm1_weight, share_mm1_weight_scale, share_mm2_weight, share_mm2_weight_scale, share_smooth_scales = share_weight_datas
        if share_mm1_weight is not None:
            assert share_mm1_weight_scale is not None, "share expert need share_mm1_weight_scale"
            assert share_mm2_weight is not None, "share expert need share_mm2_weight"
            assert share_mm2_weight_scale is not None, "share expert need share_mm2_weight_scale"
            if smooth_scales is not None:
                assert share_smooth_scales is not None, "share expert need share_smooth_scales"
                self.with_smooth = True
            else:
                self.with_smooth = False
            self.with_share = True
        else:
            self.with_share = False

    def _process_share_weights_after_loading(self, share_weight_datas):
        share_gmm1_weight, share_gmm1_weight_scale, share_gmm2_weight, share_gmm2_weight_scale, share_smooth_scales = share_weight_datas
        self.share_gmm1_weight = convert_tensor_into_parameter(share_gmm1_weight, trans_nz=self.enable_nz)
        self.share_gmm1_weight_scale = convert_tensor_into_parameter(share_gmm1_weight_scale)
        self.share_gmm2_weight = convert_tensor_into_parameter(share_gmm2_weight, trans_nz=self.enable_nz)
        self.share_gmm2_weight_scale = convert_tensor_into_parameter(share_gmm2_weight_scale)
        self.share_smooth_scales = convert_tensor_into_parameter(share_smooth_scales)

    def _process_weights_after_loading(self, weight_datas):
        gmm1_weight, gmm1_weight_scale, gmm2_weight, gmm2_weight_scale, smooth_scales = weight_datas
        self.gmm1_weight = convert_tensor_into_parameter(gmm1_weight, trans_nz=self.enable_nz)
        self.gmm1_weight_scale = convert_tensor_into_parameter(gmm1_weight_scale)
        self.gmm2_weight = convert_tensor_into_parameter(gmm2_weight, trans_nz=self.enable_nz)
        self.gmm2_weight_scale = convert_tensor_into_parameter(gmm2_weight_scale)
        self.smooth_scales = convert_tensor_into_parameter(smooth_scales)

    def _apply_ops(self, x, expert_ids, expert_scales, x_active_mask):
        raise NotImplementedError("To be implemented in subclass")

    def forward(self, x, expert_ids, expert_scales, x_active_mask):
        return self._apply_ops(x, expert_ids, expert_scales, x_active_mask)


class SmallOps(DecodeMoeOps):

    def __init__(self,
                 ep_hcomm_info,
                 meta_info,
                 weight_datas,
                 share_weight_datas):
        super().__init__(ep_hcomm_info, meta_info, weight_datas, share_weight_datas)
        self.shared_expert_rank_num = 0
        self.tp_hcomm_info = ""
        if self.enable_nz:
            print("[WARN] small ops is not adapted to NZ format! Using ND weight!")
        self.enable_nz = False
        self._process_share_weights_after_loading(share_weight_datas)
        self._process_weights_after_loading(weight_datas)
        if quant_mode == 1:
            # Prepare the transposed NZ weights and their scales outside timing.
            # Keep Parameter: nn.Module rejects a raw ByteTensor on this name.
            self.gmm1_weight = torch.nn.Parameter(
                fp4_weight_for_grouped_matmul(self.gmm1_weight), requires_grad=False)
            self.gmm2_weight = torch.nn.Parameter(
                fp4_weight_for_grouped_matmul(self.gmm2_weight), requires_grad=False)
            self.gmm1_weight_scale = torch.nn.Parameter(
                fp4_scale_for_grouped_matmul(self.gmm1_weight_scale), requires_grad=False)
            self.gmm2_weight_scale = torch.nn.Parameter(
                fp4_scale_for_grouped_matmul(self.gmm2_weight_scale), requires_grad=False)

    def share_compute(self, x):
        output_dtype = x.dtype
        x1, x1_scale = torch_npu.npu_dynamic_mx_quant(x, dst_type=act_dtype, **round_mode_kwargs)
        x1 = x1.view(torch_origin_act_dtype)
        x1_scale = x1_scale.view(torch.float8_e8m0fnu)
        y1_fp = torch_npu.npu_quant_matmul(x1, self.share_gmm1_weight, self.share_gmm1_weight_scale, pertoken_scale=x1_scale, output_dtype=output_dtype)
        swiglu_out = torch_npu.npu_swiglu(y1_fp)
        x2, x2_scale = torch_npu.npu_dynamic_mx_quant(swiglu_out, dst_type=act_dtype, **round_mode_kwargs)
        x2 = x2.view(torch_origin_act_dtype)
        x2_scale = x2_scale.view(torch.float8_e8m0fnu)
        y2_fp = torch_npu.npu_quant_matmul(x2, self.share_gmm2_weight, self.share_gmm2_weight_scale, pertoken_scale=x2_scale, output_dtype=output_dtype)
        if debug and (self.global_rank_id == 0 or True):
            # tmp tensor
            torch.save(x1.cpu(), f"rank_{self.global_rank_id}_small_share_x1.pt")
            torch.save(x1_scale.view(torch.uint8).cpu(), f"rank_{self.global_rank_id}_small_share_x1_scale.pt")
            torch.save(y1_fp.cpu(), f"rank_{self.global_rank_id}_small_share_y1_fp.pt")
            torch.save(swiglu_out.cpu(), f"rank_{self.global_rank_id}_small_share_swiglu_out.pt")
            torch.save(x2.cpu(), f"rank_{self.global_rank_id}_small_share_x2.pt")
            torch.save(x2_scale.view(torch.uint8).cpu(), f"rank_{self.global_rank_id}_small_share_x2_scale.pt")
            # out tensor
            torch.save(y2_fp.cpu(), f"rank_{self.global_rank_id}_small_share_share_output.pt")
        return y2_fp

    def _grouped_matmul(self, x, weight, weight_scale, per_token_scale, group_list, output_dtype):
        # W4A8 follows DeepSeek V4.1 W4A8MxFp4MoEGMMMethod: MXFP8 activation,
        # MXFP4 weight, e8m0 scales. W8A8 keeps the plain MX scale= path.
        if quant_mode == 1:
            return torch_npu.npu_grouped_matmul(
                x=[x],
                weight=[weight],
                antiquant_scale=[weight_scale],
                per_token_scale=[per_token_scale],
                split_item=2,
                group_list_type=1,
                group_type=0,
                group_list=group_list,
                weight_dtype=torch_npu.float4_e2m1fn_x2,
                per_token_scale_dtype=torch.float8_e8m0fnu,
                output_dtype=output_dtype,
            )[0]
        return torch_npu.npu_grouped_matmul(
            x=[x],
            weight=[weight],
            scale=[weight_scale],
            per_token_scale=[per_token_scale],
            split_item=2,
            group_list_type=1,
            group_type=0,
            group_list=group_list,
            output_dtype=output_dtype,
        )[0]
    
    def _run_bs_leq_512_once(self, x, expert_ids, expert_scales, x_active_mask):
        outputs = torch_npu.npu_moe_distribute_dispatch_v2(
            x=x,
            expert_ids=expert_ids,
            expert_scales=expert_scales,
            scales=self.smooth_scales,
            x_active_mask=x_active_mask,
            group_ep=self.ep_hcomm_info,
            ep_world_size=self.ep_world_size,
            ep_rank_id=self.global_rank_id,
            moe_expert_num=self.moe_expert_num,
            group_tp=self.tp_hcomm_info,
            tp_world_size=1,
            tp_rank_id=0,
            expert_shard_type=0,
            shared_expert_num=1,
            shared_expert_rank_num=self.shared_expert_rank_num,
            quant_mode=4,
            global_bs=min(self.global_batch_size, 512 * self.ep_world_size),
            expert_token_nums_type=1,  # 0: prefix sum, 1: per-expert counts
            y_dtype=act_dtype,
        )
        expand_x, dynamic_scales, assist_info_for_combine, expert_token_nums, ep_send_counts, tp_send_counts, expand_scales = outputs
        output_dtype = x.dtype
        dynamic_scales = dynamic_scales.view(*(dynamic_scales.shape[:-1]), -1, 2).view(torch.float8_e8m0fnu)

        y1_fp = self._grouped_matmul(
            expand_x, self.gmm1_weight, self.gmm1_weight_scale, dynamic_scales,
            expert_token_nums, output_dtype)
        swiglu_out = torch_npu.npu_swiglu(y1_fp)
        x2, x2_scale = torch_npu.npu_dynamic_mx_quant(swiglu_out, dst_type=act_dtype, **round_mode_kwargs)
        x2 = x2.view(torch_origin_act_dtype)
        x2_scale = x2_scale.view(torch.float8_e8m0fnu)
        y2_fp = self._grouped_matmul(
            x2, self.gmm2_weight, self.gmm2_weight_scale, x2_scale,
            expert_token_nums, output_dtype)
        combine_output = torch_npu.npu_moe_distribute_combine_v2(
            expand_x=y2_fp,
            expert_ids=expert_ids,
            assist_info_for_combine=assist_info_for_combine,
            ep_send_counts=ep_send_counts,
            expert_scales=expert_scales,
            x_active_mask=x_active_mask,
            group_ep=self.ep_hcomm_info,
            ep_world_size=self.ep_world_size,
            ep_rank_id=self.global_rank_id,
            moe_expert_num=self.moe_expert_num,
            tp_send_counts=tp_send_counts,
            expand_scales=expand_scales,
            group_tp=self.tp_hcomm_info,
            tp_world_size=1,
            tp_rank_id=0,
            expert_shard_type=0,
            shared_expert_num=1,
            shared_expert_rank_num=self.shared_expert_rank_num,
            global_bs=min(self.global_batch_size, 512 * self.ep_world_size))
        return (combine_output, expert_token_nums), (expand_x, dynamic_scales, y1_fp, swiglu_out, x2, x2_scale, y2_fp, ep_send_counts)

    def _split_small_ops(self, x, expert_ids, expert_scales, x_active_mask):
        max_bs = 512
        bs = x.shape[0]
        iter_times = bs // max_bs
        remain_bs = bs % max_bs
        combine_output_list = []
        expert_token_nums_list = []
        expand_x_list = []
        dynamic_scales_list = []
        y1_fp_list = []
        swiglu_out_list = []
        x2_list = []
        x2_scale_list = []
        y2_fp_list = []
        ep_send_counts_list = []
        for iter in range(iter_times):
            start = iter * max_bs
            end = (iter + 1) * max_bs
            x_iter = x[start:end]
            expert_ids_iter = expert_ids[start:end]
            expert_scales_iter = expert_scales[start:end]
            x_active_mask_iter = None if x_active_mask is None else x_active_mask[start:end]
            output_tensors, temp_tensors  = self._run_bs_leq_512_once(x_iter, expert_ids_iter, expert_scales_iter, x_active_mask_iter)
            combine_output, expert_token_nums = output_tensors
            if debug:
                expand_x, dynamic_scales, y1_fp, swiglu_out, x2, x2_scale, y2_fp, ep_send_counts = temp_tensors
                valid_token_num = expert_token_nums.sum().item()
                expand_x, dynamic_scales, y1_fp, swiglu_out, x2, x2_scale, y2_fp = expand_x[:valid_token_num], dynamic_scales[:valid_token_num], y1_fp[:valid_token_num], swiglu_out[:valid_token_num], x2[:valid_token_num], x2_scale[:valid_token_num], y2_fp[:valid_token_num]
                expand_x_list.append(expand_x)
                dynamic_scales_list.append(dynamic_scales)
                y1_fp_list.append(y1_fp)
                swiglu_out_list.append(swiglu_out)
                x2_list.append(x2)
                x2_scale_list.append(x2_scale)
                y2_fp_list.append(y2_fp)
                ep_send_counts_list.append(ep_send_counts)
            combine_output_list.append(combine_output)
            expert_token_nums_list.append(expert_token_nums)
        if remain_bs > 0:
            start = iter_times * max_bs
            end = bs
            x_iter = x[start:end]
            expert_ids_iter = expert_ids[start:end]
            expert_scales_iter = expert_scales[start:end]
            x_active_mask_iter = None if x_active_mask is None else x_active_mask[start:end]
            output_tensors, temp_tensors = self._run_bs_leq_512_once(x_iter, expert_ids_iter, expert_scales_iter, x_active_mask_iter)
            combine_output, expert_token_nums = output_tensors
            if debug:
                expand_x, dynamic_scales, y1_fp, swiglu_out, x2, x2_scale, y2_fp, ep_send_counts = temp_tensors
                valid_token_num = expert_token_nums.sum().item()
                expand_x, dynamic_scales, y1_fp, swiglu_out, x2, x2_scale, y2_fp = expand_x[:valid_token_num], dynamic_scales[:valid_token_num], y1_fp[:valid_token_num], swiglu_out[:valid_token_num], x2[:valid_token_num], x2_scale[:valid_token_num], y2_fp[:valid_token_num]
                expand_x_list.append(expand_x)
                dynamic_scales_list.append(dynamic_scales)
                y1_fp_list.append(y1_fp)
                swiglu_out_list.append(swiglu_out)
                x2_list.append(x2)
                x2_scale_list.append(x2_scale)
                y2_fp_list.append(y2_fp)
                ep_send_counts_list.append(ep_send_counts)
            combine_output_list.append(combine_output)
            expert_token_nums_list.append(expert_token_nums)
        
        combine_output = torch.cat(combine_output_list, dim=0)
        expert_token_nums = torch.stack(expert_token_nums_list, dim=0).sum(dim=0)

        if debug and (self.global_rank_id == 0 or True):
            expand_x = gather_tokens_detail(expand_x_list, ep_send_counts_list)
            dynamic_scales = gather_tokens_detail(dynamic_scales_list, ep_send_counts_list)
            y1_fp = gather_tokens_detail(y1_fp_list, ep_send_counts_list)
            swiglu_out = gather_tokens_detail(swiglu_out_list, ep_send_counts_list)
            x2 = gather_tokens_detail(x2_list, ep_send_counts_list)
            x2_scale = gather_tokens_detail(x2_scale_list, ep_send_counts_list)
            y2_fp = gather_tokens_detail(y2_fp_list, ep_send_counts_list)
            ep_send_counts = torch.stack(ep_send_counts_list, dim=0).sum(dim=0)
            # tmp tensor
            torch.save(expand_x.cpu(), f"rank_{self.global_rank_id}_small_x1.pt")
            torch.save(dynamic_scales.view(torch.uint8).cpu(), f"rank_{self.global_rank_id}_small_x1_scale.pt")
            torch.save(y1_fp.cpu(), f"rank_{self.global_rank_id}_small_y1_fp.pt")
            torch.save(swiglu_out.cpu(), f"rank_{self.global_rank_id}_small_swiglu_out.pt")
            torch.save(x2.cpu(), f"rank_{self.global_rank_id}_small_x2.pt")
            torch.save(x2_scale.view(torch.uint8).cpu(), f"rank_{self.global_rank_id}_small_x2_scale.pt")
            torch.save(y2_fp.cpu(), f"rank_{self.global_rank_id}_small_y2_fp.pt")
            torch.save(ep_send_counts.cpu(), f"rank_{self.global_rank_id}_small_ep_send_counts.pt")
            # out tensor
            torch.save(combine_output.cpu(), f"rank_{self.global_rank_id}_small_moe_output.pt")
            torch.save(expert_token_nums.cpu(), f"rank_{self.global_rank_id}_small_group_list.pt")

        return (combine_output, expert_token_nums)

    def _apply_ops(self, x, expert_ids, expert_scales, x_active_mask):
        if self.with_share:
            share_output = self.share_compute(x)
        else:
            share_output = None
        if x.shape[0] > 512:
            combine_output, expert_token_nums = self._split_small_ops(x, expert_ids, expert_scales, x_active_mask)
            return (combine_output, share_output, expert_token_nums)

        outputs = torch_npu.npu_moe_distribute_dispatch_v2(
            x=x,
            expert_ids=expert_ids,
            expert_scales=expert_scales,
            scales=self.smooth_scales,
            x_active_mask=x_active_mask,
            group_ep=self.ep_hcomm_info,
            ep_world_size=self.ep_world_size,
            ep_rank_id=self.global_rank_id,
            moe_expert_num=self.moe_expert_num,
            group_tp=self.tp_hcomm_info,
            tp_world_size=1,
            tp_rank_id=0,
            expert_shard_type=0,
            shared_expert_num=1,
            shared_expert_rank_num=self.shared_expert_rank_num,
            quant_mode=4,
            global_bs=self.global_batch_size,
            expert_token_nums_type=1,  # 0: prefix sum, 1: per-expert counts
            y_dtype=act_dtype,
        )
        expand_x, dynamic_scales, assist_info_for_combine, expert_token_nums, ep_send_counts, tp_send_counts, expand_scales = outputs
        output_dtype = x.dtype
        dynamic_scales = dynamic_scales.view(*(dynamic_scales.shape[:-1]), -1, 2).view(torch.float8_e8m0fnu)

        y1_fp = self._grouped_matmul(
            expand_x, self.gmm1_weight, self.gmm1_weight_scale, dynamic_scales,
            expert_token_nums, output_dtype)
        swiglu_out = torch_npu.npu_swiglu(y1_fp)
        x2, x2_scale = torch_npu.npu_dynamic_mx_quant(swiglu_out, dst_type=act_dtype, **round_mode_kwargs)
        x2 = x2.view(torch_origin_act_dtype)
        x2_scale = x2_scale.view(torch.float8_e8m0fnu)
        y2_fp = self._grouped_matmul(
            x2, self.gmm2_weight, self.gmm2_weight_scale, x2_scale,
            expert_token_nums, output_dtype)
        combine_output = torch_npu.npu_moe_distribute_combine_v2(
            expand_x=y2_fp,
            expert_ids=expert_ids,
            assist_info_for_combine=assist_info_for_combine,
            ep_send_counts=ep_send_counts,
            expert_scales=expert_scales,
            x_active_mask=x_active_mask,
            group_ep=self.ep_hcomm_info,
            ep_world_size=self.ep_world_size,
            ep_rank_id=self.global_rank_id,
            moe_expert_num=self.moe_expert_num,
            tp_send_counts=tp_send_counts,
            expand_scales=expand_scales,
            group_tp=self.tp_hcomm_info,
            tp_world_size=1,
            tp_rank_id=0,
            expert_shard_type=0,
            shared_expert_num=1,
            shared_expert_rank_num=self.shared_expert_rank_num,
            global_bs=self.global_batch_size)
        if debug and (self.global_rank_id == 0 or True):
            # tmp tensor
            torch.save(expand_x.cpu(), f"rank_{self.global_rank_id}_small_x1.pt")
            torch.save(dynamic_scales.view(torch.uint8).cpu(), f"rank_{self.global_rank_id}_small_x1_scale.pt")
            torch.save(y1_fp.cpu(), f"rank_{self.global_rank_id}_small_y1_fp.pt")
            torch.save(swiglu_out.cpu(), f"rank_{self.global_rank_id}_small_swiglu_out.pt")
            torch.save(x2.cpu(), f"rank_{self.global_rank_id}_small_x2.pt")
            torch.save(x2_scale.view(torch.uint8).cpu(), f"rank_{self.global_rank_id}_small_x2_scale.pt")
            torch.save(y2_fp.cpu(), f"rank_{self.global_rank_id}_small_y2_fp.pt")
            torch.save(ep_send_counts.cpu(), f"rank_{self.global_rank_id}_small_ep_send_counts.pt")
            # out tensor
            torch.save(combine_output.cpu(), f"rank_{self.global_rank_id}_small_moe_output.pt")
            torch.save(expert_token_nums.cpu(), f"rank_{self.global_rank_id}_small_group_list.pt")
        return (combine_output, share_output, expert_token_nums)


class FusionOp(DecodeMoeOps):

    def __init__(self,
                 ep_hcomm_info,
                 meta_info,
                 weight_datas,
                 share_weight_datas):
        super().__init__(ep_hcomm_info, meta_info, weight_datas, share_weight_datas)
        self._process_share_weights_after_loading(share_weight_datas)
        self._process_weights_after_loading(weight_datas)

    def _apply_ops(self, x, expert_ids, expert_scales, x_active_mask):
        # bias: framework/pybind alignment only for arch35 (unused by kernel)
        output, share_output, expert_token_nums = torch.ops.umdk_cam_op_lib.fused_deep_moe(
            x=x,
            expert_ids=expert_ids,
            gmm1_weight=self.gmm1_weight,
            gmm1_weight_scale=self.gmm1_weight_scale,
            gmm2_weight=self.gmm2_weight,
            gmm2_weight_scale=self.gmm2_weight_scale,
            expert_scales=expert_scales,
            share_gmm1_weight=None if self.share_gmm1_weight is None else self.share_gmm1_weight,
            share_gmm1_weight_scale=None if self.share_gmm1_weight is None else self.share_gmm1_weight_scale,
            share_gmm2_weight=None if self.share_gmm1_weight is None else self.share_gmm2_weight,
            share_gmm2_weight_scale=None if self.share_gmm1_weight is None else self.share_gmm2_weight_scale,
            expert_smooth_scales=self.smooth_scales,
            share_smooth_scales=self.share_smooth_scales_fp32,
            x_active_mask=x_active_mask,
            gmm1_bias=[expert_scales], # DYNAMIC INPUT must not be empty
            gmm2_bias=[expert_scales], # DYNAMIC INPUT must not be empty 
            share_gmm1_bias=None,
            share_gmm2_bias=None,
            group_ep=self.ep_hcomm_info,
            ep_rank_size=self.ep_world_size,
            ep_rank_id=self.global_rank_id,
            moe_expert_num=self.moe_expert_num,
            quant_mode=quant_mode,
            global_bs=self.global_batch_size)
        if debug and (self.global_rank_id == 0 or True):
            torch.save(self.share_smooth_scales_fp32.cpu().view(torch.int8), f"rank_{self.global_rank_id}_fused_dfx_tensor.pt")
            torch.save(output.cpu(), f"rank_{self.global_rank_id}_fused_moe_output.pt")
            torch.save(expert_token_nums.cpu(), f"rank_{self.global_rank_id}_fused_group_list.pt")
        return (output, share_output, expert_token_nums)

    def _process_share_weights_after_loading(self, share_weight_datas):
        super()._process_share_weights_after_loading(share_weight_datas)
        _, _, _, _, share_smooth_scales = share_weight_datas
        if self.with_share and self.with_smooth:
            self.share_smooth_scales_fp32 = convert_tensor_into_parameter(share_smooth_scales.float())
        else:
            self.share_smooth_scales_fp32 = None
        self.share_smooth_scales_fp32 = convert_tensor_into_parameter(torch.zeros(256 * 1024 * 1024).npu()) # for debug

    def _process_weights_after_loading(self, weight_datas):
        gmm1_weight, gmm1_weight_scale, gmm2_weight, gmm2_weight_scale, smooth_scales = weight_datas
        if quant_mode == 1:
            gmm1_weight = fp4_weight_for_fused(gmm1_weight)
            gmm2_weight = fp4_weight_for_fused(gmm2_weight)
        gmm1_weight = convert_tensor_into_parameter(gmm1_weight, trans_nz=self.enable_nz)
        gmm1_weight_scale = convert_tensor_into_parameter(gmm1_weight_scale)
        gmm2_weight = convert_tensor_into_parameter(gmm2_weight, trans_nz=self.enable_nz)
        gmm2_weight_scale = convert_tensor_into_parameter(gmm2_weight_scale)
        if self.dynamic_eplb:
            self.gmm1_weight = [
                weight.clone() for weight in gmm1_weight.unbind(dim=0)
            ]
            self.gmm1_weight_scale = [
                weight.clone() for weight in gmm1_weight_scale.unbind(dim=0)
            ]
            self.gmm2_weight = [
                weight.clone() for weight in gmm2_weight.unbind(dim=0)
            ]
            self.gmm2_weight_scale = [
                weight.clone() for weight in gmm2_weight_scale.unbind(dim=0)
            ]
        else:
            self.gmm1_weight = [gmm1_weight]
            self.gmm1_weight_scale = [gmm1_weight_scale]
            self.gmm2_weight = [gmm2_weight]
            self.gmm2_weight_scale = [gmm2_weight_scale]
        self.smooth_scales = convert_tensor_into_parameter(smooth_scales)

def generate_datas(batch_size,
                   token_hidden_size,
                   moe_intermediate_size,
                   ep_world_size,
                   moe_expert_num,
                   global_rank_id,
                   top_k=8,
                   test_bfloat16=True,
                   enable_dynamic_bs=False,
                   with_mc2_mask=False,
                   with_share=False,
                   with_smooth=False,
                   share_expert_intermediate_size=None):
    moe_expert_num_per_rank = moe_expert_num // ep_world_size
    actual_bs = int(
        torch.randint(2 if with_mc2_mask else 1, batch_size, [1]).item(
        ) if enable_dynamic_bs else batch_size)
    local_expert_num = moe_expert_num_per_rank
    gmm1_input_dim = token_hidden_size
    gmm1_output_dim = moe_intermediate_size * 2
    gmm2_input_dim = moe_intermediate_size
    gmm2_output_dim = token_hidden_size
    x = torch.rand([actual_bs, token_hidden_size]) * 10 - 5

    # random expert_ids
    score = torch.rand(actual_bs, moe_expert_num)
    expert_ids = torch.topk(score, k=top_k)[1].to(torch.int32)

    # Absolute uniform expert_ids
    if balance:
        expert_ids = torch.arange(
            global_rank_id * batch_size * top_k,
            global_rank_id * batch_size * top_k + actual_bs * top_k).to(
                torch.int32).view(actual_bs, top_k)
        expert_ids = expert_ids % moe_expert_num
    gmm1_weight_bf16 = torch.rand([local_expert_num, gmm1_input_dim, gmm1_output_dim]).bfloat16().npu() * 2 - 1
    gmm1_weight, gmm1_weight_scale = torch_npu.npu_dynamic_mx_quant(gmm1_weight_bf16, dst_type=weight_dtype, axis=1)
    gmm1_weight = gmm1_weight.view(torch_origin_weight_dtype)
    gmm1_weight_scale = gmm1_weight_scale.view(torch.float8_e8m0fnu)
    gmm2_weight_bf16 = torch.rand([local_expert_num, gmm2_input_dim, gmm2_output_dim]).bfloat16().npu() * 2 - 1
    gmm2_weight, gmm2_weight_scale = torch_npu.npu_dynamic_mx_quant(gmm2_weight_bf16, dst_type=weight_dtype, axis=1)
    gmm2_weight = gmm2_weight.view(torch_origin_weight_dtype)
    gmm2_weight_scale = gmm2_weight_scale.view(torch.float8_e8m0fnu)

    expert_scales = torch.rand(actual_bs, top_k)
    # Generate shared expert weights
    share_mm1_weight = None
    share_mm1_weight_scale = None
    share_mm2_weight = None
    share_mm2_weight_scale = None
    if with_share:
        # Use share_expert_intermediate_size for shared expert gmm1HLen
        share_gmm2_input_dim = share_expert_intermediate_size if share_expert_intermediate_size is not None else moe_intermediate_size
        share_gmm1_output_dim = share_gmm2_input_dim * 2
        share_mm1_weight_bf16 = torch.rand([gmm1_input_dim, share_gmm1_output_dim]).bfloat16().npu() * 2 - 1
        share_mm1_weight, share_mm1_weight_scale = torch_npu.npu_dynamic_mx_quant(
            share_mm1_weight_bf16, dst_type=share_weight_dtype, axis=0)
        share_mm1_weight = share_mm1_weight.view(torch_origin_share_weight_dtype)
        share_mm1_weight_scale = share_mm1_weight_scale.view(torch.float8_e8m0fnu)
        share_mm2_weight_bf16 = torch.rand([share_gmm2_input_dim, gmm2_output_dim]).bfloat16().npu() * 2 - 1
        share_mm2_weight, share_mm2_weight_scale = torch_npu.npu_dynamic_mx_quant(
            share_mm2_weight_bf16, dst_type=share_weight_dtype, axis=0)
        share_mm2_weight = share_mm2_weight.view(torch_origin_share_weight_dtype)
        share_mm2_weight_scale = share_mm2_weight_scale.view(torch.float8_e8m0fnu)

    if test_bfloat16:
        x = x.bfloat16()
    else:
        x = x.half() / 10
    smooth_scales = None
    share_smooth_scales = None
    if with_smooth:
        smooth_scales = torch.rand([moe_expert_num, token_hidden_size])
        share_smooth_scales = torch.rand([token_hidden_size]).to(x.dtype)
    x_active_mask = None
    valid_token_num = actual_bs
    if with_mc2_mask:
        valid_token_num = int(torch.randint(1, actual_bs, [1]).item())
        x_active_mask = torch.cat(
            (torch.ones(valid_token_num),
             torch.zeros(actual_bs - valid_token_num))).bool()
    return (x, expert_ids, expert_scales, x_active_mask), \
            (gmm1_weight, gmm1_weight_scale, gmm2_weight, gmm2_weight_scale, smooth_scales), \
            (share_mm1_weight, share_mm1_weight_scale, share_mm2_weight, share_mm2_weight_scale, share_smooth_scales), \
            actual_bs, valid_token_num



def clone_benchmark_weight(weight):
    if isinstance(weight, list):
        return [clone_benchmark_weight(part) for part in weight]
    cloned = weight.detach().view(torch.uint8).clone().view(weight.dtype)
    if isinstance(weight, torch.nn.Parameter):
        return torch.nn.Parameter(cloned, requires_grad=False)
    return cloned


def benchmark_weights(label, operation, inputs, device_id, warm_iter, test_iter, unique_addresses,
                      weight_factories=None):
    original = {}
    copies = []
    if unique_addresses:
        for name in ("gmm1_weight", "gmm2_weight", "share_gmm1_weight", "share_gmm2_weight"):
            weight = getattr(operation, name)
            if weight is not None:
                original[name] = weight
        factories = {
            name: (weight_factories or {}).get(name, lambda weight=weight: clone_benchmark_weight(weight))
            for name, weight in original.items()
        }
        copies = [{name: prepare() for name, prepare in factories.items()} for _ in range(test_iter)]
        torch_npu.npu.synchronize(device_id)
        print(f"{label} weight address sets: {len(copies)}")

    for _ in range(warm_iter):
        operation(*inputs)
    torch_npu.npu.synchronize(device_id)
    print(f"{label} warmup end")
    start = time.perf_counter()
    try:
        for iteration in range(test_iter):
            if copies:
                for name, weight in copies[iteration].items():
                    setattr(operation, name, weight)
            output = operation(*inputs)
        torch_npu.npu.synchronize(device_id)
        elapsed_us = (time.perf_counter() - start) * 1_000_000 / test_iter
        print(f"{label} end test_iter avg time= {elapsed_us:.1f}us")
        return output
    finally:
        for name, weight in original.items():
            setattr(operation, name, weight)


def run_once(local_rank_id,
             batch_size,
             token_hidden_size,
             moe_intermediate_size,
             ep_world_size,
             moe_expert_num,
             top_k=8,
             test_bfloat16=True,
             enable_dynamic_bs=False,
             test_graph=False,
             with_mc2_mask=False,
             dynamic_eplb=False,
             with_share=False,
             with_smooth=False,
             enable_nz=False,
             share_expert_intermediate_size=None,
             debug_arg=False,
             once_arg=False,
             balance_arg=False,
             weight_dtype_str="fp8_e4m3",
             act_dtype_str="fp8_e4m3",
             unique_weight_addresses=False):
    # Referenced by SmallOps/FusionOp methods in this process (they read globals directly)
    global debug, once, balance, quant_mode
    global weight_dtype, act_dtype, share_weight_dtype
    global torch_origin_weight_dtype, torch_origin_act_dtype, torch_origin_share_weight_dtype
    debug = debug_arg
    once = once_arg
    balance = balance_arg
    # W4A8 keeps the routed weight in fp4 and casts it to fp8 e4m3 at compute
    # time. Activations and, when present, the shared expert stay fp8 e4m3.
    if weight_dtype_str == "fp4_e2m1":
        quant_mode = 1
        act_dtype_str = "fp8_e4m3"
        share_dtype_str = "fp8_e4m3"
        if enable_nz:
            print("W4A8 uses Weight4BitnZ bytes in an ND tensor; ignoring --enable_nz")
            enable_nz = False
        if moe_expert_num // ep_world_size <= 1:
            raise ValueError("quant_mode==1 requires moe_expert_num / ep_world_size > 1")
    else:
        quant_mode = 0
        share_dtype_str = weight_dtype_str
    weight_dtype, torch_origin_weight_dtype = DTYPE_MAP[weight_dtype_str]
    act_dtype, torch_origin_act_dtype = DTYPE_MAP[act_dtype_str]
    share_weight_dtype, torch_origin_share_weight_dtype = DTYPE_MAP[share_dtype_str]

    # Configure log output file name
    log_file = redirect_output(f"local_rank_{local_rank_id}.log"
                               ) if output_to_file(local_rank_id) else None
    # Test on A3 single-node 16-DIE
    global_rank_id = local_rank_id
    device_id = local_rank_id % 16
    torch_npu.npu.set_device(device_id)
    if not balance:
        date = datetime.datetime.now()
        month, day = date.month, date.day
        random.seed(month * 100 + device_id * 10 + day)
        torch.manual_seed(month * 10 + device_id + day)
        torch.npu.manual_seed(month + device_id + day)

    # Initialize the distributed environment
    os.environ["MASTER_ADDR"] = "127.0.0.1"
    os.environ["MASTER_PORT"] = "27500"  # Arbitrary port
    dist.init_process_group(backend="hccl",
                            rank=local_rank_id,
                            world_size=ep_world_size)
    ep_ranks_list = list(np.arange(0, ep_world_size))
    ep_group = dist.new_group(backend="hccl", ranks=ep_ranks_list)
    ep_group_small = dist.new_group(backend="hccl", ranks=ep_ranks_list)

    ep_hcomm_info_fused = ep_group._get_backend(
        torch.device("npu")).get_hccl_comm_name(local_rank_id)
    ep_hcomm_info_small = ep_group_small._get_backend(
        torch.device("npu")).get_hccl_comm_name(local_rank_id)
    torch_npu.npu.synchronize(device_id)

    # Build required parameters and weight data
    parameter = (batch_size, token_hidden_size, moe_intermediate_size,
                 ep_world_size, moe_expert_num, global_rank_id, top_k,
                 test_bfloat16, enable_dynamic_bs, with_mc2_mask,
                 with_share, with_smooth, share_expert_intermediate_size)
    input_datas, weight_datas, share_weight_datas, actual_bs, valid_token_num = generate_datas(*parameter)
    input_datas = [
        data.npu() if data is not None else None for data in input_datas
    ]
    meta_info = (batch_size, ep_world_size, moe_expert_num, global_rank_id, dynamic_eplb, enable_nz)
    weight_datas = [
        data.npu() if data is not None else None for data in weight_datas
    ]
    share_weight_datas = [
        data.npu() if data is not None else None for data in share_weight_datas
    ]
    small_ops = SmallOps(ep_hcomm_info_small, meta_info, weight_datas, share_weight_datas).npu()  # type: ignore
    fused_ops = FusionOp(ep_hcomm_info_fused, meta_info, weight_datas, share_weight_datas).npu()  # type: ignore
    if test_graph:
        config = torchair.CompilerConfig()
        config.mode = "reduce-overhead"
        npu_backend = torchair.get_npu_backend(compiler_config=config)
        fused_ops = torch.compile(fused_ops, backend=npu_backend)
    warm_iter = 0 if (debug or once) else 5
    test_iter = 1 if (debug or once) else 100

    small_weight_factories = None
    if unique_weight_addresses and quant_mode == 1:
        # Grouped matmul uses internal NZ tensors. Repack the original ND bytes for
        # each allocation instead of asking aclnn clone to copy an NZ tensor.
        small_weight_factories = {
            "gmm1_weight": lambda: convert_tensor_into_parameter(
                fp4_weight_for_grouped_matmul(weight_datas[0])),
            "gmm2_weight": lambda: convert_tensor_into_parameter(
                fp4_weight_for_grouped_matmul(weight_datas[2])),
        }
    small_op_output = benchmark_weights(
        "small", small_ops, input_datas, device_id, warm_iter, test_iter,
        unique_weight_addresses, small_weight_factories)
    fused_op_output = benchmark_weights(
        "fused", fused_ops, input_datas, device_id, warm_iter, test_iter, unique_weight_addresses)
    small_op_token_output, small_op_share_output, small_op_count_output = small_op_output
    fused_op_token_output, fused_op_share_output, fused_op_count_output = fused_op_output
    
    torch_npu.npu.synchronize(device_id)

    # Tear down resources
    dist.destroy_process_group()
    if log_file is not None:
        log_file.close()
    compare_ok = True
    try:
        print(f"routed compare begin, {valid_token_num= }")
        torch.testing.assert_close(small_op_token_output.cpu()[:valid_token_num],
                                fused_op_token_output.cpu()[:valid_token_num],
                                atol=2.0,
                                rtol=0.02)
        torch.testing.assert_close(small_op_count_output.cpu(),
                                fused_op_count_output.cpu())
        print("routed compare pass")
    except Exception as e:
        compare_ok = False
        print(f"rank-{global_rank_id} routed compare failed, message is {e}")
    if with_share:
        try:
            print(f"shared compare begin, {valid_token_num= }")
            torch.testing.assert_close(small_op_share_output.cpu()[:valid_token_num],
                                    fused_op_share_output.cpu()[:valid_token_num],
                                    atol=2.0,
                                    rtol=0.02)
            print("shared compare pass")
        except Exception as e:
            compare_ok = False
            print(f"rank-{global_rank_id} shared compare failed, message is {e}")
    if compare_ok:
        print(f"rank-{global_rank_id} Passed!")
    else:
        print(f"rank-{global_rank_id} Failed!")
    gc.collect()
    torch.npu.empty_cache()
    torch.npu.reset_peak_memory_stats()


@torch.inference_mode()
def test_fused_deep_moe_base():
    custom_kwargs = BASE_KWARGS
    ep_world_size = custom_kwargs["ep_world_size"]
    custom_args = tuple(custom_kwargs.values())
    mp.spawn(run_once, args=custom_args, nprocs=ep_world_size, join=True)


@torch.inference_mode()
def test_fused_deep_moe_with_mc2_mask():
    custom_kwargs = BASE_KWARGS
    custom_kwargs["with_mc2_mask"] = True
    ep_world_size = custom_kwargs["ep_world_size"]
    custom_args = tuple(custom_kwargs.values())
    mp.spawn(run_once, args=custom_args, nprocs=ep_world_size, join=True)


@torch.inference_mode()
def test_fused_deep_moe_eplb():
    custom_kwargs = BASE_KWARGS
    custom_kwargs["dynamic_eplb"] = True
    ep_world_size = custom_kwargs["ep_world_size"]
    custom_args = tuple(custom_kwargs.values())
    mp.spawn(run_once, args=custom_args, nprocs=ep_world_size, join=True)



if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--batch_size", type=int, default=4, help="per-rank batch size (small-bs default)")
    parser.add_argument("--token_hidden_size", type=int, default=7168)
    parser.add_argument("--moe_intermediate_size", type=int, default=2048)
    parser.add_argument("--ep_world_size", type=int, default=2, help="EP world size (small-bs default)")
    parser.add_argument("--moe_expert_num", type=int, default=16, help="total routed experts (small-bs default)")
    parser.add_argument("--top_k", type=int, default=8)
    parser.add_argument("--test_float16", action="store_true", default=False)
    parser.add_argument("--enable_dynamic_bs", action="store_true", default=False)
    parser.add_argument("--test_graph", action="store_true", default=False)
    parser.add_argument("--with_mc2_mask", action="store_true", default=False)
    parser.add_argument("--dynamic_eplb", action="store_true", default=False)
    parser.add_argument("--with_share", action="store_true", default=False)
    parser.add_argument("--with_smooth", action="store_true", default=False)
    parser.add_argument("--enable_nz", action="store_true", default=False)
    parser.add_argument("--share_expert_intermediate_size", type=int)
    parser.add_argument("--debug", action="store_true", default=False,
                        help="Debug mode: warm_iter=0, test_iter=1, save intermediate tensors")
    parser.add_argument("--once", action="store_true", default=False,
                        help="Run once: warm_iter=0, test_iter=1 (no save)")
    parser.add_argument("--balance", action="store_true", default=False,
                        help="Balanced mode: fixed seed, skip random perturbation")
    parser.add_argument("--wa_dtype", type=str, default="fp8_e4m3",
                        choices=list(DTYPE_MAP.keys()),
                        help="Routed weight dtype. fp4_e2m1 selects W4A8 (quant_mode=1): "
                             "activations and the shared expert stay fp8_e4m3")
    parser.add_argument("--unique_weight_addresses", action="store_true",
                        help="Use a separate routed and shared weight copy for each timed iteration")
    args = parser.parse_args()
    if args.unique_weight_addresses and args.test_graph:
        parser.error("--unique_weight_addresses requires eager execution")
    BASE_KWARGS["batch_size"] = args.batch_size
    BASE_KWARGS["token_hidden_size"] = args.token_hidden_size
    BASE_KWARGS["moe_intermediate_size"] = args.moe_intermediate_size
    BASE_KWARGS["moe_expert_num"] = args.moe_expert_num
    BASE_KWARGS["ep_world_size"] = args.ep_world_size
    BASE_KWARGS["top_k"] = args.top_k
    BASE_KWARGS["test_bfloat16"] = not args.test_float16
    BASE_KWARGS["enable_dynamic_bs"] = args.enable_dynamic_bs
    BASE_KWARGS["test_graph"] = args.test_graph
    BASE_KWARGS["with_mc2_mask"] = args.with_mc2_mask
    BASE_KWARGS["dynamic_eplb"] = args.dynamic_eplb
    BASE_KWARGS["with_share"] = args.with_share
    BASE_KWARGS["with_smooth"] = args.with_smooth
    BASE_KWARGS["enable_nz"] = args.enable_nz
    BASE_KWARGS["share_expert_intermediate_size"] = args.share_expert_intermediate_size \
        if args.share_expert_intermediate_size is not None else args.moe_intermediate_size
    BASE_KWARGS["debug"] = args.debug
    BASE_KWARGS["once"] = args.once
    BASE_KWARGS["balance"] = args.balance
    BASE_KWARGS["weight_dtype"] = args.wa_dtype
    # W4A8 quantizes activations to fp8 e4m3 inside the kernel.
    BASE_KWARGS["act_dtype"] = "fp8_e4m3" if args.wa_dtype == "fp4_e2m1" else args.wa_dtype
    BASE_KWARGS["unique_weight_addresses"] = args.unique_weight_addresses
    print(f"{BASE_KWARGS=}")
    test_fused_deep_moe_base()
