# CAM API Guide
## Introduction
 **CAM**  is short for  **C**ommunication  **A**cceleration for  **M**atrix on Ascend NPU. CAM provides EP (Expert Parallelism) communication kernels, high performance KVCache transfer for PD disaggregation and KVC pooling, AFD communication kernels, RL weights transfer and so on. CAM is easily to be run in single kernel mode or integrated into vllm or SGLang framework. 

## CAM Structure
（To be done）

## CAM API
### 1. EP Communication Kernels
UMDK provides high-performance Python interfaces for communication and fused computation-communication via "umdk_cam_op_lib". Users can use this lib in popular Ascend inference framework, such as vllm-ascend, sglang-kernel-npu, etc.

 #### 1.1.1 fused_deep_moe ▶
##### 1.1.1.1 Prototype
```python
fused_deep_moe(
    Tensor x, 
    Tensor expert_ids, 
    Tensor[] gmm1_weight, 
    Tensor[] gmm1_weight_scale, 
    Tensor[] gmm2_weight, 
    Tensor[] gmm2_weight_scale, 
    Tensor expert_scales, 
    Tensor? share_gmm1_weight, 
    Tensor? share_gmm1_weight_scale, 
    Tensor? share_gmm2_weight, 
    Tensor? share_gmm2_weight_scale, 
    Tensor? expert_smooth_scales,
    Tensor? share_smooth_scales,
    Tensor? x_active_mask, 
    Tensor[] gmm1_bias,
    Tensor[] gmm2_bias,
    Tensor? share_gmm1_bias,
    Tensor? share_gmm2_bias,
    str group_ep, 
    int ep_rank_size, 
    int ep_rank_id, 
    int moe_expert_num, 
    int quant_mode, 
    int global_bs) 
-> output: Tensor[]
```
##### 1.1.1.2 Interface Description
Fused computation-communication operator for MoE Decode phase, which merges [Dispatch + FFN(GMM1 + Swiglu + GMM2) + Combine] to enable efficient model inference and expert selection, and (optionally) supports built-in shared expert computation, suitable for distributed inference scenarios.
##### 1.1.1.3 Input Parameters 
| **📌Parameter** | **🔧Type** | **✅Required/Optional** | **📋Value Range** | **📝Details** |
|----------|----------|--------------|--------------|----------|
|x|Tensor|Required|Shape:(batch_size, token_length), support bf16 and float16 type|token to be sent of this rank in dispatch phase |
|expert_ids|Tensor|Required|Shape:(batch_size, topk)，int32 type, range: [-INF, num_experts)，where negative numbers indicate no dispatch, and values exceeding num_experts will cause an exception. A token cannot be sent to an expert more than once.|target expert IDs of each token|
|gmm1_weight|Tensor[]|Required|In coupling mode，there is one tensor, Shape:(localExpertNum, token_length, gmm1_hidden_size); In separated mode，there are localExpertNum tensors, each tensor Shape：（token_length, gmm1_hidden_size），data type supports fp8_e4m3, fp8_e5m2, fp4_e2m1|GMM1 weight matrix list，supports coupling mode and separated mode|
|gmm1_weight_scale|Tensor[]|Required|In coupling mode，there is one tensor, Shape:(localExpertNum, token_length/32/2, gmm1_hidden_size, 2); In separated mode，there are localExpertNum tensors, each tensor Shape：（token_length/32/2, gmm1_hidden_size, 2），data type is fp8_e8m0|GMM1 weight scale matrix list，supports coupling mode and separated mode|
|gmm2_weight|Tensor[]|Required|In coupling mode，there is one tensor, Shape:(localExpertNum, gmm1_hidden_size/2, token_length); In separated mode，there are localExpertNum tensors, each tensor Shape：（gmm1_hidden_size/2, token_length），data type supports fp8_e4m3, fp8_e5m2, fp4_e2m1|GMM2 weight matrix list，supports coupling mode and separated mode|
|gmm2_weight_scale|Tensor[]|Required|In coupling mode，there is one tensor, Shape:(localExpertNum, (gmm1_hidden_size/2)/32/2, token_length, 2); In separated mode，there are localExpertNum tensors, each tensor Shape：（(gmm1_hidden_size/2)/32/2, token_length, 2），data type is fp8_e8m0|GMM2 weight scale matrix list，supports coupling mode and separated mode|
|expert_scales|Tensor|Required|Shape：(batch_size, topk), float32 type|weights of each expert，used in combine phase|
|share_gmm1_weight|Tensor|Optional|Shape：（token_length, share_gmm1_hidden_size），data type supports fp8_e4m3, fp8_e5m2, fp4_e2m1|shared expert MM1 weight matrix|
|share_gmm1_weight_scale|Tensor|Optional|Shape：（token_length/32/2, share_gmm1_hidden_size, 2），data type is the same as gmm1_weight_scale|shared expert MM1 weight scale matrix|
|share_gmm2_weight|Tensor|Optional|Shape：（share_gmm1_hidden_size/2, token_length），data type supports fp8_e4m3, fp8_e5m2, fp4_e2m1|shared expert MM2 weight matrix|
|share_gmm2_weight_scale|Tensor|Optional|Shape：（share_gmm1_hidden_size/2, token_length, 2），data type is the same as gmm2_weight_scale|shared expert MM2 weight scale|
|expert_smooth_scales|Tensor|Optional|Shape: (moe_expert_num, token_length), float32 type|smooth quant scales of routed experts|
|share_smooth_scales|Tensor|Optional|Shape: (token_length), float32 type|smooth quant scales of shared experts|
|x_active_mask|Tensor|Optional|Shape: (batch_size), bool type, value in[true, false], the true value must come before the false value|mask of input x. true means the token will be dispatched, false means the token will not be dispatched|
|gmm1_bias|Tensor[]|Required|Shape: no constraint, data type is float32|placeholder added to keep the interface consistent, has no effect, but a list containing a float32 NPU Tensor must be passed in, recommend to pass in \[expert_scales\] directly|
|gmm2_bias|Tensor[]|Required|Shape: no constraint, data type is float32|placeholder added to keep the interface consistent, has no effect, but a list containing a float32 NPU Tensor must be passed in, recommend to pass in \[expert_scales\] directly|
|share_gmm1_bias|Tensor|Optional|Shape: no constraint, data type is float32|placeholder added to keep the interface consistent, has no effect, passing None is fine|
|share_gmm2_bias|Tensor|Optional|Shape: no constraint, data type is float32|placeholder added to keep the interface consistent, has no effect, passing None is fine|
|group_ep|str|Required|Length of str：(0, 128), make sure it is valid|HCCL communication group name|
|ep_rank_size|int|Required|Required：(ep_rank_size * MoeExpertNumPerRank) ≤ 512, and ep_rank_size > 0|EP group size|
|ep_rank_id|int|Required|range: [0, ep_rank_size)|rank ID in EP group|
|moe_expert_num|int|Required|Required：moe_expert_num % ep_rank_size == 0|MOE expert number|
|quant_mode|int|Required|`0`: routed and shared experts use the same MX quantization path. With FP8 weights, both use W8A8.<br>`1`: routed experts use FP4 E2M1 weights and FP8 E4M3 activations (W4A8). The shared expert, when enabled, uses FP8 E4M3 weights and activations (W8A8). Each rank must have at least two routed experts.|Quantization mode|
|global_bs|int|Required|set to 0 or (batch_size * ep_rank_size) when token is the same in different ranks; set to (max_batch_size * ep_rank_size) otherwise.|max token number among all ranks|

GMM1 and GMM2 routed expert weights and their scales support both coupled and separated modes. In coupled mode, each list contains one tensor with a leading local expert dimension. In separated mode, each list contains one tensor per local expert. All four lists must use the same mode.

For a logical weight matrix of shape `[K, N]`, each group of 32 elements along K uses one FP8 E8M0 scale. Two consecutive scales are stored in the last dimension, giving shape `[ceil(K/64), N, 2]`. In coupled mode, add a leading local expert dimension. In separated mode, pass one scale tensor per expert.

##### 1.1.1.4 Return Value 
Return value is a list of tensors，which stores combine_x and expert_token_nums.
| **📌Parameter** | **🔧type** | **📋Value Range** | **📝Details** |
|----------|----------|--------------|----------|
|combine_x|Tensor|Shape：(batch_size, token_length), the same type as input x|token after combination from experts in different ranks|
|share_output|Tensor|Shape：(batch_size, token_length), the same type as input x|token result from shared expert in current card. This output will exist as placeholder even though shared expert is not enabled|
|expert_token_nums|Tensor|Shape：(local_expert_num), int64 type|token number received by each expert in current rank|
##### 1.1.1.5 Constraints and Precautions ⚠️
1. Input Shape should satisfy the shape definition above.
2. Current interface supports Ascend950 only.
3. Current interface does not support concurrent usage.In extreme cases, repeatedly calling the same operator in a single forward pass may result in undefined behavior. To avoid potential asynchronous timing issues in such scenarios, torch.npu.synchronize() should be added between operator executions.
4. Support aclgraph only when graph in on. Please note that the input data type and layout format of the operator must remain unchanged in the graph mode, or else the function may malfunction.
5. Do not support external shared experts, that is, shared experts are deployed on dedicated cards .
6. The performance may decline when batch_size is lower than 16 or only one routed expert is deployed on each card, as it is not the target scenario.
7. FP8 E4M3 weights support ND and NZ. FP8 E5M2 and FP4 E2M1 weights use ND. With `quant_mode=1`, FP4 routed weights use an ND tensor descriptor, with the underlying data packed in `Weight4BitnZ` format.
8. Other Constraints need to be satisfied:
 - top_k range：[0， 12] and it should be lower than expert number.
 - BS range：[0，256]
 - num_experts range：(0， 512]
 - Required: token length range: [1024, 7168] and (hidden_size % 256) == 0
 - Required: gmm1_hidden_size range: [1024, 6144] and (gmm1_hidden_size % 256) == 0
 - Required: share_gmm1_hidden_size range: [1024, 6144] and (share_gmm1_hidden_size % 256) == 0
 - Required：HCCL_BUFFSIZE should be no less than [ep_rank_size * max_batch_size * moe_expert_num_per_rank * (total_length * 1 + 512) / 1024 / 1024], rounded up to the nearest integer.
 - Required：global_bs ≥ 0 and（global_bs % ep_rank_size） == 0
 - Required: gmm1_weight, gmm1_weight_scale, gmm2_weight, gmm2_weight_scale should be in the same mode
 - When the built-in shared expert is enabled, pass both shared weight tensors and their scales. Otherwise, pass `None` for all four arguments.
 - Required: expert_smooth_scales must exist if routed expert smooth quantization is enabled, furthermore, share_smooth_scales must exist if shared expert computation is enabled

##### 1.1.1.6 Running the example

Run the [Arch35 example](../../../src/cam/examples/fused_deep_moe_sample_arch35.py) on Ascend 950:

- `--wa_dtype fp8_e4m3`: run the W8A8 example (`quant_mode=0`).
- `--wa_dtype fp4_e2m1`: run the example with W4A8 routed experts (`quant_mode=1`).
- `--with_share`: enable the built-in shared expert.

### 2. KVCache Offload
UMDK provides KVCache Offload interfaces via "umdk_cam_op_lib": the Full KV Cache resides in Host memory, while the Selected KV Cache resides in HBM. Based on sparse-attention selection results, only the KV required for computation is transferred.

 #### 2.1.1 gather_selection_kv_cache ▶
##### 2.1.1.1 Prototype
```python
umdk_cam_op_lib.gather_selection_kv_cache(
    Tensor selection_k_rope,
    Tensor selection_kv_cache,
    Tensor selection_kv_block_table,
    Tensor selection_kv_block_status,
    Tensor selection_topk_indices,
    Tensor full_k_rope,
    Tensor full_kv_cache,
    Tensor full_kv_block_table,
    Tensor full_kv_actual_seq,
    Tensor full_q_actual_seq,
    int selection_topk_block_size=1
) -> output: Tensor
```
##### 2.1.1.2 Interface Description
This interface is used in the KVCache Offload scenario:
- The Full KV Cache is stored in Host memory;
- The Selected KV Cache is stored in HBM;
- Based on the current sparse-attention selection result, only the KV required for computation is transferred.

According to the TopK indices specified by `selection_topk_indices`, gather the corresponding KV data from the Host-side full KV Cache into the HBM-side selected KV workspace, and update selected-side metadata such as the block table and block status.
##### 2.1.1.3 Input Parameters
| **📌Parameter** | **🔧Type** | **✅Required/Optional** | **📋Value Range** | **📝Details** |
|----------|----------|--------------|--------------|----------|
|selection_k_rope|Tensor|Required|Shape: `[S_BLOCK_NUM, BLOCK_SIZE, K_ROPE]`; dtype supports bf16/fp16/int8; for int8, pass an empty Tensor with shape `[0]` (no RoPE)|HBM-side Selected RoPE write buffer; updated in-place|
|selection_kv_cache|Tensor|Required|Shape: `[S_BLOCK_NUM, BLOCK_SIZE, KV_CACHE]`; dtype supports bf16/fp16/int8|HBM-side Selected KV write buffer; updated in-place|
|selection_kv_block_table|Tensor|Required|Shape: `[B*S*H, S_MAX_BLOCK_NUM]`; int32; free slots are -1|HBM-side mapping from Selected logical blocks to physical block IDs; updated in-place|
|selection_kv_block_status|Tensor|Required|int32; supports BSND `[B, S, H, TOPK+1]` or TND `[B*S, H, TOPK+1]`|HBM-side Selected block status; updated in-place|
|selection_topk_indices|Tensor|Required|int32; Full-KV coordinate system; supports BSND `[B, S, H, TOPK]` or TND `[B*S, H, TOPK]`|HBM-side TopK indices selected by the current sparse attention|
|full_k_rope|Tensor|Required|Shape: `[F_BLOCK_NUM, BLOCK_SIZE, K_ROPE]`; dtype matches the selected side; for int8, pass an empty Tensor with shape `[0]`|Host-side full k_rope used as the gather source; allocated via `empty_with_swapped_memory` (physically in Host DRAM, logically device=npu)|
|full_kv_cache|Tensor|Required|Shape: `[F_BLOCK_NUM, BLOCK_SIZE, KV_CACHE]`; dtype matches the selected side|Host-side full kv_cache used as the gather source; allocated via `empty_with_swapped_memory` (physically in Host DRAM, logically device=npu)|
|full_kv_block_table|Tensor|Required|Shape: `[B, F_MAX_BLOCK_NUM]`; int32; must be 2D with dim0 = B|HBM-side Full KV block-index mapping table|
|full_kv_actual_seq|Tensor|Required|Shape: `[B]`; int32|HBM-side per-batch Full KV valid length (number of cached Full KV tokens)|
|full_q_actual_seq|Tensor|Required|Shape: `[B]`; int32|HBM-side per-batch query valid length (usually 1)|
|selection_topk_block_size|int|Optional|Default 1; currently only 1 is supported|Number of tokens covered by each TopK index (KV count transferred per index)|
##### 2.1.1.4 Return Value
The function returns `selection_kv_actual_seq`.
| **📌Parameter** | **🔧type** | **📋Value Range** | **📝Details** |
|----------|----------|--------------|----------|
|selection_kv_actual_seq|Tensor|Shape: `[B*S*H]`; int32|Valid KV count for SFA computation; used as subsequent SFA `actual_seq_lengths_kv`|
##### 2.1.1.5 Constraints and Precautions ⚠️
1. Required: `32 < TOPK ≤ 2048`.
2. Required: `S` and `H` only support 1.
3. Required: `selection_topk_block_size = 1`.
4. Required: `S_BLOCK_NUM ≥ B*S*H*S_MAX_BLOCK_NUM`.
5. Current interface supports Ascend910 A3 only.
6. Required: `2 < B < 256`.
7. Required: `K_ROPE ≤ 64`; `KV_CACHE ≤ 656`.
8. For int8, `selection_k_rope` / `full_k_rope` must be empty Tensors with shape `[0]`.
9. The `BLOCK_SIZE` of `full_kv_cache` must match that of `selection_kv_cache`.
10. `full_kv_block_table` must be 2D, and dim0 must equal B.
##### 2.1.1.6 Symbol Definitions
| **Symbol** | **Meaning** |
|----------|----------|
|B|Batch size|
|S|Query sequence length of the current step (first version constrains S=1)|
|H|Number of attention heads (currently only H=1 is supported, for MLA sparse head)|
|TOPK|Number of tokens (or token groups) selected by sparse attention in the current step|
|BLOCK_SIZE|Number of tokens per physical Paged-KV block; selected / full usually keep the same value, e.g. 128|
|S_BLOCK_NUM|Selected-side physical block-pool size, i.e. dim0 of `selection_*` tensors|
|F_BLOCK_NUM|Full-side physical block-pool size, i.e. dim0 of the Host full KV cache|
|S_MAX_BLOCK_NUM|Maximum number of logical blocks mounted for one `(B,S,H)` sequence on the selected side, i.e. column count of `selection_kv_block_table`|
|F_MAX_BLOCK_NUM|Maximum number of logical blocks mounted for one batch on the full side, i.e. column count of `full_kv_block_table`|
|K_ROPE|RoPE dimension, corresponding to `qk_rope_head_dim`; stored separately in non-int8 cases|
|KV_CACHE|Last-dimension length of KV / NoPE; approximately `kv_lora_rank` for non-int8, and NoPE + RoPE + scale packed length for int8|

 #### 2.1.2 gather_selection_sparse_flash_attention ▶
##### 2.1.2.1 Prototype
```python
umdk_cam_op_lib.gather_selection_sparse_flash_attention(
    Tensor query,
    Tensor selection_kv_cache,          # in-place
    Tensor selection_kv_block_table,
    Tensor selection_kv_block_status,   # in-place
    Tensor selection_topk_indices,
    Tensor full_kv_cache,
    Tensor full_kv_block_table,
    Tensor actual_seq_lengths_query,
    Tensor full_kv_actual_seq,
    *,
    Tensor? sinks=None,
    float scale_value=1.0,
    int key_quant_mode=2,
    int value_quant_mode=2,
    int sparse_block_size=1,
    str layout_query="TND",
    str layout_kv="PA_BSND",
    int sparse_mode=3,
    int pre_tokens=9223372036854775807,
    int next_tokens=9223372036854775807,
    int attention_mode=2,
    int quant_scale_repo_mode=1,
    int tile_size=128,
    int rope_head_dim=64,
    int selection_topk_block_size=1
) -> (Tensor attention_out, Tensor selection_kv_actual_seq)
```
##### 2.1.2.2 Description
A3-only MIX AIC/AIV fused op: selected-KV cache service plus MLA sparse flash attention.
Full KV may reside on Host (`empty_with_swapped_memory`); Selected KV is on HBM. Hit/miss follows TopK vs status; misses load from Full KV and write back to the selected side.
No separate `selection_k_rope` / `full_k_rope` in this version (RoPE is packed into INT8 row width 656).
##### 2.1.2.3 Inputs
| **📌Parameter** | **🔧Type** | **✅Required** | **📋Value / Shape** | **📝Details** |
|----------|----------|--------------|--------------|----------|
|query|Tensor|Required|`[T,N,576]`, fp16/bf16; `N` = query heads (typical 128)|TND query|
|selection_kv_cache|Tensor|Required|`[S_BLOCK_NUM,S_BLOCK_SIZE,1,656]`, int8; require `S_BLOCK_NUM ≥ B×S_MAX_BLOCK_NUM` (larger over-allocation OK)|HBM selected PA pool; also attention key/value; in-place|
|selection_kv_block_table|Tensor|Required|`[B,S_MAX_BLOCK_NUM]`, int32; column count is capacity (larger OK)|logical → physical block IDs|
|selection_kv_block_status|Tensor|Required|Shape `[B,1,TOPK+1]`: `dim0` must equal B, and match `selection_topk_indices` on `T`/middle head; last dim `TOPK+1`; int32|per-slot resident token IDs; last entry = valid count|
|selection_topk_indices|Tensor|Required|`[T,1,TOPK]`, int32; `T` and middle head dim must match query/KV contract; `TOPK` is defined by this tensor’s last dim|TopK token IDs in Full-KV coordinates|
|full_kv_cache|Tensor|Required|`[F_BLOCK_NUM,F_BLOCK_SIZE,1,656]`, int8; require `F_BLOCK_NUM ≥ B×F_MAX_BLOCK_NUM` and `F_MAX_BLOCK_NUM×F_BLOCK_SIZE ≥ TOPK` (larger OK; `F_BLOCK_SIZE` may differ from selected)|Host or HBM full PA KV; `dim2=1` and `dim3` must match selected packed D|
|full_kv_block_table|Tensor|Required|`[B,F_MAX_BLOCK_NUM]`, int32; `dim0` must equal B; `F_MAX_BLOCK_NUM>0` (larger OK)|Full logical → physical IDs|
|actual_seq_lengths_query|Tensor|Required|`[B]`, int32; TND **cumulative** ends (decode typically `[1,2,...,B]`)|query length metadata|
|full_kv_actual_seq|Tensor|Required|`[B]`, int32; per-batch Full KV valid token count (not cumulative)|Full KV lengths|
|sinks|Tensor|Optional|Must be `None` in this version|schema placeholder|
|scale_value|float|Optional|Default `1.0`; finite and > 0. A Python `int` (e.g. `1`) is accepted and converted to float — **not a type error** (Torch schema is `float`; the dispatcher coerces)|attention logit scale|
|other attrs|see notes|Optional|`sparse_mode` in `{0,3}`; other attrs fixed for this A3 path as listed in the prototype defaults|do not treat as free knobs|
##### 2.1.2.4 Returns
| **📌Parameter** | **🔧Type** | **📋Shape** | **📝Details** |
|----------|----------|--------------|----------|
|attention_out|Tensor|`[T,N,512]`, same dtype as query|fused attention output|
|selection_kv_actual_seq|Tensor|`[B]`, int32|selected valid KV count (also written to status last entry)|
`gather_selection_sparse_flash_attention_functional` returns a 5-tuple (cloned selected state); not equivalent to the 2-return in-place API.
##### 2.1.2.5 Constraints ⚠️
1. Ascend910 A3 (`ascend910_93`) only.
2. Query D=576, out D=512, packed KV D=656, KV head=1; query heads ∈ `{1,2,4,8,16,32,64,128}`.
3. `B>0`, `0<TOPK≤2048`; decode integration assumes one token per batch (`S=1,T=B`).
4. Selected `S_BLOCK_SIZE` ∈ `(0,1024]` and 16-aligned; `S_MAX_BLOCK_NUM*S_BLOCK_SIZE ≥ TOPK`.
5. **Shape-check policy (capacity lower-bounds, same spirit as gather — not everywhere exact-equal)**:
   - **Strict (mismatch should fail)**: head dim `=1` and packed D `=656` on both caches (full D must equal selected); block-table `dim0=B`; `selection_kv_block_status` must be `[B,N,TOPK+1]` (`dim0` strictly equals B), matching `selection_topk_indices` on `T`/`N` with last dim `=TOPK+1`; topk `T` must equal B and middle head dim must match the query/KV contract.
   - **Capacity lower-bounds (too small must fail; larger / +1 need not fail)**: `S_BLOCK_NUM ≥ B×S_MAX_BLOCK_NUM`; `S_MAX_BLOCK_NUM×S_BLOCK_SIZE ≥ TOPK`; `F_BLOCK_NUM ≥ B×F_MAX_BLOCK_NUM`; `F_MAX_BLOCK_NUM×F_BLOCK_SIZE ≥ TOPK` (Full is independently addressed; `F_BLOCK_SIZE` need not equal selected).
6. Selected/Full pools must meet the bounds above; table entries must be valid IDs in their pools.
7. Hit semantics remain slot-stable: `status[row,i]==topk[row,i]`, except for the newest tokens just written into full KV in this step.
##### 2.1.2.6 Symbols
Same as 2.1.1.6; additionally `S_BLOCK_SIZE` / `F_BLOCK_SIZE` are selected / full PA token capacities (may differ in this API).
