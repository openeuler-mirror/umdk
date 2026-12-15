/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 * Description: FusedDeepMoe operator kernel function implementation file
 * Create: 2025-07-19
 * Note:
 * History: 2025-07-19 create FusedDeepMoe operator kernel function implementation file
 */
#pragma once

#include "ascendc/basic_api/interface/kernel_operator_list_tensor_intf.h"
#include "catlass/catlass.hpp"
#include "catlass/arch/cross_core_sync.hpp"
#include "catlass/arch/resource.hpp"
#include "catlass/coord.hpp"
#include "catlass/detail/callback.hpp"
#include "catlass/gemm_coord.hpp"
#include "catlass/matrix_coord.hpp"
#include "catlass/epilogue/tile/tile_swizzle.hpp"
#include "catlass/epilogue/tile/tile_copy.hpp"

#include "post_swiglu_dynamic_quant.h"
#include "../../../fused_deep_moe_base.h"
#include "../../../fused_deep_moe_workspace.h"
#include "../../fused_deep_moe_utils.h"

constexpr uint32_t STATE_OFFSET = 512;
// Physical experts that still fit a full-size state slot; past this the slot halves so the
// whole expert roster keeps its place in the window state area.
constexpr uint32_t MAX_EXPERTS_FULL_STATE_SLOT = 512;
constexpr uint64_t WIN_STATE_OFFSET = 512 * 1024;
// Do not move or widen the state region below. These words are pure flip counters and every core has to
// read the same value: a disagreement does not slow anything down, it hangs the launch, because every
// `expected = coreNumPerGroup * vToCFlag` wait stops matching at once.
//
// Widen it in place and the tail of the enlarged region lands on the tail of the old one, so it reads
// back the previous launch's per-core parity instead of zeros. Re-base it and the whole thing moves onto
// addresses this operator never wrote but the other MoE operators sharing this window may have. Both
// leave some cores with a stale parity and some with a fresh one, and the launch never agrees.
constexpr uint64_t STATE_WIN_OFFSET = 900 * 1024;
constexpr uint64_t GROUP_TOKEN_NUM_OFFSET = 932 * 1024;
constexpr uint64_t SOFT_SYNC_OFFSET = 964 * 1024;
constexpr uint64_t SHARE_QUANT_SOFT_SYNC_OFFSET = 988 * 1024;
// swiglu-done table (see NotifySendCoreDone/WaitSendCoresDone): 24 producer rows x 24
// consumer columns of 32B float cells = 18KB at 992KB, plus the 25th publish row
// (NOTIFY_PUBLISH_ROW_INDEX) for the ReducePermute-side currentM gate = 18.75KB total
// (ends 1010.75KB, inside the 1MB windowsExp; the cell count must equal aiCoreGroupNum
// = blockDim = 24 on 910_93). Producer p broadcasts its progress counter (integer-valued
// float: shared dequant = 1, routed group g = g + 2) with ONE contiguous 768B MTE3 write
// to row p, filling all 8 floats of every cell; the LAST producer doubles that copy to
// 1536B so it also fills the publish row. Consumer c polls its PRIVATE column (24
// strided 32B blocks, 768B period). Every cell has exactly one writer and one reader,
// so no two cores ever contend
// on a cache line. Float storage end to end: this arch has no int Sum/ReduceSum (the
// register-form Compare for a possible GetCmpMask path also accepts half/float only), and
// the counters are small exact integers, so the comparison stays exact. "How many
// producers reached eventSeq" = clamp(v - (e-1) into {0,1}) + Sum; the Min cap makes each
// producer contribute at most 1 no matter how far ahead it ran, and the +1 makes
// equality count as reached (the plain "-target" version demanded strictly-greater and
// deadlocked). Zeroed once per launch by recv core 0 at the top of RecvCoreFunc.
constexpr uint64_t SEND_DONE_TABLE_OFFSET = 992 * 1024;
constexpr uint32_t NOTIFY_TABLE_CELLS = 24;       // producers == consumers == aiCoreGroupNum
constexpr uint32_t NOTIFY_TABLE_ROW_STRIDE = 192;  // int32 units: 24 cells x 32B per row
// The 25th row (index 24) is the ReducePermute-side currentM row-publish channel: the
// LAST send core - the currentM row writer, see CompCoreFunc - doubles its per-group
// announce into ONE contiguous 1536B MTE3 copy covering its own row AND the publish row
// behind it, so the per-group publish flag rides the same MTE3 FIFO order behind that
// group's currentM row write as its swiglu-done announce does.
constexpr uint32_t NOTIFY_TABLE_ROWS = 25;
constexpr uint32_t NOTIFY_PUBLISH_ROW_INDEX = 24;
// swiglu-done event sequence numbers (NotifySendCoreDone/WaitSendCoresDone): every producer
// completes its events IN ORDER - the shared expert's dequant is event 1 and routed group g
// is event g + 2 - so one per-producer counter covers every event, and a waiter for event e
// has implicitly waited for every earlier event of that producer as well.
constexpr uint32_t NOTIFY_EVENT_SEQ_SHARED_EXPERT = 1;
constexpr uint32_t NOTIFY_EVENT_SEQ_ROUTED_GROUP_BASE = 2;
// V_MTE3 event id that drains a V-pipe staging fill before its MTE3 copy reads it (the
// swiglu-done announce staging in NotifySendCoreDone and the currentM row staging in
// CompCoreFunc). Ids 0/2/3 of this direction are owned by the recv-side table zero and
// BlockQuant (see post_swiglu_dynamic_quant.h), so it stays at 4.
constexpr int32_t V_MTE3_STAGING_DRAIN_EVENT_ID = 4;
// gmm2-moving-forward notify slots: one per expert group (+1 for the shared expert), the
// int32 counter lives at field 0 of each 128B slot. Must match the constants in
// grouped_matmul_slice_m_per_token_dequant_multistage_workspace.h. 802KB = right after
// the 48-slot epilogue-done announce array at 800KB (it ends at 801.5KB, already on the
// 512B window granularity), inside the [792KB, 900KB) band both dataState halves leave
// untouched (see ANNOUNCE_EPILOGUE_OFFSET in cam_moe_distribute_combine.h). The
// (localExpertNum + 1) 128B slots then have 98KB - 784 slots - so the per-rank expert
// cap is back to the GROUP_TOKEN_NUM region's 255 (host-side guard:
// localExpertNum <= 255).
constexpr uint64_t NOTIFY_GMM2_SOFT_SYNC_OFFSET = 802 * 1024;
constexpr uint32_t NOTIFY_GMM2_SLOT_STRIDE = 32;  // int32 units, 128B per slot (one spinner per DCCI sector)
// gmm2-moving-forward currentM table: one 768B row per expert group = 24 private 32B
// consumer cells (columns = 1C2V groups: the AIC, its two AIVs and the matching quant
// worker each read their own column, so no line is shared beyond read-only). It lives in
// the EXPANDED groupList workspace region (host-side), NOT in the windowsExp state window:
// base = ptrGroupList + CeilUp(localExpertNum * 8, 512), one row per group, no header.
// The LAST send core writes each group's row with ONE contiguous MTE3 copy of a
// Duplicate-filled buffer - the currentM it already read for its dequant params, no
// recomputation - BEFORE that group's swiglu-done announce, so the row lands first on
// the same core's MTE3 FIFO; the consumers' own gates (the quant workers' swiglu-done
// wait and the AICs' notify wait both chain through that announce formally; the AICs
// and the a2a AIVs also formally, the ReducePermute AIVs via the publish row above)
// order every read behind the write.
// Must match the constants in
// grouped_matmul_slice_m_per_token_dequant_multistage_workspace.h.
constexpr uint32_t GMM2_GROUP_M_COLS = 72;         // private consumer cells: AICs 0..23, AIVs 24..71
constexpr uint32_t GMM2_GROUP_M_ROW_STRIDE = 576;  // int32 units: 72 cells x 32B = 2304B per group
constexpr uint32_t GMM2_GROUP_M_AIV_COL_BASE = 24; // AIV columns start right after the AIC ones
constexpr uint32_t GROUP_LIST_REGION_ALIGN = 512;  // bytes; matches the host's GM_ALIGN_SIZE
constexpr uint32_t SELF_STATE_OFFSET = 256 * 1024;
// One full 512B line per vector core instead of 128B. Every AIV read-modify-writes this slot -- this
// kernel, dispatch, and the combiner each flip their own -- so at a 128B stride four consecutive cores
// land on the same 512B line and take turns dirtying it for each other. 48 cores at 512B occupy
// [256K, 280K); the region above is unused until STATE_WIN_OFFSET, so nothing is re-based. The stride
// must match in all three files that own this slot.
constexpr uint32_t SELF_STATE_SLOT_INTS = 512 / sizeof(int32_t);
constexpr uint32_t SUM_TMP_TENSOR_SIZE = 1024;
constexpr uint32_t UB_ALIGN = 32;
// Scratch for moving a state word through the DMA engine in the kernel prologue, before anything
// else has claimed UB. The AIV flip moves both of its state words in one 32B block, so the load and
// the store staging are adjacent and each is a single block wide.
constexpr int64_t STATE_SLOT_DMA_READ_UB_OFFSET = 0;
constexpr int64_t STATE_SLOT_DMA_WRITE_UB_OFFSET = UB_ALIGN;
// One 32B block per vector core, at the original 128B stride. Nothing here moves.
//
// Do not widen this region or re-base it. These words are pure flip counters: every core has to read the
// same value or the launch cannot agree on vToCFlag, and a disagreement is not a slow path but a hang --
// every `expected = coreNumPerGroup * vToCFlag` wait stops matching at once. Widening in place puts the
// tail of the enlarged region on the tail of the old one, so it reads back the previous launch's
// per-core parity instead of zeros. Re-basing moves the whole thing onto addresses this operator never
// wrote, but the other MoE operators sharing this window may have. Either way some cores come up with a
// stale parity and some with a fresh one, and the launch never agrees.
//
// What is safe, and all this change does, is to stop spending a second round trip on the second word.
// AIV used to keep dataState and cvDataState in two separately addressed slots, so every launch paid
// load A, store A, load B, store B, with each store blocking the next load through the staging buffer.
// Both now ride word 0 and word 1 of the same 32B block. Word 1 was only ever written as part of the
// store's eight-word zero fill and read by nobody, and it starts at 0 on the first launch exactly as the
// old cvDataState slot did, so the flip counter keeps its original parity.
constexpr uint32_t STATE_SLOT_BYTES = 512;
constexpr uint32_t STATE_SLOT_INTS = STATE_SLOT_BYTES / sizeof(int32_t);
// AIV slots are indexed by aivIdx. The stride is in int32 elements, so UB_ALIGN elements is 128B --
// the same address every core used before.
constexpr uint32_t AIV_STATE_BASE_INTS = 0;
constexpr uint32_t AIV_STATE_SLOT_INTS = UB_ALIGN;
constexpr uint32_t AIV_DATA_STATE_WORD = 0;
constexpr uint32_t AIV_CV_STATE_WORD = 1;
// Cubes have no UB, flip their one word with a scalar clean-and-invalidate, and keep a whole line each.
constexpr uint32_t AIC_STATE_BASE_INTS = 15360 / sizeof(int32_t);
constexpr uint32_t AIC_STATE_SLOT_INTS = 512 / sizeof(int32_t);
constexpr uint32_t TOKEN_EXTRA_SPACE = 512;
// A token travels in fixed 512B blocks, each holding 480B of payload and a 32B data-as-flag tail.
// The tail is pre-filled once and never overwritten, so a block's flag becomes visible exactly when
// that block's payload does: the flag rides in the same 512B transfer unit, it is not a separate
// store afterwards. That is what lets the sender publish with a single DataCopy instead of a token
// copy followed by a barrier and a scale/flag copy.
constexpr uint32_t SPLIT_BLOCK_SIZE = 512;
constexpr uint32_t SPLIT_BLOCK_DATA_SIZE = 480;
constexpr uint32_t SPLIT_BLOCK_FLAG_BYTES = SPLIT_BLOCK_SIZE - SPLIT_BLOCK_DATA_SIZE;  // 32
constexpr uint32_t SPLIT_BLOCK_DATA_INTS = SPLIT_BLOCK_DATA_SIZE / sizeof(int32_t);    // 120
constexpr uint32_t SPLIT_BLOCK_SIZE_INTS = SPLIT_BLOCK_SIZE / sizeof(int32_t);        // 128
// The flag vector copy handles 256B (64 int32) per repeat, so a 480B payload takes two passes.
constexpr uint32_t SPLIT_COPY_HEAD_INTS = 64;
constexpr uint32_t SPLIT_COPY_TAIL_INTS = SPLIT_BLOCK_DATA_INTS - SPLIT_COPY_HEAD_INTS;  // 56
constexpr uint32_t INT32_COUNT_PER_BLOCK = 8;
// Per-expert receive records published into the reserved workspace. Magic, the expert total and the
// running prefix over source ranks live at fixed words inside a 512B line; the prefix run starts at
// index 8 so a vector load of it is 32B aligned.
constexpr uint32_t RECV_PREFIX_GROUP_STRIDE = 512;
constexpr uint32_t RECV_PREFIX_MAX_GROUPS = Cam::FdmRecvState::MAX_GROUPS;
constexpr uint32_t RECV_PREFIX_MAGIC = 0x52454356;     // 'RECV'
constexpr uint32_t RECV_PREFIX_MAGIC_INDEX = 0;
constexpr uint32_t RECV_PREFIX_TOTAL_INDEX = 1;
constexpr uint32_t RECV_PREFIX_DATA_INDEX = 8;
// One ready flag per (expert, receive core) instead of one per expert. With a single shared word all
// receive cores polled the same 32B address, and the last core to observe it paid for the whole
// queue -- that queue is what the microsecond-long first prefix-wait was measuring. The flags keep
// their own region (cleared every launch, so a stale value can never read as ready) and only ever
// travel by DMA. RECV_REPLICATE_MAX_CORES bounds the receive-core count for the GM layout only; the
// record width itself is derived from epRankSize at run time.
constexpr uint32_t RECV_REPLICATE_MAX_CORES = 32;
static_assert(Cam::FdmRecvState::MAX_CORES <= RECV_REPLICATE_MAX_CORES);
// The first band has a 512B self-state slot per AIV followed by the receive
// flags. Keep 24 separate 512B slots per expert, regardless of the copy layout.
static_assert(SELF_STATE_OFFSET + 2 * Cam::FdmRecvState::MAX_CORES * SELF_STATE_SLOT_INTS * sizeof(int32_t)
              <= Cam::FdmRecvState::FLAG_BASE);
static_assert(Cam::FdmRecvState::END_OFFSET <= WIN_STATE_OFFSET);
constexpr uint32_t RECV_PERFLAG_CORE_INTS = Cam::FdmRecvState::SLOT_BYTES / sizeof(int32_t);
constexpr uint32_t RECV_PERFLAG_GROUP_INTS = Cam::FdmRecvState::GROUP_BYTES / sizeof(int32_t);
constexpr uint32_t RECV_PREFIX_FLAG_INDEX = 0;
// Leave the old workspace prefix copies in place. No polling or ACKs use workspace.
constexpr uint64_t RECV_PREFIX_COPY_BASE = 268 * 1024;
// Replicas hold a 32B header and up to EP64 prefix words, rounded to full DMA blocks.
constexpr uint32_t RECV_PREFIX_COPY_STRIDE =
    (RECV_PREFIX_DATA_INDEX + Cam::FdmRecvState::MAX_SPLIT_EP) * sizeof(int32_t);
static_assert(RECV_PREFIX_COPY_STRIDE % 32 == 0 && RECV_PREFIX_COPY_STRIDE <= RECV_PREFIX_GROUP_STRIDE);
constexpr uint32_t RECV_PREFIX_COPY_INTS =
    RECV_PREFIX_MAX_GROUPS * RECV_REPLICATE_MAX_CORES * (RECV_PREFIX_COPY_STRIDE / sizeof(int32_t));
static_assert(RECV_PREFIX_COPY_BASE + RECV_PREFIX_COPY_INTS * sizeof(int32_t) <=
              Cam::FUSED_DEEP_MOE_RECV_WORKSPACE_BYTES);
constexpr uint32_t RECV_FLAG_BLOCK_INTS = 8;           // 32B / sizeof(int32_t)
constexpr int64_t RECV_FLAG_READ_OFFSET = 128;         // past the 128B record line in scratch
// Keep the UB scratch offsets independent of the GM flag layout.
constexpr uint32_t RECV_FLAG_STAGE_BYTES = RECV_REPLICATE_MAX_CORES * 512;
static_assert(RECV_FLAG_STAGE_BYTES >= Cam::FdmRecvState::GROUP_BYTES);
// Expert 0's arrival check. It is the one expert with nothing to hide its wait behind: no cube can do
// anything between the last token of group 0 landing and group 0's first block starting. So its receive
// cores skip the shared atomic-add record -- 24 read-modify-writes queued on one 32B line -- and each
// writes a private slot instead, and AIC 0 folds the slots with one int8 matmul: the slots are the K
// axis of A, B is a constant all-ones tile, so C[m][n] is the byte sum of A's row m.
//
// A slot is a whole 512B fractal filled end to end with this launch's flag word. Filling it completely
// costs the writer nothing and buys two things: the fold needs no assumption about the fractal order
// (every byte is the same value, exactly the argument that lets B be all-ones), and the flag reaches
// *every* row of A, so the whole C tile carries the sum instead of only row 0. That is what makes the
// strided publish below possible -- with a 32B slot only C[0][0] is meaningful and all 47 readers end
// up polling that one word.
constexpr uint32_t FIRST_EXPERT_CORE_SLOT = Cam::FdmRecvState::MAX_CORES;
constexpr uint32_t FIRST_EXPERT_C0_BYTES = 32;
constexpr uint32_t FIRST_EXPERT_FRACTAL_BYTES = 512;
constexpr uint32_t FIRST_EXPERT_SLOT_BYTES = FIRST_EXPERT_FRACTAL_BYTES;
constexpr uint32_t FIRST_EXPERT_SLOT_INTS = FIRST_EXPERT_SLOT_BYTES / sizeof(int32_t);
constexpr uint32_t FIRST_EXPERT_MMA_M = 16;
constexpr uint32_t FIRST_EXPERT_MMA_N = 16;
constexpr uint32_t FIRST_EXPERT_MMA_K = FIRST_EXPERT_CORE_SLOT * FIRST_EXPERT_C0_BYTES;  // 768 int8 bytes
// Catlass hands a RowMajor layout's ldm straight to the fixpipe's dstStride, so one instruction can
// scatter the M equal rows of C onto M separate cache lines. Three such writes cover every reader of
// group 0 -- the 23 other cubes and the 24 vector cores that run the epilogue -- one line each, so the
// only two parties on a line are its reader and the fixpipe that is writing it anyway.
constexpr uint32_t FIRST_EXPERT_OUT_STRIDE_BYTES = Cam::FdmRecvState::SLOT_BYTES;
constexpr uint32_t FIRST_EXPERT_OUT_STRIDE_INTS = FIRST_EXPERT_OUT_STRIDE_BYTES / sizeof(int32_t);
constexpr uint32_t FIRST_EXPERT_OUT_TILES = 3;
constexpr uint32_t FIRST_EXPERT_SLOT_TOTAL = FIRST_EXPERT_OUT_TILES * FIRST_EXPERT_MMA_M;
// Cubes take slots [0, 24): slot 0 is AIC 0's own poll target, which no one else reads. The vector
// cores take the rest.
constexpr uint32_t FIRST_EXPERT_AIV_SLOT_BASE = FIRST_EXPERT_CORE_SLOT;
static_assert(FIRST_EXPERT_AIV_SLOT_BASE + FIRST_EXPERT_CORE_SLOT <= FIRST_EXPERT_SLOT_TOTAL,
              "first-expert output tiles must cover one slot per cube and per vector core");
static_assert(FIRST_EXPERT_SLOT_BYTES == Cam::FdmRecvState::SLOT_BYTES);
static_assert(FIRST_EXPERT_SLOT_TOTAL == Cam::FdmRecvState::OUT_SLOTS);
// BlockMmad owns L1 [0, 384KB); the fold borrows the tail for its record tile.
constexpr uint32_t FIRST_EXPERT_L1_OFFSET = 384 * 1024;
// BlockMmad spends 32KB of the 64KB L0B, so its upper half is free for the constant ones tile.
constexpr uint32_t FIRST_EXPERT_L0B_OFFSET = 2 * 128 * 128;
// BlockMmad owns l0AEventList[0] = 0, l0BEventList[0] = 2, l0CEventList[0] = 0, MTE1_M event 0. The
// fold borrows M_MTE1 event 0: it consumes the set BlockMmad left and re-arms it every round, so on
// exit there is exactly one outstanding set, the same as on entry.
constexpr int32_t FIRST_EXPERT_L0A_EVENT = 0;
// MTE1_M and FIX_M share id 1 because they never overlap: each wait retires before the next set.
constexpr int32_t FIRST_EXPERT_MTE1_M_EVENT = 1;
constexpr int32_t FIRST_EXPERT_FIX_M_EVENT = 1;
// FIX_S needs its own index: it is set in the same round as FIX_M and both are still outstanding when
// the next set runs, and an event index is a single flag register, so sharing would pair the two waits
// with the wrong sets and could let the scalar read pass before the fixpipe has written the sum.
constexpr int32_t FIRST_EXPERT_FIX_S_EVENT = 7;
constexpr int32_t FIRST_EXPERT_MTE2_MTE1_EVENT = 6;
// GetSystemCycle ticks at 50MHz here, so one tick is 20ns and the kernel-wide SLEEP_CYCLE of 25 ticks
// is 500ns. That is a long time to sit out when the 24 receive cores land within a few hundred
// nanoseconds of each other, and the backoff it buys is not needed on this path: the fold reads a
// region only the receive cores write, and every reader of the result owns its own line. So the
// first-expert loops use their own, much shorter gap.
constexpr int64_t FIRST_EXPERT_SPIN_TICKS = 10;  // 200ns
__aicore__ inline void FirstExpertSpin()
{
    int64_t start = AscendC::GetSystemCycle();
    int64_t elapsed = AscendC::GetSystemCycle() - start;
    while (elapsed < FIRST_EXPERT_SPIN_TICKS) {
        elapsed = AscendC::GetSystemCycle() - start;
    }
}
// Scratch for the vector arrival check. It sits near the top of UB, above everything RecvCoreFunc and
// RecvToken lay out, so it cannot collide with the per-stage buffers below it.
constexpr int64_t RECV_ARRIVE_GATHER_OFFSET = 176 * 1024;
constexpr int64_t RECV_ARRIVE_TMP_OFFSET = RECV_ARRIVE_GATHER_OFFSET + 512;
constexpr int64_t RECV_ARRIVE_SUM_OFFSET = RECV_ARRIVE_TMP_OFFSET + 512;
constexpr int64_t RECV_ARRIVE_TARGET_OFFSET = RECV_ARRIVE_SUM_OFFSET + 512;
constexpr int64_t RECV_ARRIVE_TSRC_OFFSET = RECV_ARRIVE_TARGET_OFFSET + 512;
// Scratch for the vector prefix scan and the pattern tensor that pulls it back out of the
// block-strided layout.
constexpr int64_t RECV_PREFIX_SCAN_OFFSET = RECV_ARRIVE_TSRC_OFFSET + 512;   // 2KB, EP64 worst case
constexpr int64_t RECV_PREFIX_DENSE_OFFSET = RECV_PREFIX_SCAN_OFFSET + 2048;  // 256B
constexpr int64_t RECV_PREFIX_PATTERN_OFFSET = RECV_PREFIX_DENSE_OFFSET + 256;  // 32B
constexpr int64_t LOOP_TMP_SIZE = 4096;
constexpr int32_t SUB_AIV_NUM = 2;
constexpr int32_t ODD_EVEN_BASE = 2;
constexpr int32_t BUFFER_NUM = 2;
constexpr int32_t GATHER_SECOND_NUM = 2;
constexpr int32_t MAX_OUT_BUFFER_NUM = 8;
constexpr int32_t UB_SIZE = 184 * 1024;
#define OPT_RANK_OFFSET 512

#define CEIL_UP(x) ((x + UB_ALIGN - 1) / UB_ALIGN * UB_ALIGN)
#define CEIL(x, y) (((x) + (y - 1)) / (y))
#define UB_BLOCK_SIZE (32)
#define TOKEN_FLAG_1 (0x55555555)
#define TOKEN_FLAG_2 (0x33333333)
#define V_TO_C_FLAG_1 (0x03030303)
#define V_TO_C_FLAG_2 (0x05050505)
#define CV_FLAG_INDEX 0
#define GROUP_ID_INDEX 1
#define PRE_COUNT_INDEX 2
#define SELF_COUNT_INDEX 3
#define TOTAL_COUNT_INDEX 4
// per-group barrier: send cores count themselves here once their group swiglu writes drained
#define SWIGLU_DONE_INDEX 5
#define GROUP_TOKEN_COUNT 3  // equal to SELF_COUNT_INDEX
#define GROUP_INFO_SIZE 32

using namespace Cam;
namespace Catlass::Gemm::Kernel {

template <TemplateMC2TypeClass, class BlockMmad_, class BlockEpilogue_, class BlockScheduler_,
          uint32_t WORKSPACE_STAGES_, class ElementGroupList_>
class GroupedMatmulSliceMPerTokenDequantSwigluQuantMultiStageWorkspace {
public:
    using BlockMmad = BlockMmad_;
    using ArchTag = typename BlockMmad::ArchTag;
    using L1TileShape = typename BlockMmad::L1TileShape;
    using ElementA = typename BlockMmad::ElementA;
    using LayoutA = typename BlockMmad::LayoutA;
    using ElementB = typename BlockMmad::ElementB;
    using LayoutB = typename BlockMmad::LayoutB;
    using ElementC = typename BlockMmad::ElementC;
    using LayoutC = typename BlockMmad::LayoutC;
    using ElementAccumulator = typename BlockMmad::ElementAccumulator;

    using BlockEpilogue = BlockEpilogue_;
    using ElementScale = typename BlockEpilogue::ElementRawScale;
    using LayoutScale = typename BlockEpilogue::LayoutScale;
    using ElementPerTokenScale = typename BlockEpilogue::ElementPerTokenScale;
    using LayoutPerTokenScale = typename BlockEpilogue::LayoutPerTokenScale;
    using ElementD = typename BlockEpilogue::ElementD;
    using LayoutD = typename BlockEpilogue::LayoutD;
    using EpilogueParams = typename BlockEpilogue::Params;

    using ElementDequantScale = typename BlockQuant<ArchTag>::ElementDequantScale;
    using LayoutDequantScale = typename BlockQuant<ArchTag>::LayoutDequantScale;
    using ElementOutput = typename BlockQuant<ArchTag>::ElementOutput;
    using LayoutOutput = typename BlockQuant<ArchTag>::LayoutOutput;

    using BlockScheduler = BlockScheduler_;
    using ElementGroupList = ElementGroupList_;

    using XType = ExpandXType;

    // Parameters structure
    struct Params {
        // Data members
        GemmCoord problemShape;
        uint32_t problemCount;
        __gm__ ElementGroupList_ *ptrGroupList;
        __gm__ ElementA *ptrA;
        LayoutA layoutA;
        __gm__ ElementB *ptrShareB;
        LayoutB layoutShareB;
        __gm__ ElementB *ptrB;
        LayoutB layoutB;
        __gm__ ElementScale *ptrShareScale;
        LayoutScale layoutShareScale;
        __gm__ ElementScale *ptrScale;
        LayoutScale layoutScale;
        __gm__ ElementPerTokenScale *ptrPerTokenScale;
        LayoutPerTokenScale layoutPerTokenScale;
        __gm__ ElementOutput *ptrOutput;
        LayoutOutput layoutOutput;
        __gm__ ElementDequantScale *ptrDequantScale;
        LayoutDequantScale layoutDequantScale;
        GM_ADDR ptrWorkspace;
        GM_ADDR gmX;
        GM_ADDR gmMoeSmoothScales;
        GM_ADDR gmShareSmoothScales;
        GM_ADDR gmexpertIds;
        GM_ADDR gmXActiveMask;
        GM_ADDR gmShareX1;
        GM_ADDR gmShareX1Scale;
        GM_ADDR gmShareSwigluOut;
        GM_ADDR gmShareX2;
        LayoutOutput layoutShareOutput;
        GM_ADDR gmShareX2Scale;
        GM_ADDR gmSwigluOut;

        GM_ADDR gmExpandIdx;
        GM_ADDR gmEpSendCount;
        GM_ADDR gmReserved;
        GM_ADDR gmExpertTokenNums;

        uint32_t epRankSize;
        uint32_t epRankId;
        uint32_t moeExpertNum;
        uint32_t moeExpertNumPerRank;
        uint32_t quantMode;
        uint32_t globalBs;
        uint32_t bs;
        uint32_t topK;
        uint32_t tokenLen;
        uint32_t shareN;
        // Methods
        CATLASS_DEVICE
        Params() {}

        CATLASS_DEVICE
        Params(GemmCoord problemShape_, uint32_t problemCount_, GM_ADDR ptrGroupList_, GM_ADDR ptrA_,
               LayoutA const &layoutA_, GM_ADDR ptrShareB_, LayoutB const &layoutShareB_, GM_ADDR ptrB_,
               LayoutB const &layoutB_, GM_ADDR ptrShareScale_, LayoutScale const &layoutShareScale_,
               GM_ADDR ptrScale_, LayoutScale const &layoutScale_, GM_ADDR ptrPerTokenScale_,
               LayoutPerTokenScale const &layoutPerTokenScale_, GM_ADDR ptrOutput_, LayoutOutput const &layoutOutput_,
               GM_ADDR ptrDequantScale_, LayoutDequantScale const &layoutDequantScale_, GM_ADDR ptrWorkspace_,
               GM_ADDR gmX_, GM_ADDR gmMoeSmoothScales_, GM_ADDR gmShareSmoothScales_, GM_ADDR gmexpertIds_,
               GM_ADDR gmExpandIdx_, GM_ADDR gmEpSendCount_, GM_ADDR gmXActiveMask_, GM_ADDR gmReserved_,
               GM_ADDR gmExpertTokenNums_, GM_ADDR gmShareX1_, GM_ADDR gmShareX1Scale_, GM_ADDR gmShareSwigluOut_,
               GM_ADDR gmShareX2_, LayoutOutput const &layoutShareOutput_, GM_ADDR gmShareX2Scale_,
               GM_ADDR gmSwigluOut_, const FusedDeepMoeInfo &fusedDeepMoeInfo)
            : problemShape(problemShape_),
              problemCount(problemCount_),
              ptrGroupList(reinterpret_cast<__gm__ ElementGroupList *>(ptrGroupList_)),
              ptrA(reinterpret_cast<__gm__ ElementA *>(ptrA_)),
              layoutA(layoutA_),
              ptrShareB(reinterpret_cast<__gm__ ElementB *>(ptrShareB_)),
              layoutShareB(layoutShareB_),
              ptrB(reinterpret_cast<__gm__ ElementB *>(ptrB_)),
              layoutB(layoutB_),
              ptrShareScale(reinterpret_cast<__gm__ ElementScale *>(ptrShareScale_)),
              layoutShareScale(layoutShareScale_),
              ptrScale(reinterpret_cast<__gm__ ElementScale *>(ptrScale_)),
              layoutScale(layoutScale_),
              ptrPerTokenScale(reinterpret_cast<__gm__ ElementPerTokenScale *>(ptrPerTokenScale_)),
              layoutPerTokenScale(layoutPerTokenScale_),
              ptrOutput(reinterpret_cast<__gm__ ElementOutput *>(ptrOutput_)),
              layoutOutput(layoutOutput_),
              ptrDequantScale(reinterpret_cast<__gm__ ElementDequantScale *>(ptrDequantScale_)),
              layoutDequantScale(layoutDequantScale_),
              ptrWorkspace(ptrWorkspace_),
              gmX(gmX_),
              gmMoeSmoothScales(gmMoeSmoothScales_),
              gmShareSmoothScales(gmShareSmoothScales_),
              gmexpertIds(gmexpertIds_),
              gmExpandIdx(gmExpandIdx_),
              gmEpSendCount(gmEpSendCount_),
              gmExpertTokenNums(gmExpertTokenNums_),
              gmXActiveMask(gmXActiveMask_),
              gmReserved(gmReserved_),
              gmShareX1(gmShareX1_),
              gmShareX1Scale(gmShareX1Scale_),
              gmShareSwigluOut(gmShareSwigluOut_),
              gmShareX2(gmShareX2_),
              layoutShareOutput(layoutShareOutput_),
              gmShareX2Scale(gmShareX2Scale_),
              gmSwigluOut(gmSwigluOut_),
              epRankSize(fusedDeepMoeInfo.epRankSize),
              epRankId(fusedDeepMoeInfo.epRankId),
              moeExpertNum(fusedDeepMoeInfo.moeExpertNum),
              moeExpertNumPerRank(fusedDeepMoeInfo.moeExpertNumPerRank),
              quantMode(fusedDeepMoeInfo.quantMode),
              globalBs(fusedDeepMoeInfo.globalBs),
              bs(fusedDeepMoeInfo.bs),
              topK(fusedDeepMoeInfo.k),
              tokenLen(fusedDeepMoeInfo.h),
              shareN(fusedDeepMoeInfo.shareGmm1HLen)
        {}
    };

    // Methods
    // Move a core's persistent state word through the DMA engine instead of scalar load/store.
    // The scalar path cleans and invalidates a whole 512B line per access. The slots are 128B
    // apart, so four cores share a line and take turns invalidating each other: every access pays
    // a full-line writeback plus a full-line refill, and the order depends on scheduling. DMA never
    // reads or dirties the core's cache, so the cores stop interfering with each other. The word
    // stays private to this core for the whole launch, so no other core can observe a transfer in
    // flight.
    CATLASS_DEVICE
    int32_t LoadStateSlotByDma(AscendC::GlobalTensor<int32_t> &stateTensor, uint64_t index)
    {
        auto readBuf = resource.ubBuf.template GetBufferByByte<int32_t>(STATE_SLOT_DMA_READ_UB_OFFSET);
        AscendC::DataCopyParams oneBlock{1U, 1U, 0U, 0U};
        AscendC::DataCopy(readBuf, stateTensor[index], oneBlock);
        AscendC::SetFlag<AscendC::HardEvent::MTE2_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE2_S>(0);
        return readBuf.GetValue(0);
    }

    CATLASS_DEVICE
    void StoreStateSlotByDma(AscendC::GlobalTensor<int32_t> &stateTensor, uint64_t index, int32_t value)
    {
        auto writeBuf = resource.ubBuf.template GetBufferByByte<int32_t>(STATE_SLOT_DMA_WRITE_UB_OFFSET);
        // The transfer is one 32B block because that is the smallest DMA granule. The slot only
        // uses its first word, so clear the rest rather than spilling stale staging data into it.
        for (uint32_t i = 0; i < INT32_COUNT_PER_BLOCK; ++i) {
            writeBuf.SetValue(static_cast<int64_t>(i), 0);
        }
        writeBuf.SetValue(0, value);
        AscendC::SetFlag<AscendC::HardEvent::S_MTE3>(0);
        AscendC::WaitFlag<AscendC::HardEvent::S_MTE3>(0);
        AscendC::DataCopyParams oneBlock{1U, 1U, 0U, 0U};
        AscendC::DataCopy(stateTensor[index], writeBuf, oneBlock);
        // The staging buffer is rewritten by the next swap on the scalar pipe, so wait for the
        // transfer to finish reading it before returning.
        AscendC::SetFlag<AscendC::HardEvent::MTE3_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE3_S>(0);
    }

    // Both of this core's state words travel in one 32B block, at words 0 and 1 of its own line.
    // Returns word 0 (dataState) in firstWord and word 1 (cvDataState) in secondWord.
    //
    // Read only, on purpose. This used to be a read-modify-write, which meant every launch paid for it
    // twice: once here at startup, and once per core on a 128B stride -- four cores to a 512B line, so
    // they took turns invalidating each other. The flip itself has not gone away; it moved to the end of
    // the launch, where the cores have already synchronised and nothing is waiting on it. The values
    // written are the same, into the same slot, so the per-launch flip count is unchanged and every
    // derived parity still lines up.
    CATLASS_DEVICE
    void LoadStatePairByDma(AscendC::GlobalTensor<int32_t> &stateTensor, uint64_t index,
                            int32_t &firstWord, int32_t &secondWord)
    {
        auto readBuf = resource.ubBuf.template GetBufferByByte<int32_t>(STATE_SLOT_DMA_READ_UB_OFFSET);
        AscendC::DataCopyParams oneBlock{1U, 1U, 0U, 0U};
        AscendC::DataCopy(readBuf, stateTensor[index], oneBlock);
        AscendC::SetFlag<AscendC::HardEvent::MTE2_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE2_S>(0);
        firstWord = readBuf.GetValue(0);
        secondWord = readBuf.GetValue(1);
    }

    // Publish the next launch's parity: write back the inverse of the pair this core read at startup,
    // word for word, and clear the rest of the block so the staging buffer cannot spill stale bytes into
    // the line. This is the write end of LoadStatePairByDma and must be called exactly once per core.
    CATLASS_DEVICE
    void StoreStatePairFlippedByDma(AscendC::GlobalTensor<int32_t> &stateTensor, uint64_t index,
                                    int32_t firstWord, int32_t secondWord)
    {
        auto writeBuf = resource.ubBuf.template GetBufferByByte<int32_t>(STATE_SLOT_DMA_WRITE_UB_OFFSET);
        writeBuf.SetValue(0, (firstWord == 0) ? 1 : 0);
        writeBuf.SetValue(1, (secondWord == 0) ? 1 : 0);
        for (uint32_t i = 2; i < INT32_COUNT_PER_BLOCK; ++i) {
            writeBuf.SetValue(static_cast<int64_t>(i), 0);
        }
        AscendC::SetFlag<AscendC::HardEvent::S_MTE3>(0);
        AscendC::WaitFlag<AscendC::HardEvent::S_MTE3>(0);
        AscendC::DataCopyParams oneBlock{1U, 1U, 0U, 0U};
        AscendC::DataCopy(stateTensor[index], writeBuf, oneBlock);
        // The staging buffer is rewritten later on the scalar pipe, so wait for the transfer to finish
        // reading it before returning.
        AscendC::SetFlag<AscendC::HardEvent::MTE3_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE3_S>(0);
    }

    CATLASS_DEVICE
    int32_t FlipStateSlotByDma(AscendC::GlobalTensor<int32_t> &stateTensor, uint64_t index)
    {
        int32_t value = LoadStateSlotByDma(stateTensor, index);
        StoreStateSlotByDma(stateTensor, index, (value == 0) ? 1 : 0);
        return value;
    }

    CATLASS_DEVICE
    GroupedMatmulSliceMPerTokenDequantSwigluQuantMultiStageWorkspace()
    {
        aiCoreGroupNum = AscendC::GetBlockNum();
        subBlockNum = AscendC::GetSubBlockNum();
        aiCoreGroupIdx = AscendC::GetBlockIdx() / subBlockNum;
        aicNum = aiCoreGroupNum;
        aivNum = aiCoreGroupNum * SUB_AIV_NUM; // 1C2V
        if ASCEND_IS_AIC {
            aicIdx = AscendC::GetBlockIdx();
        }
        if ASCEND_IS_AIV {
            aivIdx = AscendC::GetBlockIdx();
        }
        winContext_ = (__gm__ HcclOpResParam *)AscendC::GetHcclContext<AscendC::HCCL_GROUP_ID_0>();
        statusDataSpaceGm = (GM_ADDR)(winContext_->localWindowsExp);
        if ASCEND_IS_AIV {
            compCoreNum = aiCoreGroupNum;
            isCompCore = true;
            compCoreIdx = aiCoreGroupIdx;
        }
        if constexpr ((EXEC_FLAG & EXEC_FLAG_DEEP_FUSE) == 0) {
            return ;
        }

        recvCoreNum = aiCoreGroupNum;
        sendCoreNum = aiCoreGroupNum;
        if constexpr (EXEC_FLAG & EXEC_FLAG_SHARED_EXPERT) {
            shareQuantCoreNum = recvCoreNum;
        }

        AscendC::GlobalTensor<int32_t> selfDataStatusTensor;
        selfDataStatusTensor.SetGlobalBuffer((__gm__ int32_t *)(statusDataSpaceGm + STATE_WIN_OFFSET));
        if ASCEND_IS_AIC {
            aicStateGlobalCoreIdx = AIC_STATE_BASE_INTS + aicIdx * AIC_STATE_SLOT_INTS;
            cvDataState = FlushAndSpinValue<int32_t>(selfDataStatusTensor, aicStateGlobalCoreIdx);
            vToCFlag = (cvDataState == 0) ? V_TO_C_FLAG_1 : V_TO_C_FLAG_2;
        }
        if ASCEND_IS_AIV {
            isRecvCore = ((aivIdx % ODD_EVEN_BASE) == 0);
            recvCoreIdx = aiCoreGroupIdx;
            isSendCore = ((aivIdx % ODD_EVEN_BASE) == 1);
            sendCoreIdx = aiCoreGroupIdx;
            if constexpr (EXEC_FLAG & EXEC_FLAG_SHARED_EXPERT) {
                isShareQuantCore = isRecvCore;
                shareQuantCoreIdx = recvCoreIdx;
            }
            aivStateGlobalCoreIdx = aivNum + aicNum + aivIdx;

            // Window half/band selector of the dispatch side: statically 0 (the combine side
            // is statically 1, see CamMoeDistributeCombine::Init). The removed read+flip here
            // and the combiner's own read+flip hit the SAME 900KB cell twice per launch, so
            // the net effect was already "dispatch 0 / combine 1" with a zero-initialized
            // window - just at the cost of two extra GM read/write+DCCI round trips per AIV
            // and a dependency on the cell's leftover value. The two flips must go as a PAIR:
            // removing only one would flip the cell once per launch, alternating the window
            // halves across layers and racing a slow rank's layer-N combine reads against a
            // fast rank's layer-N+1 dispatch writes. The 256KB self-state flip in
            // AivInitState is untouched: it selects the per-launch flag values (tokenFlag /
            // sumTarget) that keep RecvCount/RecvToken from passing on last launch's stale
            // token-count blocks.
            dataState = 0;
            cvDataState = FlushAndSpinValue<int32_t>(selfDataStatusTensor, aivStateGlobalCoreIdx * UB_ALIGN);
            vToCFlag = (cvDataState == 0) ? V_TO_C_FLAG_1 : V_TO_C_FLAG_2;
        }
    }

    template <int32_t CORE_TYPE = g_coreType>
    CATLASS_DEVICE void operator()(Params const &params);

    __aicore__ inline void WaitGroupTokenNumReady(AscendC::GlobalTensor<int32_t>& groupTokenNumStateTensor,
                                                  uint32_t expected)
    {
        bool tokenNumReady = false;
        while (!tokenNumReady) {
            tokenNumReady = FlushAndGetValue<int32_t>(groupTokenNumStateTensor, 0) ==
                            static_cast<int32_t>(expected);
            if (!tokenNumReady) {
                SPIN_WAIT_CYCLES();
            }
        }
    }

    // Byte sum one launch's complete set of first-expert slots adds up to. C[m][n] is the sum of A's
    // row m, and a slot is one 16x32B fractal, so a slot puts FIRST_EXPERT_C0_BYTES -- not its whole
    // FIRST_EXPERT_SLOT_BYTES -- on any single row: the other 15/16 of it lands on the other 15 rows,
    // which is the whole point of filling the slot. So the target is K bytes of the flag byte, and each
    // core contributes one C0 of it. vToCFlag repeats that byte in all four of its bytes, so the target
    // differs between the two launches and a slot left by the previous one can never help reach this
    // one's. The cleared region contributes zero, so the sum only ever climbs towards the target.
    __aicore__ inline int32_t FirstExpertTarget(uint32_t coreNumPerGroup) const
    {
        return static_cast<int32_t>(coreNumPerGroup * FIRST_EXPERT_C0_BYTES *
                                    static_cast<uint32_t>(vToCFlag & 0xFF));
    }

    // B never changes and every one of its bytes is 1, so its fractal order cannot affect the sum.
    // blockNum must be set: each repeat writes blockNum * 512B into L0B, so the default 0 writes
    // nothing and the byte sum could never reach the target. One 512B block per repeat over
    // FIRST_EXPERT_CORE_SLOT repeats is the whole K tile. The instruction retires on PIPE_MTE1;
    // PIPE_ALL drains it before Mmad reads L0B. The base is 512B-aligned (L0B offset 32KB).
    CATLASS_DEVICE
    void FillFirstExpertOnes(AscendC::LocalTensor<int8_t> &l0Ones)
    {
        AscendC::InitConstValueParams<int16_t> onesParams;
        onesParams.repeatTimes = static_cast<uint16_t>(FIRST_EXPERT_CORE_SLOT);
        onesParams.blockNum = 1;
        onesParams.dstGap = 0;
        onesParams.initValue = 0x0101;
        AscendC::InitConstValue(l0Ones.template ReinterpretCast<int16_t>(), onesParams);
        AscendC::PipeBarrier<PIPE_ALL>();
    }

    // One fold round: load the slots, sum them, and publish one line per reader. Returns whether the
    // byte sum has reached this launch's target. FIX_M is waited before return, so the next round's
    // Mmad cannot overwrite L0C until this round's fixpipe has finished.
    CATLASS_DEVICE
    bool FirstExpertFoldRound(AscendC::LocalTensor<int8_t> &l1Records, AscendC::LocalTensor<int8_t> &l0Records,
                              AscendC::LocalTensor<int8_t> &l0Ones, AscendC::LocalTensor<int32_t> &l0Sum,
                              AscendC::GlobalTensor<int8_t> &gmRecords, AscendC::GlobalTensor<int32_t> &gmOut,
                              layout::zN &layoutRecordsL1, layout::zZ &layoutRecordsL0, layout::zN &layoutCInL0,
                              layout::RowMajor &layoutCInGm, typename BlockMmad::CopyL1ToL0A &copyL1ToL0A,
                              typename BlockMmad::CopyL0CToGm &copyL0CToGm, AscendC::MmadParams &mmadParams,
                              int32_t target)
    {
        // The slots are whole fractals laid back to back, so the record load is one flat copy. A 32B
        // slot would need a strided descriptor to drop each record on row 0 of its fractal, and would
        // leave the other 15 rows holding whatever was in L1.
        constexpr uint32_t RECORD_ELEMENTS = FIRST_EXPERT_CORE_SLOT * FIRST_EXPERT_SLOT_BYTES;
        AscendC::DataCopy(l1Records, gmRecords, RECORD_ELEMENTS);
        AscendC::SetFlag<AscendC::HardEvent::MTE2_MTE1>(FIRST_EXPERT_MTE2_MTE1_EVENT);
        AscendC::WaitFlag<AscendC::HardEvent::MTE2_MTE1>(FIRST_EXPERT_MTE2_MTE1_EVENT);
        AscendC::WaitFlag<AscendC::HardEvent::M_MTE1>(FIRST_EXPERT_L0A_EVENT);
        copyL1ToL0A(l0Records, l1Records, layoutRecordsL0, layoutRecordsL1);
        AscendC::SetFlag<AscendC::HardEvent::MTE1_M>(FIRST_EXPERT_MTE1_M_EVENT);
        AscendC::WaitFlag<AscendC::HardEvent::MTE1_M>(FIRST_EXPERT_MTE1_M_EVENT);
        AscendC::Mmad(l0Sum, l0Records, l0Ones, mmadParams);
        AscendC::SetFlag<AscendC::HardEvent::M_MTE1>(FIRST_EXPERT_L0A_EVENT);
        AscendC::SetFlag<AscendC::HardEvent::M_FIX>(FIRST_EXPERT_FIX_M_EVENT);
        AscendC::WaitFlag<AscendC::HardEvent::M_FIX>(FIRST_EXPERT_FIX_M_EVENT);
        // One tile per group of FIRST_EXPERT_MMA_M readers. All tiles read the same L0C and the
        // flags below order the whole FIX pipe, so they need no per-tile synchronisation.
        for (uint32_t tile = 0; tile < FIRST_EXPERT_OUT_TILES; ++tile) {
            copyL0CToGm(gmOut[tile * FIRST_EXPERT_MMA_M * FIRST_EXPERT_OUT_STRIDE_INTS], l0Sum,
                        layoutCInGm, layoutCInL0, 0);
        }
        // Two dependencies leave the fixpipe and they need different flags. FIX_M guards L0C against
        // the next round's Mmad; FIX_S orders the scalar read below behind this round's GM writes.
        // A PIPE_ALL would cover both but drains MTE2/MTE1/M as well, which is most of the round.
        AscendC::SetFlag<AscendC::HardEvent::FIX_S>(FIRST_EXPERT_FIX_S_EVENT);
        AscendC::SetFlag<AscendC::HardEvent::FIX_M>(FIRST_EXPERT_FIX_M_EVENT);
        AscendC::WaitFlag<AscendC::HardEvent::FIX_S>(FIRST_EXPERT_FIX_S_EVENT);
        // Slot 0 is this core's own: it is published like the rest, but nobody else polls it.
        int32_t sum = FlushAndGetValue<int32_t>(gmOut, 0);
        // Retire the FIX_M side before the loop head, where the next round's Mmad overwrites L0C.
        AscendC::WaitFlag<AscendC::HardEvent::FIX_M>(FIRST_EXPERT_FIX_M_EVENT);
        return sum == target;
    }

    // Fold the per-core first-expert slots with one int8 matmul, then publish the result into one
    // private line per reader. A's K axis is the 24 slots (32B of K each, zN order), B is a constant
    // all-ones tile, so C[m][n] is the byte sum of A's row m -- and because every byte of a slot is the
    // same flag byte, every row of A holds the same bytes and all of C carries the same sum. Three
    // strided fixpipe writes then spread that one value over FIRST_EXPERT_SLOT_TOTAL cache lines.
    CATLASS_DEVICE
    void FirstExpertFoldAndPublish(uint32_t coreNumPerGroup)
    {
        auto layoutRecordsL1 = layout::zN::MakeLayout<int8_t>(FIRST_EXPERT_MMA_M, FIRST_EXPERT_MMA_K);
        auto layoutRecordsL0 = layout::zZ::MakeLayout<int8_t>(FIRST_EXPERT_MMA_M, FIRST_EXPERT_MMA_K);
        auto layoutCInL0 = layout::zN::MakeLayoutInL0C(MakeCoord(FIRST_EXPERT_MMA_M, FIRST_EXPERT_MMA_N));
        // ldm is the row stride, not the row length: catlass passes it to the fixpipe as dstStride, so
        // the M rows land FIRST_EXPERT_OUT_STRIDE_BYTES apart. Only nSize bytes of each row are written,
        // so this costs no extra write bandwidth over the packed layout -- it just spreads it.
        auto layoutCInGm = layout::RowMajor(FIRST_EXPERT_MMA_M, FIRST_EXPERT_MMA_N,
                                            static_cast<int64_t>(FIRST_EXPERT_OUT_STRIDE_INTS));

        auto l1Records = resource.l1Buf.template GetBufferByByte<int8_t>(FIRST_EXPERT_L1_OFFSET);
        auto l0Records = resource.l0ABuf.template GetBufferByByte<int8_t>(0);
        auto l0Ones = resource.l0BBuf.template GetBufferByByte<int8_t>(FIRST_EXPERT_L0B_OFFSET);
        auto l0Sum = resource.l0CBuf.template GetBufferByByte<int32_t>(0);
        FillFirstExpertOnes(l0Ones);

        AscendC::GlobalTensor<int8_t> gmRecords;
        gmRecords.SetGlobalBuffer((__gm__ int8_t *)(statusDataSpaceGm + Cam::FdmRecvState::ACK_BASE),
                                  FIRST_EXPERT_CORE_SLOT * FIRST_EXPERT_SLOT_BYTES);
        AscendC::GlobalTensor<int32_t> gmOut;
        gmOut.SetGlobalBuffer((__gm__ int32_t *)(statusDataSpaceGm + Cam::FdmRecvState::OUT_BASE),
                              FIRST_EXPERT_SLOT_TOTAL * FIRST_EXPERT_OUT_STRIDE_INTS);

        const int32_t target = FirstExpertTarget(coreNumPerGroup);
        typename BlockMmad::CopyL1ToL0A copyL1ToL0A;
        typename BlockMmad::CopyL0CToGm copyL0CToGm;
        AscendC::MmadParams mmadParams;
        mmadParams.m = FIRST_EXPERT_MMA_M;
        mmadParams.n = FIRST_EXPERT_MMA_N;
        mmadParams.k = FIRST_EXPERT_MMA_K;
        mmadParams.unitFlag = 0;
        mmadParams.cmatrixInitVal = true;

        // This Mmad carries no unit flag, so it takes no part in BlockMmad's implicit Mmad/fixpipe
        // tracking. Event 0 belongs to BlockMmad (its destructor waits on it), so drain through event 1:
        // the FIX pipe retires this after every earlier fixpipe instruction, which is what keeps a
        // still-reading fixpipe from losing the L0C the first Mmad below overwrites.
        AscendC::SetFlag<AscendC::HardEvent::FIX_M>(FIRST_EXPERT_FIX_M_EVENT);
        AscendC::WaitFlag<AscendC::HardEvent::FIX_M>(FIRST_EXPERT_FIX_M_EVENT);

        bool arrived = false;
        while (!arrived) {
            arrived = FirstExpertFoldRound(l1Records, l0Records, l0Ones, l0Sum, gmRecords, gmOut,
                                           layoutRecordsL1, layoutRecordsL0, layoutCInL0, layoutCInGm,
                                           copyL1ToL0A, copyL0CToGm, mmadParams, target);
            if (!arrived) {
                FirstExpertSpin();
            }
        }
        // Read the token count only after all notifications have arrived.
        firstExpertTokenCount = FirstExpertTokenCount(0);
    }

    // Wait for the folded byte sum to appear on this core's own slot. The plain spin is enough here:
    // every reader owns a line and the only other party touching it is the fold's fixpipe, which rewrites
    // it once per round anyway. A shared sum would need the readers to back off instead, or they would
    // keep taking exclusive ownership of the line away from the core that is producing it.
    CATLASS_DEVICE
    void WaitFirstExpertSlot(uint32_t slot, uint32_t coreNumPerGroup)
    {
        AscendC::GlobalTensor<int32_t> slotTensor;
        slotTensor.SetGlobalBuffer((__gm__ int32_t *)(statusDataSpaceGm + Cam::FdmRecvState::OUT_BASE +
                                                      static_cast<uint64_t>(slot) *
                                                          FIRST_EXPERT_OUT_STRIDE_BYTES),
                                   FIRST_EXPERT_OUT_STRIDE_INTS);
        const int32_t target = FirstExpertTarget(coreNumPerGroup);
        bool ready = false;
        while (!ready) {
            ready = FlushAndGetValue<int32_t>(slotTensor, 0) == target;
            if (!ready) {
                FirstExpertSpin();
            }
        }
    }

    // Group 0's token total. Nothing has to publish it: RecvCount's record already carries the expert
    // total at a fixed word and is already replicated once per receive core, so each reader takes its own
    // copy and no two share a line. The record is written before any arrival flag and the fold's sum can
    // only reach its target after every core's flag has landed, so a reader that has seen the target has
    // seen the record. This also means the group-0 notify no longer needs to carry a count at all, which
    // is what lets the slot be pure flag bytes.
    __aicore__ inline uint32_t FirstExpertTokenCount(uint32_t coreIdx)
    {
        AscendC::GlobalTensor<int32_t> recordTensor;
        recordTensor.SetGlobalBuffer((__gm__ int32_t *)(gmReserved_ + RECV_PREFIX_COPY_BASE +
                                                        static_cast<uint64_t>(coreIdx) *
                                                            RECV_PREFIX_COPY_STRIDE),
                                     RECV_PREFIX_COPY_STRIDE / sizeof(int32_t));
        return static_cast<uint32_t>(FlushAndGetValue<int32_t>(recordTensor, RECV_PREFIX_TOTAL_INDEX));
    }

    // Cross-core barrier at the dequant -> quant boundary of one group. The quant tiles read
    // swiglu-output rows written by ALL compute cores, and the quant's x2/x2Scale output
    // overwrites x1/x1Scale rows that this group's MMADs have already consumed, so every core
    // must have drained its group MTE3 writes before any core starts quantizing. Since
    // compCoreIdx is index-aligned with the AIC cores, all send cores being done with the
    // group's dequant also implies all AIC cores are done with the group's MMADs (x1 fully
    // consumed).
    // Channel design (WaitDispatch-style partitioned read/write, to avoid many cores
    // hammering one shared counter line):
    // - every send core owns ONE 128B slot holding its float event counter (events are
    //   completed in order: shared dequant = 1, routed group g = g + 2). Notifying is a
    //   single scalar write + DCCI flush of its OWN line - no atomics, no UB staging, no
    //   pipe barriers, and no cross-core line thrash.
    // - the consumer polls ALL slots in one strided MTE2 (32B block per slot) + GatherMask,
    //   clamps counter-target into {0,1} and Sums - one poll checks every producer, and the
    //   poll reads through L2 (MTE2) instead of per-line DCCI, so 24 waiters do not
    //   invalidate each other's lines. SPIN_WAIT_CYCLES backs off between polls.
    // - the slots are zeroed once per launch by recv core 0 at the top of RecvCoreFunc,
    //   which strictly precedes the first possible producer write (any write needs the
    //   AIC's group-0 MMADs, which need recv core 0's group-0 notify).
    // - shallow fuse: every AIV runs CompCoreFunc with identical trip counts, so the consumer
    //   side barriers with SyncAll (the notify side is a no-op).
    CATLASS_DEVICE
    void NotifySendCoreDone(uint32_t eventSeq, int64_t notifyDoneUbOffset)
    {
        if constexpr ((EXEC_FLAG & EXEC_FLAG_DEEP_FUSE) == 0) {
            return;  // shallow fuse: the consumer side barriers with SyncAll instead
        }
        // Broadcast to this producer's row: one contiguous async MTE3 write of 24 private
        // cells (all 8 floats = eventSeq, so the consumer can clamp the whole 768B
        // without extracting). The caller drained the group's MTE3 stores first and the
        // MTE3 pipe is FIFO, so the counter only becomes visible after the data. No DCCI,
        // no atomics; the trailing MTE3 pipe barrier just protects the scratch reuse (the
        // old MTE3_S event pair gated only the S pipe while the next restage runs on V,
        // and event 0 of MTE3_S is a handoff channel in this core's quant path, so the
        // drain was never guaranteed). The value
        // is an integer-valued float (1.0, 2.0, ...) - exact for small counters, and float
        // is the only type the arch's Sum/GatherMask/compare-mask path all agree on.
        AscendC::LocalTensor<float> notifyTensor =
            resource.ubBuf.template GetBufferByByte<float>(notifyDoneUbOffset);
        // The LAST send core doubles its staging and broadcast: one contiguous 1536B
        // DataCopy covers its own swiglu-done row AND the 25th publish row behind it
        // (row NOTIFY_PUBLISH_ROW_INDEX is adjacent, same 24 cells, same value), so the
        // per-group currentM row-publish flag goes out on the same single MTE3 op - and
        // the shared expert's event-1 announce merely parks a 1.0 there, which can never
        // satisfy a routed group's target (g + 2 >= 2).
        const bool isPublishCore = (aiCoreGroupIdx == aiCoreGroupNum - 1);
        const uint32_t publishCells = isPublishCore ? 2 : 1;
        AscendC::Duplicate<float>(notifyTensor, static_cast<float>(static_cast<int32_t>(eventSeq)),
                                  publishCells * NOTIFY_TABLE_CELLS * INT32_COUNT_PER_BLOCK);
        AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(V_MTE3_STAGING_DRAIN_EVENT_ID);
        AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(V_MTE3_STAGING_DRAIN_EVENT_ID);
        AscendC::GlobalTensor<float> rowTensor;
        rowTensor.SetGlobalBuffer((__gm__ float *)(statusDataSpaceGm + SEND_DONE_TABLE_OFFSET) +
                                  static_cast<uint64_t>(aiCoreGroupIdx) * NOTIFY_TABLE_ROW_STRIDE);
        AscendC::DataCopy(rowTensor, notifyTensor,
                          publishCells * NOTIFY_TABLE_CELLS * INT32_COUNT_PER_BLOCK);
        AscendC::PipeBarrier<PIPE_MTE3>();
    }

    // UB scratch of the deep-fuse swiglu-done wait: this consumer's PRIVATE status column
    // (one 32B float block per producer, never read by any other core) plus the clamp,
    // gather and sum scratch behind it, and the GM column it polls. Filled once by
    // InitSwigluDoneWaitScratch, consumed on every round by PollSwigluDoneTable.
    struct SwigluDoneWaitScratch {
        AscendC::LocalTensor<float> statusTensor;
        AscendC::LocalTensor<float> gatherTensor;
        AscendC::LocalTensor<float> sumTensor;
        AscendC::LocalTensor<uint32_t> gatherTmpTensor;
        AscendC::LocalTensor<uint8_t> sumTmpTensor;
        AscendC::GlobalTensor<float> colTensor;
    };

    CATLASS_DEVICE
    void WaitSendCoresDone(uint32_t eventSeq, int64_t waitUbOffset)
    {
        if constexpr ((EXEC_FLAG & EXEC_FLAG_DEEP_FUSE) == 0) {
            AscendC::PipeBarrier<PIPE_ALL>();
            // Only AIVs reach the per-group quantization barrier. The AICs join the mixed
            // barrier at the end of GMM1.
            AscendC::SyncAll<true>();
            AscendC::PipeBarrier<PIPE_ALL>();
            return;
        }
        WaitSendCoresDoneDeepFuse(eventSeq, waitUbOffset);
    }

    CATLASS_DEVICE
    void WaitSendCoresDoneDeepFuse(uint32_t eventSeq, int64_t waitUbOffset)
    {
        SwigluDoneWaitScratch scratch;
        InitSwigluDoneWaitScratch(scratch, waitUbOffset);
        PollSwigluDoneTable(scratch, eventSeq);
    }

    CATLASS_DEVICE
    void InitSwigluDoneWaitScratch(SwigluDoneWaitScratch &scratch, int64_t waitUbOffset)
    {
        uint32_t coreCount = aiCoreGroupNum;
        int64_t subUbOffset = waitUbOffset;
        // status: this consumer's PRIVATE column - one 32B float block per producer
        // (24 blocks, 768B), never read by any other core; then the clamp scratch.
        scratch.statusTensor = resource.ubBuf.template GetBufferByByte<float>(subUbOffset);
        subUbOffset += coreCount * INT32_COUNT_PER_BLOCK * sizeof(int32_t);
        scratch.gatherTensor = resource.ubBuf.template GetBufferByByte<float>(subUbOffset);
        subUbOffset += coreCount * sizeof(float);
        scratch.sumTensor = resource.ubBuf.template GetBufferByByte<float>(subUbOffset);
        subUbOffset += INT32_COUNT_PER_BLOCK * sizeof(int32_t);
        scratch.gatherTmpTensor = resource.ubBuf.template GetBufferByByte<uint32_t>(subUbOffset);
        subUbOffset += INT32_COUNT_PER_BLOCK * sizeof(int32_t);
        scratch.sumTmpTensor = resource.ubBuf.template GetBufferByByte<uint8_t>(subUbOffset);

        scratch.gatherTmpTensor.SetValue(0, 1);
        scratch.colTensor.SetGlobalBuffer((__gm__ float *)(statusDataSpaceGm + SEND_DONE_TABLE_OFFSET) +
                                          static_cast<uint64_t>(aiCoreGroupIdx) * INT32_COUNT_PER_BLOCK);
    }

    // The deep-fuse swiglu-done poll itself (see the channel design above NotifySendCoreDone):
    // one strided MTE2 refreshes the private status column, GatherMask packs it, a single Mins
    // cap clamps every producer's counter at eventSeq and Sum counts. SPIN_WAIT_CYCLES backs
    // off between polls.
    CATLASS_DEVICE
    void PollSwigluDoneTable(SwigluDoneWaitScratch &scratch, uint32_t eventSeq)
    {
        uint32_t coreCount = aiCoreGroupNum;
        // one 32B block per producer cell: blockLen = 1 block, 23 blocks of gap = 768B period
        AscendC::DataCopyParams intriParams{static_cast<uint16_t>(coreCount), 1,
                                            NOTIFY_TABLE_ROW_STRIDE / INT32_COUNT_PER_BLOCK - 1, 0};
        AscendC::SumParams sumParams{1, coreCount, coreCount};
        uint32_t mask = 1;
        uint64_t rsvdCnt = 0;
        // Count via a single Mins cap: every producer contributes min(v, eventSeq), so the
        // sum hits coreCount * eventSeq iff EVERY producer reached eventSeq - a producer
        // running ahead contributes exactly eventSeq (never more, no accumulation), one
        // still behind contributes < eventSeq, and garbage inflation is capped too. All
        // values are small integers (<= ~1k), exact in float.
        float target = static_cast<float>(static_cast<int32_t>(eventSeq));
        float sumTarget = target * static_cast<float>(static_cast<int32_t>(coreCount));
        AscendC::SetFlag<AscendC::HardEvent::S_V>(0);
        AscendC::WaitFlag<AscendC::HardEvent::S_V>(0);
        bool allCoresDone = false;
        while (!allCoresDone) {
            AscendC::DataCopy(scratch.statusTensor, scratch.colTensor, intriParams);
            AscendC::SetFlag<AscendC::HardEvent::MTE2_V>(0);
            AscendC::WaitFlag<AscendC::HardEvent::MTE2_V>(0);
            AscendC::GatherMask(scratch.gatherTensor, scratch.statusTensor, scratch.gatherTmpTensor,
                                true, mask, {1, static_cast<uint16_t>(coreCount), 1, 0}, rsvdCnt);
            AscendC::PipeBarrier<PIPE_V>();
            // single-op compare: cap every counter at eventSeq, the sum does the counting
            AscendC::Mins(scratch.gatherTensor, scratch.gatherTensor, target, coreCount);
            AscendC::PipeBarrier<PIPE_V>();
            AscendC::Sum(scratch.sumTensor, scratch.gatherTensor, scratch.sumTmpTensor, sumParams);
            AscendC::SetFlag<AscendC::HardEvent::V_S>(0);
            AscendC::WaitFlag<AscendC::HardEvent::V_S>(0);
            allCoresDone = scratch.sumTensor.GetValue(0) >= sumTarget;
            if (!allCoresDone) {
                SPIN_WAIT_CYCLES();
            }
        }
    }

    // Base of the gmm2 currentM table inside the expanded groupList workspace region:
    // right after the localExpertNum int64 entries (kept for shallow mode), aligned to the
    // host's GM region granularity. Keep in sync with the host's groupListSize.
    CATLASS_DEVICE
    __gm__ int32_t *Gmm2GroupMTable(__gm__ ElementGroupList *groupListGm)
    {
        uint64_t entries = (static_cast<uint64_t>(localExpertNum) * sizeof(int64_t) +
                            GROUP_LIST_REGION_ALIGN - 1) / GROUP_LIST_REGION_ALIGN * GROUP_LIST_REGION_ALIGN;
        return reinterpret_cast<__gm__ int32_t *>(
            reinterpret_cast<__gm__ uint8_t *>(groupListGm) + entries);
    }

    // ---- gmm2 moving forward: per-group "quant done" notifications ----
    // The quant workers (send cores for Version A, recv cores for Version B - aiCoreGroupNum
    // either way) atomic-add 1 to the group's slot after their quant output for the group has
    // been fully written; gmm2's AIC waits for the full count before the group's MMADs. The
    // slots are zeroed at the END of the previous launch by the gmm2 kernel's LateStateCleanup:
    // the state window is persistent, so that zero is still standing when this launch's first
    // add runs - which spares AIC 0's head the localExpertNum+1 scalar DCCI round trips the
    // launch-start zero used to pay in front of the first-expert fold and the shared GEMM.

    CATLASS_DEVICE
    void NotifyGmm2QuantDone(uint32_t slotIdx, int64_t notifyUbOffset)
    {
        if constexpr (!GMM2_MOVING_FORWARD || ((EXEC_FLAG & EXEC_FLAG_DEEP_FUSE) == 0)) {
            return;  // only the deep-fuse gmm2-moving-forward path notifies
        }
        AscendC::LocalTensor<int32_t> notifyTensor =
            resource.ubBuf.template GetBufferByByte<int32_t>(notifyUbOffset);
        for (uint32_t field = 0; field < INT32_COUNT_PER_BLOCK; ++field) {
            notifyTensor.SetValue(field, 0);
        }
        notifyTensor.SetValue(0, 1);
        AscendC::SetFlag<AscendC::HardEvent::S_MTE3>(0);
        AscendC::WaitFlag<AscendC::HardEvent::S_MTE3>(0);
        AscendC::PipeBarrier<PIPE_ALL>();
        AscendC::GlobalTensor<int32_t> slotTensor;
        slotTensor.SetGlobalBuffer((__gm__ int32_t *)(statusDataSpaceGm + NOTIFY_GMM2_SOFT_SYNC_OFFSET));
        AscendC::SetAtomicAdd<int32_t>();
        AscendC::DataCopy(slotTensor[slotIdx * NOTIFY_GMM2_SLOT_STRIDE], notifyTensor,
                          INT32_COUNT_PER_BLOCK);
        AscendC::SetAtomicNone();
        // No trailing barrier: the caller drained this group's stores before notifying, the
        // atomic add is queued behind them in MTE3 order, and the waiter polls with DCCI -
        // a producer-side PipeBarrier would only stall the quant worker.
    }

    // Distribute the [rows, nOut] swiglu-quant blocks over the compute cores (rotation cursor
    // startCoreIdx, advanced by the blocks served) and run them through blockQuant.
    // singleAiv = true: one AIV covers a whole quantRowOnce-row block on its own (deep fuse);
    // otherwise the block is doubled and its two tiles are split between the two subblocks
    // (shallow fuse).
    CATLASS_DEVICE
    void RunSwigluQuantBlocks(BlockQuant<ArchTag> &blockQuant, uint32_t rows, uint32_t nOut,
                              uint32_t quantRowOnce, bool singleAiv, uint32_t coreIdx,
                              uint32_t &startCoreIdx)
    {
        MatrixCoord quantShape(rows, nOut);
        MatrixCoord quantBlockShape(
            (uint16_t)(singleAiv ? quantRowOnce : subBlockNum * quantRowOnce), nOut);
        Epilogue::Tile::EpilogueHorizontalTileSwizzle quantSwizzle(quantShape, quantBlockShape);
        uint32_t coreLoops = quantSwizzle.GetLoops();
        uint32_t startLoopIdx =
            ((coreIdx < startCoreIdx) ? (coreIdx + aiCoreGroupNum) : coreIdx) - startCoreIdx;
        for (uint32_t loopIdx = startLoopIdx; loopIdx < coreLoops; loopIdx += aiCoreGroupNum) {
            auto blockCoord = quantSwizzle.GetTileCoord(loopIdx);
            auto actualBlockShape = quantSwizzle.GetActualTileShape(blockCoord);
            blockQuant(quantBlockShape, blockCoord, actualBlockShape, singleAiv);
        }
        startCoreIdx = (startCoreIdx + coreLoops) % aiCoreGroupNum;
    }

    __aicore__ inline GM_ADDR GetWindStateAddrByRankId(int64_t rankId)
    {
        return ((epRankId == rankId)
                ? ((GM_ADDR)(winContext_->localWindowsExp))
                : ((GM_ADDR)(((HcclRankRelationResV2 *)(winContext_->remoteRes[rankId].nextDevicePtr))->windowsExp))) +
            dataState * WIN_STATE_OFFSET;
    }

    __aicore__ inline GM_ADDR GetWindAddrByRankId(int64_t rankId)
    {
        return (((epRankId == rankId)
                ? ((GM_ADDR)(winContext_->localWindowsIn))
                : ((GM_ADDR)(((HcclRankRelationResV2 *)(winContext_->remoteRes[rankId].nextDevicePtr))->windowsIn))) +
            winDataSizeOffset + rankId * OPT_RANK_OFFSET);
    }

    // Base of THIS rank's own combine receive half -- the half the combiner's Init selects.
    // GetWindAddrByRankId adds this core's winDataSizeOffset, which is the dispatch half read at
    // startup, while the combiner reads the state word after UpdateAndCleanInfo inverted it and so
    // lands on the other half. The delta is applied explicitly rather than adding a whole half on top
    // of the wrong base. Same arithmetic the old whole-half priming used.
    __aicore__ inline GM_ADDR GetCombineRecvBaseAddr()
    {
        uint32_t combineDataState = (dataState == 0) ? 1 : 0;
        uint64_t halfStride = static_cast<uint64_t>(epRankSize) * moeExpertNumPerRank * expertPerSizeOnWin;
        int64_t halfDelta = static_cast<int64_t>(combineDataState) - static_cast<int64_t>(dataState);
        return GetWindAddrByRankId(epRankId) + static_cast<int64_t>(halfDelta * halfStride);
    }

    template <>
    CATLASS_DEVICE void operator()<AscendC::AIC>(Params const &params)
    {
        moeExpertNumPerRank = params.moeExpertNumPerRank;
        localExpertNum = moeExpertNumPerRank;
        epRankSize = params.epRankSize;
        gmReserved_ = params.gmReserved;
        uint32_t coreNumPerGroup = recvCoreNum;
        // The slot array and the fold's matmul shape are both sized for exactly this many cores, and the
        // token count is taken from the receive-prefix record, which only the split path publishes.
        useFirstExpertPrivate = (aiCoreGroupNum == FIRST_EXPERT_CORE_SLOT) && UseSplitRecvCount();

        BlockScheduler blockScheduler;
        BlockMmad blockMmad(resource);

        // Represent the full gm
        AscendC::GlobalTensor<ElementA> gmA;
        AscendC::GlobalTensor<ElementB> gmB;
        AscendC::GlobalTensor<ElementC> gmC;
        AscendC::ListTensorDesc gmBlistTensorDesc(reinterpret_cast<__gm__ void *>(params.ptrB));
        gmC.SetGlobalBuffer(reinterpret_cast<__gm__ ElementC *>(params.ptrWorkspace));
        AscendC::GlobalTensor<ElementGroupList> groupList;
        groupList.SetGlobalBuffer(params.ptrGroupList);

        uint32_t currentM = 0;
        uint32_t startCoreIdx = 0;
        // Publish scratch at a fixed high UB offset. count resets per launch via the aggregate
        // assignment.
        aicSetFunc = {statusDataSpaceGm + SOFT_SYNC_OFFSET, static_cast<uint8_t>(AscendC::GetBlockIdx()),
                      resource.ubBuf.template GetBufferByByte<int32_t>(180 * 1024)};
        int64_t gmGroupOffsetC = 0;
        // One cube folds the slots for every reader, so the others keep a plain single-word wait and
        // never touch the 24 slots. It runs before the shared-expert block on purpose: every cube's
        // group 0 waits on this publish, so behind the shared block it could not go out until this cube
        // finished its slice of the shared GEMM, which is far later than the receive pass. Ahead of it
        // the publish lands at receive + one fold round, and only this cube's shared slice starts that
        // much later -- which nobody waits on.
        if constexpr (EXEC_FLAG & EXEC_FLAG_DEEP_FUSE) {
            if (useFirstExpertPrivate && localExpertNum > 0 && aicIdx == 0) {
                // Nothing has been issued to BlockMmad yet, so this drains nothing today; it is kept so
                // the fold can never race a preloaded tile accumulating into the L0C it overwrites.
                if constexpr (BlockMmad::DispatchPolicy::ASYNC) {
                    blockMmad.SynchronizeBlock();
                }
                FirstExpertFoldAndPublish(coreNumPerGroup);
            }
        }
        if constexpr (EXEC_FLAG & EXEC_FLAG_SHARED_EXPERT) {
            gmA.SetGlobalBuffer((__gm__ ElementA*)params.gmShareX1);
            gmB.SetGlobalBuffer((__gm__ ElementB*)params.ptrShareB);
#ifndef L2_CACHE_HINT
            gmB.SetL2CacheHint(AscendC::CacheMode::CACHE_MODE_DISABLE);
#endif
            currentM = params.bs;
            GemmCoord inGroupProblemShape{currentM, params.shareN, params.problemShape.k()};
            LayoutA layoutA = params.layoutA.GetTileLayout(inGroupProblemShape.GetCoordMK());
            LayoutB layoutB = params.layoutShareB;
            LayoutC layoutC = {currentM, params.shareN};
            blockScheduler.Update(inGroupProblemShape, MakeCoord(L1TileShape::M, L1TileShape::N));
            uint32_t coreLoops = blockScheduler.GetCoreLoops();
            // Determine the starting loopIdx of the current core under the current groupIdx
            uint32_t startLoopIdx = ((aicIdx < startCoreIdx) ? (aicIdx + aicNum) : aicIdx) - startCoreIdx;

            if constexpr (EXEC_FLAG & EXEC_FLAG_DEEP_FUSE) {
                // wait AIV quantize needed tokens
                AscendC::GlobalTensor<int32_t> shareQuantTokenStateTensor;
                uint32_t waitFlagCount = params.bs < shareQuantCoreNum ? params.bs : shareQuantCoreNum;
                shareQuantTokenStateTensor.SetGlobalBuffer((__gm__ int32_t*)(
                    statusDataSpaceGm + SHARE_QUANT_SOFT_SYNC_OFFSET));
                uint32_t expected = waitFlagCount * vToCFlag;
                WaitGroupTokenNumReady(shareQuantTokenStateTensor, expected);
            }
            // Loop through the matmul of each groupIdx
            for (uint32_t loopIdx = startLoopIdx; loopIdx < coreLoops; loopIdx += aicNum) {
                // Compute block location
                GemmCoord blockCoord = blockScheduler.GetBlockCoord(loopIdx);
                GemmCoord actualBlockShape = blockScheduler.GetActualBlockShape(blockCoord);

                Callback callbackBeforeFixpipe{};
                Callback callbackAfterFixpipe = MakeCallback(&aicSetFunc);

                // Compute initial location in logical coordinates
                MatrixCoord offsetA{blockCoord.m() * L1TileShape::M, blockCoord.k() * L1TileShape::K};
                MatrixCoord offsetB{blockCoord.k() * L1TileShape::K, blockCoord.n() * L1TileShape::N};
                MatrixCoord offsetC{blockCoord.m() * L1TileShape::M, blockCoord.n() * L1TileShape::N};
                int64_t gmOffsetA = layoutA.GetOffset(offsetA);
                int64_t gmOffsetB = layoutB.GetOffset(offsetB);
                int64_t gmOffsetC = layoutC.GetOffset(offsetC);

                // Compute block-scoped matrix multiply-add
                if constexpr (BlockMmad::DispatchPolicy::ASYNC) {
                    blockMmad(gmA[gmOffsetA], layoutA, gmB[gmOffsetB], layoutB, gmC[gmOffsetC],
                        layoutC, actualBlockShape, callbackBeforeFixpipe, callbackAfterFixpipe);
                } else {
                    callbackBeforeFixpipe();
                    blockMmad(gmA[gmOffsetA], layoutA, gmB[gmOffsetB], layoutB,
                                gmC[gmOffsetC], layoutC, actualBlockShape);
                    callbackAfterFixpipe();
                }
            }
            startCoreIdx = (startCoreIdx + coreLoops) % aicNum;
            gmGroupOffsetC += currentM * params.shareN;
        }

        gmA.SetGlobalBuffer(params.ptrA);
        if constexpr (!(EXEC_FLAG & EXEC_FLAG_TENSOR_LIST)) {
            gmB.SetGlobalBuffer(reinterpret_cast<__gm__ ElementB *>(gmBlistTensorDesc.GetDataPtr<int32_t>(0)));
        }
        AscendC::GlobalTensor<int32_t> groupTokenNumStateTensor;
        int64_t gmGroupOffsetA = 0;
        int64_t gmGroupOffsetB = 0;
        for (uint32_t groupIdx = 0; groupIdx < localExpertNum; ++groupIdx) {
            if constexpr (EXEC_FLAG & EXEC_FLAG_TENSOR_LIST) {
                gmB.SetGlobalBuffer(reinterpret_cast<__gm__ ElementB *>(
                        gmBlistTensorDesc.GetDataPtr<int32_t>(groupIdx)));
            }
            if constexpr (EXEC_FLAG & EXEC_FLAG_DEEP_FUSE) {
                if (useFirstExpertPrivate && groupIdx == 0) {
                    // Group 0's record has no writer on this path: the fold leaves the completion in
                    // each reader's own output slot instead.
                    if (aicIdx != 0) {
                        WaitFirstExpertSlot(aicIdx, coreNumPerGroup);
                        currentM = FirstExpertTokenCount(aicIdx);
                    } else {
                        // The fold already told this cube everything it needs. Leaving the poll loop is
                        // exactly the statement that every receive core has landed group 0, and the row
                        // count was picked up mid-spin, so there is nothing to wait on and nothing to
                        // read -- go straight into the GEMM. Re-reading a flag here would put a GM round
                        // trip between the fold and the first block of the expert the fold exists to
                        // start early.
                        currentM = firstExpertTokenCount;
                    }
                } else {
                    groupTokenNumStateTensor.SetGlobalBuffer((__gm__ int32_t *)(
                        statusDataSpaceGm + GROUP_TOKEN_NUM_OFFSET) + groupIdx * GROUP_INFO_SIZE);
                    // wait AIV recv needed tokens
                    uint32_t expected = coreNumPerGroup * vToCFlag;
                    WaitGroupTokenNumReady(groupTokenNumStateTensor, expected);
                    currentM = groupTokenNumStateTensor.GetValue(GROUP_TOKEN_COUNT);
                }
            } else {
                currentM = (groupIdx == 0) ? groupList.GetValue(groupIdx)
                                                : (groupList.GetValue(groupIdx) - groupList.GetValue(groupIdx - 1));
            }
#ifdef L2_CACHE_HINT
            // B tiles have no cross-M reuse when the whole expert fits in one M tile.
            gmB.SetL2CacheHint(currentM <= L1TileShape::M
                ? AscendC::CacheMode::CACHE_MODE_DISABLE : AscendC::CacheMode::CACHE_MODE_NORMAL);
#endif
            GemmCoord inGroupProblemShape{currentM, params.problemShape.n(), params.problemShape.k()};

            LayoutA layoutA = params.layoutA.GetTileLayout(inGroupProblemShape.GetCoordMK());
            LayoutB layoutB = params.layoutB;
            LayoutC layoutC = {currentM, params.problemShape.n()};

            blockScheduler.Update(inGroupProblemShape, MakeCoord(L1TileShape::M, L1TileShape::N));
            uint32_t coreLoops = blockScheduler.GetCoreLoops();

            // Determine the starting loopIdx of the current core under the current groupIdx
            uint32_t startLoopIdx = ((aicIdx < startCoreIdx) ? (aicIdx + aicNum) : aicIdx) - startCoreIdx;
            // Loop through the matmul of each groupIdx
            for (uint32_t loopIdx = startLoopIdx; loopIdx < coreLoops; loopIdx += aicNum) {
                // Compute block location
                GemmCoord blockCoord = blockScheduler.GetBlockCoord(loopIdx);
                GemmCoord actualBlockShape = blockScheduler.GetActualBlockShape(blockCoord);

                Callback callbackBeforeFixpipe{};
                Callback callbackAfterFixpipe = MakeCallback(&aicSetFunc);

                // Compute initial location in logical coordinates
                MatrixCoord offsetA{blockCoord.m() * L1TileShape::M, blockCoord.k() * L1TileShape::K};
                MatrixCoord offsetB{blockCoord.k() * L1TileShape::K, blockCoord.n() * L1TileShape::N};
                MatrixCoord offsetC{blockCoord.m() * L1TileShape::M, blockCoord.n() * L1TileShape::N};
                int64_t gmOffsetA = layoutA.GetOffset(offsetA);
                int64_t gmOffsetB = layoutB.GetOffset(offsetB);
                int64_t gmOffsetC = layoutC.GetOffset(offsetC);

                // Compute block-scoped matrix multiply-add
                if constexpr (BlockMmad::DispatchPolicy::ASYNC) {
                    blockMmad(gmA[gmGroupOffsetA + gmOffsetA], layoutA, gmB[gmGroupOffsetB + gmOffsetB], layoutB,
                              gmC[gmGroupOffsetC + gmOffsetC], layoutC, actualBlockShape, callbackBeforeFixpipe,
                              callbackAfterFixpipe);
                } else {
                    callbackBeforeFixpipe();
                    blockMmad(gmA[gmGroupOffsetA + gmOffsetA], layoutA, gmB[gmGroupOffsetB + gmOffsetB], layoutB,
                              gmC[gmGroupOffsetC + gmOffsetC], layoutC, actualBlockShape);
                    callbackAfterFixpipe();
                }
            }

            gmGroupOffsetA += inGroupProblemShape.m() * inGroupProblemShape.k();
            if constexpr (!(EXEC_FLAG & EXEC_FLAG_TENSOR_LIST)) {
                gmGroupOffsetB += inGroupProblemShape.k() * inGroupProblemShape.n();
            }
            gmGroupOffsetC += inGroupProblemShape.m() * inGroupProblemShape.n();

            startCoreIdx = (startCoreIdx + coreLoops) % aicNum;
        }

        if constexpr (BlockMmad::DispatchPolicy::ASYNC) {
            blockMmad.SynchronizeBlock();
        }

        if constexpr ((EXEC_FLAG & EXEC_FLAG_DEEP_FUSE) == 0) {
            // Shallow mode keeps the tail barrier - the AIVs run their matching SyncAll. In
            // deep fuse the AIVs roll straight into gmm2 (their tail SyncAll is skipped), so
            // the AIC must not wait here either: this SyncAll is what hung gmm2-moving-
            // forward - every AIC parked at it forever (progress stuck at "gmm1 done") while
            // the AIVs were already spinning in gmm2's epilogue and all quant-done counts
            // were complete. The old line guarded only the AIV side.
            AscendC::SyncAll<false>();
        }
    }

    CATLASS_DEVICE
    void TokenActiveMaskCal(GM_ADDR gmXActiveMask, int64_t ubOffset)
    {
        int64_t subUbOffset = ubOffset;
        AscendC::LocalTensor<bool> maskInputTensor = (resource.ubBuf.template
                                                            GetBufferByByte<bool>(subUbOffset));
        AscendC::LocalTensor<int8_t> maskInputInt8Tensor = maskInputTensor.template ReinterpretCast<int8_t>();
        subUbOffset += CEIL_UP(axisBS * sizeof(bool));
        AscendC::LocalTensor<half> maskTmpTensor = (resource.ubBuf.template
                                                            GetBufferByByte<half>(subUbOffset));
        subUbOffset += CEIL_UP(axisBS * sizeof(half));
        AscendC::LocalTensor<half> sumOutTensor = (resource.ubBuf.template
                                                            GetBufferByByte<half>(subUbOffset));
        subUbOffset += CEIL_UP(SUM_TMP_TENSOR_SIZE);
        AscendC::LocalTensor<uint8_t> sharedTmpBuffer = resource.ubBuf.template GetBufferByByte<uint8_t>(subUbOffset);

        AscendC::GlobalTensor<bool> xActiveMaskGMTensor;
        xActiveMaskGMTensor.SetGlobalBuffer((__gm__ bool *)gmXActiveMask);

        AscendC::DataCopyExtParams maskParams = {1U, static_cast<uint32_t>(axisBS * sizeof(bool)), 0U, 0U, 0U};
        AscendC::DataCopyPadExtParams<bool> maskCopyPadParams{false, 0U, 0U, 0U};
        AscendC::DataCopyPad(maskInputTensor, xActiveMaskGMTensor, maskParams, maskCopyPadParams);
        AscendC::SetFlag<AscendC::HardEvent::MTE2_V>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE2_V>(0);
        // Sum scans a 16-aligned half count. The tail past bs is not a cast of the mask,
        // so clear it from the buffer base. A 16-aligned batch has no tail.
        constexpr uint32_t halfPerBlock = UB_ALIGN / sizeof(half);
        uint32_t inner = (axisBS + halfPerBlock - 1) / halfPerBlock * halfPerBlock;
        if (inner > axisBS) {
            AscendC::Duplicate<half>(maskTmpTensor, static_cast<half>(0), inner);
            AscendC::PipeBarrier<PIPE_V>();
        }
        AscendC::Cast(maskTmpTensor, maskInputInt8Tensor, AscendC::RoundMode::CAST_NONE, axisBS);
        AscendC::PipeBarrier<PIPE_V>();
        AscendC::SumParams params{1, inner, axisBS};
        AscendC::Sum(sumOutTensor, maskTmpTensor, sharedTmpBuffer, params);
        AscendC::SetFlag<AscendC::HardEvent::V_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::V_S>(0);
        uint32_t cnt = static_cast<uint32_t>(static_cast<int32_t>(sumOutTensor.GetValue(0)));
        activeMaskBsCnt = (cnt > axisBS) ? axisBS : cnt;
    }

    CATLASS_DEVICE
    void CalExpandxIdx(int32_t dstExpertId, uint32_t tokenIndex, int32_t &curExpertCnt)
    {
        // calculate index in remote
        AscendC::Duplicate<int32_t>(dstExpIdTensor_, dstExpertId, tokenIndex);
        AscendC::PipeBarrier<PIPE_V>();
        AscendC::Sub(subExpIdTensor_, expertIdsTensor_, dstExpIdTensor_, tokenIndex);
        AscendC::PipeBarrier<PIPE_V>();
        AscendC::LocalTensor<float> tmpFp32 = subExpIdTensor_.ReinterpretCast<float>();
        AscendC::LocalTensor<float> tmpoutFp32 = dstExpIdTensor_.ReinterpretCast<float>();
        AscendC::Abs(tmpoutFp32, tmpFp32, tokenIndex);
        AscendC::PipeBarrier<PIPE_V>();
        AscendC::Mins(subExpIdTensor_, dstExpIdTensor_, 1, tokenIndex);
        AscendC::PipeBarrier<PIPE_V>();
        AscendC::ReduceSum<float>(tmpoutFp32, tmpFp32, workLocalTensor_, tokenIndex);
        AscendC::SetFlag<AscendC::HardEvent::V_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::V_S>(0);
        int32_t curOtherExpertCnt = dstExpIdTensor_(0);
        if (tokenIndex > curOtherExpertCnt) {
            curExpertCnt = tokenIndex - curOtherExpertCnt;
        }
    }

    CATLASS_DEVICE
    void CalAndSendTokenCount()
    {
        // Split by AIV, not by send core: every AIV runs this, so all of them share the expert sweep
        // instead of the send cores carrying all of it.
        uint32_t totalExpertNum = moeExpertNum;
        uint32_t sendCountExpertNum = totalExpertNum / aivNum;
        uint32_t remainderRankNum = totalExpertNum % aivNum;
        uint32_t startExpertId = sendCountExpertNum * aivIdx;
        if (aivIdx < remainderRankNum) {
            sendCountExpertNum += 1;
            startExpertId += aivIdx;
        } else {
            startExpertId += remainderRankNum;
        }
        uint32_t endExpertId = startExpertId + sendCountExpertNum;
        if (startExpertId >= totalExpertNum || sendCountExpertNum == 0) {
            return;
        }

        // Keep compact records for this AIV's expert range. Each completed destination-rank
        // segment is published while the following segment is being counted.
        AscendC::LocalTensor<int32_t> statusTensor_ = resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset);
        ubOffset += CEIL_UP(sendCountExpertNum * INT32_COUNT_PER_BLOCK * static_cast<int32_t>(sizeof(int32_t)));
        AscendC::Duplicate(statusTensor_, (int32_t)0, sendCountExpertNum * INT32_COUNT_PER_BLOCK);
        // Only word 0 of each 8-int record carries the arrival flag. The masked Duplicate writes eight
        // words per repeat, which would run past this reservation, so the flag words go in scalar.
        AscendC::SetFlag<AscendC::HardEvent::V_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::V_S>(0);
        if (state == 0) {
            for (uint32_t i = 0; i < sendCountExpertNum; ++i) {
                statusTensor_(i * INT32_COUNT_PER_BLOCK) = 0x3F800000;
            }
        }

        CalAndPublishExpertCounts(statusTensor_, startExpertId, endExpertId);
    }

    CATLASS_DEVICE
    void CountOwnedExperts(AscendC::LocalTensor<int32_t> &records, uint32_t first, uint32_t end)
    {
        // 统一路径：先压紧本 AIV 负责的专家路由，再逐专家用 EQ 掩码 + GatherMask 计数。
        // 不再按 hits 回退；均衡时只扫 hits 个 id，热点时最多 owners * hits，仍在原路径的单遍量级内。
        // n 是本 rank 的路由条数（有效 token 数 * topK），不是 token 数。
        const uint32_t n = expertIdsCnt;
        if (n == 0) {
            return;  // 发布方仍需发送所有零计数。
        }
        const uint32_t lanes = CEIL(n, 64U) * 64U;
        const uint32_t maskBytes = CEIL_UP(lanes / 8U);
        // 路由 float、压紧后的 id 各一份，外加 lo/hi/keep 三份位掩码；发送阶段会复用这段 UB。
        auto routesF = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
        auto idsF = resource.ubBuf.template GetBufferByByte<float>(ubOffset + lanes * sizeof(float));
        const int64_t masks = ubOffset + 2 * lanes * sizeof(float);
        auto lo = resource.ubBuf.template GetBufferByByte<uint8_t>(masks);
        auto hi = resource.ubBuf.template GetBufferByByte<uint8_t>(masks + maskBytes);
        auto keep = resource.ubBuf.template GetBufferByByte<uint16_t>(masks + 2 * maskBytes);
        // 尾部 lane 先填 -1：Cast 只覆盖 [0, n)，padding 不会落进任何专家区间。
        if (lanes != n) {
            AscendC::Duplicate(routesF[lanes - 64], -1.0f, 64);
            AscendC::PipeBarrier<PIPE_V>();
        }
        AscendC::Cast(routesF, expertIdsTensor_, AscendC::RoundMode::CAST_ROUND, n);
        AscendC::PipeBarrier<PIPE_V>();
        AscendC::CompareScalar(lo, routesF, static_cast<float>(static_cast<int32_t>(first)), AscendC::CMPMODE::GE, lanes);
        AscendC::CompareScalar(hi, routesF, static_cast<float>(static_cast<int32_t>(end)), AscendC::CMPMODE::LT, lanes);
        AscendC::PipeBarrier<PIPE_V>();
        AscendC::And(keep, lo.template ReinterpretCast<uint16_t>(), hi.template ReinterpretCast<uint16_t>(), lanes / 16U);
        // ids 缓冲整体先填 -1：GatherMask 只覆盖 [0, hits)，其余 lane 都是未定义数据，
        // 逐专家 EQ 时会读到 [hits, hLanes)，必须保证这段不可能等于任何专家号。
        AscendC::Duplicate(idsF, -1.0f, lanes);
        AscendC::PipeBarrier<PIPE_V>();
        uint64_t hits = 0;
        AscendC::GatherMask(idsF, routesF, keep.template ReinterpretCast<uint32_t>(), true, n, {1, 1, 0, 0}, hits);
        AscendC::SetFlag<AscendC::HardEvent::V_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::V_S>(0);
        if (hits == 0) {
            return;
        }
        const uint32_t hLanes = CEIL(static_cast<uint32_t>(hits), 64U) * 64U;
        // 每个专家一次 EQ 掩码 + 一次 GatherMask，rsvdCnt 就是该专家在本 rank 的计数。
        for (uint32_t expertId = first; expertId < end; ++expertId) {
            AscendC::CompareScalar(lo, idsF, static_cast<float>(static_cast<int32_t>(expertId)),
                                   AscendC::CMPMODE::EQ, hLanes);
            AscendC::PipeBarrier<PIPE_V>();
            uint64_t count = 0;
            AscendC::GatherMask(routesF, idsF, lo.template ReinterpretCast<uint32_t>(), true,
                                static_cast<uint32_t>(hits), {1, 1, 0, 0}, count);
            AscendC::SetFlag<AscendC::HardEvent::V_S>(0);
            AscendC::WaitFlag<AscendC::HardEvent::V_S>(0);
            records.SetValue((expertId - first) * INT32_COUNT_PER_BLOCK + 1, static_cast<int32_t>(count));
        }
    }

    // Consecutive experts of one destination rank sit epRankSize bucket slots apart; blockLen counts
    // 32B blocks, so one record is exactly one block.
    CATLASS_DEVICE
    void CalAndPublishExpertCounts(AscendC::LocalTensor<int32_t> &statusTensor_, uint32_t startExpertId,
                                   uint32_t endExpertId)
    {
        // 计数统一在这里算完；下面的发布循环只做 DMA。
        CountOwnedExperts(statusTensor_, startExpertId, endExpertId);
        uint32_t dstStrideBlocks = epRankSize * (stateOffset / UB_BLOCK_SIZE) - 1;
        AscendC::GlobalTensor<int32_t> rankGMTensor;
        for (uint32_t curExpertId = startExpertId; curExpertId < endExpertId;) {
            uint32_t dstRankId = curExpertId;
            uint32_t offset = stateOffset * epRankId;
            uint32_t segNum = 1;
            if (moeExpertNumPerRank > 1) {
                uint32_t localExpertId = curExpertId % moeExpertNumPerRank;
                dstRankId = curExpertId / moeExpertNumPerRank;
                offset = (epRankId + localExpertId * epRankSize) * stateOffset;
                uint32_t leftInRank = moeExpertNumPerRank - localExpertId;
                uint32_t remainingExpertNum = endExpertId - curExpertId;
                segNum = remainingExpertNum < leftInRank ? remainingExpertNum : leftInRank;
            }
            // Earlier sends read disjoint records that stay untouched. Only drain MTE3 after
            // all segments, so publishing this segment can overlap the next one's counting.
            AscendC::SetFlag<AscendC::HardEvent::S_MTE3>(0);
            AscendC::WaitFlag<AscendC::HardEvent::S_MTE3>(0);
            GM_ADDR rankGM = (__gm__ uint8_t *)(GetWindStateAddrByRankId(dstRankId) + offset);
            rankGMTensor.SetGlobalBuffer((__gm__ int32_t *)rankGM);
            if (segNum == 1) {
                AscendC::DataCopy<int32_t>(rankGMTensor,
                                           statusTensor_[(curExpertId - startExpertId) * INT32_COUNT_PER_BLOCK],
                                           INT32_COUNT_PER_BLOCK);
            } else {
                AscendC::DataCopyParams cntParams{static_cast<uint16_t>(segNum), 1U, 0,
                                                  static_cast<uint16_t>(dstStrideBlocks)};
                AscendC::DataCopy<int32_t>(rankGMTensor,
                                           statusTensor_[(curExpertId - startExpertId) * INT32_COUNT_PER_BLOCK],
                                           cntParams);
            }
            curExpertId += segNum;
        }
        // One flag covers every copy above: setting an MTE3 flag orders all earlier MTE3 work.
        AscendC::SetFlag<AscendC::HardEvent::MTE3_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE3_S>(0);
    }

    // Shared by every AIV core: the expert sweep behind CalAndSendTokenCount is O(expertNum * tokenNum)
    // of vector work, so splitting it over all cores instead of only the send cores cuts the per-core
    // cost and lets the last count land sooner, which is what unblocks RecvCount.
    CATLASS_DEVICE
    void PrepareAndSendTokenCount(GM_ADDR gmExpertIds, GM_ADDR gmXActiveMask)
    {
        ubOffset = 0;
        if constexpr (EXEC_FLAG & EXEC_FLAG_X_ACTIVE_MASK) {
            TokenActiveMaskCal(gmXActiveMask, ubOffset);
        }
        expertIdsCnt = activeMaskBsCnt * axisK;

        AscendC::GlobalTensor<int32_t> expertIdsGMTensor_;
        expertIdsGMTensor_.SetGlobalBuffer((__gm__ int32_t *)gmExpertIds);
        expertIdsTensor_ = (resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset));
        ubOffset += CEIL_UP(expertIdsCnt * sizeof(int32_t));
        dstExpIdTensor_ = (resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset));
        subExpIdTensor_ = (resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset));
        workLocalTensor_ = (resource.ubBuf.template GetBufferByByte<float>(ubOffset));
        ubOffset += CEIL_UP(expertIdsCnt * sizeof(int32_t));

        AscendC::DataCopyExtParams expertIdsCntParams = {1U, static_cast<uint32_t>(expertIdsCnt * sizeof(uint32_t)),
                                                         0U, 0U, 0U};
        AscendC::DataCopyPadExtParams<int32_t> copyPadParams{false, 0U, 0U, 0U};
        if (expertIdsCnt != 0) {
            AscendC::DataCopyPad(expertIdsTensor_, expertIdsGMTensor_, expertIdsCntParams, copyPadParams);
            AscendC::SetFlag<AscendC::HardEvent::MTE2_V>(0);
            AscendC::WaitFlag<AscendC::HardEvent::MTE2_V>(0);
        }

        CalAndSendTokenCount();
    }

    // Spread the dense per-token payload over the wire layout: 480B of payload per 512B block, with
    // the 32B tail left as the flag that was filled once at buffer allocation. Two vector copies
    // because one repeat moves at most 256B; the source advances 480B per block while the destination
    // advances 512B, so the tails are stepped over rather than clobbered.
    CATLASS_DEVICE
    void SpreadTokenToBlocks(AscendC::LocalTensor<int8_t> &yBlocks, AscendC::LocalTensor<int8_t> &yDense)
    {
        AscendC::LocalTensor<int32_t> dstInt32 = yBlocks.template ReinterpretCast<int32_t>();
        AscendC::LocalTensor<int32_t> srcInt32 = yDense.template ReinterpretCast<int32_t>();
        AscendC::CopyRepeatParams spreadParams(1, 1,
                                               static_cast<uint16_t>(SPLIT_BLOCK_SIZE_INTS /
                                                                     INT32_COUNT_PER_BLOCK),
                                               static_cast<uint16_t>(SPLIT_BLOCK_DATA_INTS /
                                                                     INT32_COUNT_PER_BLOCK));
        AscendC::PipeBarrier<PIPE_V>();
        AscendC::Copy(dstInt32, srcInt32, static_cast<uint64_t>(SPLIT_COPY_HEAD_INTS),
                      static_cast<uint8_t>(blockCntPerToken), spreadParams);
        AscendC::Copy(dstInt32[SPLIT_COPY_HEAD_INTS], srcInt32[SPLIT_COPY_HEAD_INTS],
                      static_cast<uint64_t>(SPLIT_COPY_TAIL_INTS),
                      static_cast<uint8_t>(blockCntPerToken), spreadParams);
    }

    // 只认 smooth 之前的 FP32 行：smooth、量化、打包都在这里；缓存由调用点负责。
    CATLASS_DEVICE
    void QuantTokenFp32(AscendC::LocalTensor<float> &xFp32Row,
        AscendC::LocalTensor<float> &smoothScaleTensor, AscendC::LocalTensor<int8_t> &yInt8Tensor,
        int32_t syncFlag = 0)
    {
        AscendC::LocalTensor<int32_t> ytmpInt32Tensor = xFp32TmpTensor_.template ReinterpretCast<int32_t>();
        AscendC::LocalTensor<half> yHalfTensor = xFp32TmpTensor_.template ReinterpretCast<half>();
        AscendC::LocalTensor<float> yFp32Tensor = yInt8Tensor.template ReinterpretCast<float>();

        if constexpr (EXEC_FLAG & EXEC_FLAG_SMOOTH_QUANT) {
            AscendC::Mul(xFp32TmpTensor_, xFp32Row, smoothScaleTensor, tokenLength);
            AscendC::PipeBarrier<PIPE_V>();
        }
        AscendC::Abs(xFp32AbsTensor_, xFp32TmpTensor_, tokenLength);
        AscendC::PipeBarrier<PIPE_V>();
        AscendC::ReduceMax(xRowMaxTensor_, xFp32AbsTensor_, xFp32AbsTensor_, tokenLength, false);
        AscendC::PipeBarrier<PIPE_V>();

        AscendC::SetFlag<AscendC::HardEvent::V_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::V_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE3_S>(syncFlag);
        float dynamicQuantScale = float(127.0) / xRowMaxTensor_.GetValue(0);
        // Only the dequant scale goes into the payload now. The old per-token flag word is gone: the
        // ready signal is the per-block tail, which the sender fills once for the whole buffer.
        yFp32Tensor.SetValue(tokenLength / sizeof(float), float(1.0) / dynamicQuantScale);
        AscendC::SetFlag<AscendC::HardEvent::S_MTE3>(syncFlag);
        AscendC::SetFlag<AscendC::HardEvent::S_V>(0);
        AscendC::WaitFlag<AscendC::HardEvent::S_V>(0);

        AscendC::Muls(xFp32TmpTensor_, xFp32TmpTensor_, dynamicQuantScale, tokenLength);
        AscendC::PipeBarrier<PIPE_V>();
        AscendC::Cast(ytmpInt32Tensor, xFp32TmpTensor_, AscendC::RoundMode::CAST_RINT, tokenLength);
        AscendC::PipeBarrier<PIPE_V>();
        AscendC::Cast(yHalfTensor, ytmpInt32Tensor, AscendC::RoundMode::CAST_ROUND, tokenLength);
        AscendC::PipeBarrier<PIPE_V>();
        AscendC::Cast(yInt8Tensor, yHalfTensor, AscendC::RoundMode::CAST_TRUNC, tokenLength);
    }

    // 半精度入口：先 Cast 到临时 FP32 行，再走核心。共享专家路径继续用它。
    CATLASS_DEVICE
    void QuantToken(AscendC::LocalTensor<XType> &xInTensor, AscendC::LocalTensor<float> &smoothScaleTensor,
        AscendC::LocalTensor<int8_t> &yInt8Tensor, int32_t syncFlag = 0)
    {
        AscendC::Cast(xFp32TmpTensor_, xInTensor, AscendC::RoundMode::CAST_NONE, tokenLength);
        AscendC::PipeBarrier<PIPE_V>();
        QuantTokenFp32(xFp32TmpTensor_, smoothScaleTensor, yInt8Tensor, syncFlag);
    }

    CATLASS_DEVICE
    void SendToMoeExprt(GM_ADDR gmX, GM_ADDR gmExpandIdx, GM_ADDR gmMoeSmoothScales)
    {
        uint32_t sendTokenNum = expertIdsCnt / sendToMoeAivNum;
        uint32_t remainderTokenNum = expertIdsCnt % sendToMoeAivNum;
        uint32_t startTokenId = sendTokenNum * sendCoreIdx;
        if (sendCoreIdx < remainderTokenNum) {
            sendTokenNum += 1;
            startTokenId += sendCoreIdx;
        } else {
            startTokenId += remainderTokenNum;
        }
        uint32_t endTokenId = startTokenId + sendTokenNum;
        if (startTokenId >= expertIdsCnt) {
            return;
        }
        AscendC::LocalTensor<int32_t> expertCountTensor = (resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset));
        ubOffset += CEIL_UP(expertIdsCnt * sizeof(int32_t));
        AscendC::Duplicate(expertCountTensor, (int32_t)0, expertIdsCnt);
        AscendC::SetFlag<AscendC::HardEvent::V_S>(1);
        AscendC::WaitFlag<AscendC::HardEvent::V_S>(1);

        AscendC::LocalTensor<XType> xInTensor[BUFFER_NUM];
        AscendC::LocalTensor<float> yFp32Tensor[BUFFER_NUM];
        AscendC::LocalTensor<float> moeSmoothScaleTensor[BUFFER_NUM];

        AscendC::GlobalTensor<XType> srcWinGMTensor;
        srcWinGMTensor.SetGlobalBuffer((__gm__ XType *)gmX);
        AscendC::GlobalTensor<float> moeSmoothScaleGMTensor;

        xInTensor[0] = resource.ubBuf.template GetBufferByByte<XType>(ubOffset);
        ubOffset += CEIL_UP(tokenLength * sizeof(XType));
        xInTensor[1] = resource.ubBuf.template GetBufferByByte<XType>(ubOffset);
        ubOffset += CEIL_UP(tokenLength * sizeof(XType));
        if constexpr(EXEC_FLAG & EXEC_FLAG_SMOOTH_QUANT) {
            moeSmoothScaleGMTensor.SetGlobalBuffer((__gm__ float*) gmMoeSmoothScales);
            moeSmoothScaleTensor[0] = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
            ubOffset += CEIL_UP(tokenLength * sizeof(float));
            moeSmoothScaleTensor[1] = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
            ubOffset += CEIL_UP(tokenLength * sizeof(float));
        }
        xFp32TmpTensor_ = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
        ubOffset += CEIL_UP(tokenLength * sizeof(float));
        xFp32AbsTensor_ = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
        ubOffset += CEIL_UP(tokenLength * sizeof(float));
        xRowMaxTensor_ = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
        ubOffset += CEIL_UP(UB_BLOCK_SIZE);
        // The dense payload QuantTokenFp32 writes is consumed by the spread in the same iteration, both on
        // the vector pipe, and MTE3 only ever reads the block layout -- so one staging buffer serves
        // every ring slot instead of one per slot. It overlays xFp32AbsTensor_, which is dead from the
        // row-max onward and is 4 * tokenLength bytes, comfortably wider than the ~1.07 * tokenLength
        // the dense payload needs at any realistic token length; the guard covers the degenerate short
        // tokens where that no longer holds. Reserving per-slot staging instead costs two ring slots at
        // h = 7168, which is in-flight depth the send pipeline cannot spare.
        AscendC::LocalTensor<int8_t> yDenseTensor;
        if (CEIL_UP(tokenLength * sizeof(float)) >= denseTokenBytes) {
            yDenseTensor = xFp32AbsTensor_.template ReinterpretCast<int8_t>();
        } else {
            yDenseTensor = resource.ubBuf.template GetBufferByByte<int8_t>(ubOffset);
            ubOffset += CEIL_UP(denseTokenBytes);
        }
        // DataCopyParams advances the source by blockLen + srcStride blocks on each repeat. Reserve
        // one contiguous 32B sentinel for every 512B block in a token so srcStride 0 reads valid data.
        const uint32_t combineSentinelBlocks = tokenLength / CombineDataAsFlag::BLOCK_ELEMS;
        const uint32_t combineSentinelBytes = combineSentinelBlocks * CombineDataAsFlag::TAIL_BYTES;
        AscendC::LocalTensor<int32_t> combineSentinel = resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset);
        ubOffset += CEIL_UP(combineSentinelBytes);
        int32_t outBufferNum = (UB_SIZE - ubOffset) / hCommuSize;
        if (outBufferNum > MAX_OUT_BUFFER_NUM) {
            outBufferNum = MAX_OUT_BUFFER_NUM;
        }
        AscendC::LocalTensor<int8_t> yInt8Tensor[MAX_OUT_BUFFER_NUM];
        for (int i = 0; i < outBufferNum; ++i) {
            yInt8Tensor[i] = resource.ubBuf.template GetBufferByByte<int8_t>(ubOffset);
            ubOffset += CEIL_UP(hCommuSize);
            AscendC::SetFlag<AscendC::HardEvent::MTE3_S>(i);
            AscendC::SetFlag<AscendC::HardEvent::MTE3_V>(i);
        }
        // 只用发送环剩下的 UB。同一核的连续路由最多覆盖 srcRows 个原始行。
        const uint32_t firstSrcRow = startTokenId / axisK;
        const uint32_t srcRows = (endTokenId - 1) / axisK - firstSrcRow + 1;
        const uint32_t rowStride = CEIL_UP(tokenLength * sizeof(float));
        // 行缓存按 localRow 直接映射，只缓存前缀 cacheRowLimit 行；其余行逐条走原路径。
        // 上限同时受本核行数、剩余 UB 和 64 位位图约束。
        constexpr bool kSmoothQuant = (EXEC_FLAG & EXEC_FLAG_SMOOTH_QUANT) != 0;
        const uint32_t rowCapacity = (rowStride != 0 && ubOffset <= UB_SIZE)
                                         ? static_cast<uint32_t>(UB_SIZE - ubOffset) / rowStride
                                         : 0;
        uint32_t cacheRowLimit = kSmoothQuant
                                     ? (srcRows < rowCapacity ? srcRows : rowCapacity)
                                     : 0U;
        if (cacheRowLimit > 64U) {
            cacheRowLimit = 64U;
        }
        uint64_t cachedRows = 0;
        // Fill the 32B tails once, up front. Nothing below ever writes them again -- the spread only
        // touches the 480B payload of each block -- so every block carries this launch's flag value
        // for free, and a flag becomes visible to a reader exactly when its block's payload does.
        for (int i = 0; i < outBufferNum; ++i) {
            AscendC::Duplicate<float>(yInt8Tensor[i].template ReinterpretCast<float>(), 1.0f,
                                      hCommuSize / sizeof(float));
        }
        AscendC::Duplicate<int32_t>(combineSentinel, CombineDataAsFlag::SENTINEL_FLAG,
                                    combineSentinelBytes / sizeof(int32_t));
        AscendC::PipeBarrier<PIPE_V>();
        // The staging buffer is produced on V and consumed by MTE3 in the loop below.
        AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(0);
        AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(0);
        AscendC::GlobalTensor<int8_t> dstWinGMTensor;
        // Loop invariant, so it is computed once rather than once per token. Not `const GM_ADDR`:
        // GM_ADDR is a macro expanding to `__gm__ uint8_t*`, where a leading const binds to the pointee
        // and the pointer arithmetic below would then not convert back to GM_ADDR.
        GM_ADDR combineRecvBase = GetCombineRecvBaseAddr();
        AscendC::SetFlag<AscendC::HardEvent::V_MTE2>(0);
        AscendC::SetFlag<AscendC::HardEvent::V_MTE2>(1);
        uint32_t sendValidTokenIndex = 0;
        for (uint32_t tokenIndex = startTokenId; tokenIndex < endTokenId; ++tokenIndex) {
            int32_t dstExpertId = expertIdsTensor_(tokenIndex);
            if (dstExpertId < 0 || dstExpertId >= static_cast<int32_t>(moeExpertNum)) {
                continue;
            }
            int32_t curExpertCnt = 0;
            CalExpandxIdx(dstExpertId, tokenIndex, curExpertCnt);
            expertCountTensor(tokenIndex - startTokenId) = curExpertCnt;

            // Prime this token's local combine slot before dispatch sends its payload. Both writes
            // use the same MTE3 pipe, so a peer cannot publish the combine result before the sentinel.
            if constexpr (EXEC_FLAG & EXEC_FLAG_DEEP_FUSE) {
                GM_ADDR tailAddr = combineRecvBase +
                                   static_cast<uint64_t>(dstExpertId) * expertPerSizeOnWin +
                                   static_cast<uint64_t>(curExpertCnt) * tokenLength * sizeof(XType) +
                                   CombineDataAsFlag::TAIL_OFFSET;
                AscendC::GlobalTensor<int32_t> tailGM;
                tailGM.SetGlobalBuffer((__gm__ int32_t *)tailAddr);
                // One 32B tail per 512B block: land one block, then skip the 480B payload.
                AscendC::DataCopyParams tailParams{
                    static_cast<uint16_t>(combineSentinelBlocks), 1U, 0U,
                    static_cast<uint16_t>(CombineDataAsFlag::BLOCK_BYTES / UB_BLOCK_SIZE - 1)};
                AscendC::DataCopy(tailGM, combineSentinel, tailParams);
            }
        }
        for (uint32_t sendGroupIndex = 0; sendGroupIndex < moeExpertNumPerRank; ++sendGroupIndex) {
            for (uint32_t tokenIndex = startTokenId; tokenIndex < endTokenId; ++tokenIndex) {
                int32_t dstExpertId = expertIdsTensor_(tokenIndex);
                if (dstExpertId < 0 || dstExpertId >= static_cast<int32_t>(moeExpertNum)) {
                    continue;
                }
                // Send to preferentically to the specicied expert
                if ((dstExpertId % moeExpertNumPerRank) != sendGroupIndex) {
                    continue;
                }
                uint32_t index = (sendValidTokenIndex & 1) ? 0 : 1;
                int32_t eventId = (sendValidTokenIndex & 1) ? 0 : 1;
                uint32_t outIndex = sendValidTokenIndex % outBufferNum;
                int32_t outEventId = sendValidTokenIndex % outBufferNum;
                sendValidTokenIndex += 1;
                int32_t curExpertCnt = expertCountTensor(tokenIndex - startTokenId);
                uint32_t tempRankId = dstExpertId / moeExpertNumPerRank;
                GM_ADDR rankGM = (__gm__ uint8_t *)(
                    GetWindAddrByRankId(tempRankId) +
                    (expertPerSizeOnWin * (epRankId * moeExpertNumPerRank + dstExpertId % moeExpertNumPerRank)) +
                    hCommuSize * curExpertCnt);
                dstWinGMTensor.SetGlobalBuffer((__gm__ int8_t *)rankGM);

                AscendC::WaitFlag<AscendC::HardEvent::V_MTE2>(eventId);
                const uint32_t srcRow = tokenIndex / axisK;
                const uint32_t localRow = srcRow - firstSrcRow;
                const bool cachedRow = localRow < cacheRowLimit;
                const uint64_t bit = cachedRow ? (1ULL << localRow) : 0ULL;
                const bool needX = (cachedRows & bit) == 0;
                if (needX) {
                    AscendC::DataCopy(xInTensor[index], srcWinGMTensor[srcRow * tokenLength], tokenLength);
                }
                if constexpr(EXEC_FLAG & EXEC_FLAG_SMOOTH_QUANT) {
                    AscendC::PipeBarrier<PIPE_MTE2>();
                    AscendC::DataCopy(
                        moeSmoothScaleTensor[index], moeSmoothScaleGMTensor[dstExpertId * tokenLength], tokenLength);
                }
                AscendC::SetFlag<AscendC::HardEvent::MTE2_V>(eventId);
                AscendC::WaitFlag<AscendC::HardEvent::MTE2_V>(eventId);
                AscendC::WaitFlag<AscendC::HardEvent::MTE3_V>(outEventId);
                // 这一行的 smooth 前 FP32 放在哪：缓存行进 rowX，其余行进临时区。
                AscendC::LocalTensor<float> xFp32Row = xFp32TmpTensor_;
                if (cachedRow) {
                    xFp32Row = resource.ubBuf.template GetBufferByByte<float>(ubOffset + localRow * rowStride);
                }
                if (needX) {
                    AscendC::Cast(xFp32Row, xInTensor[index], AscendC::RoundMode::CAST_NONE, tokenLength);
                    AscendC::PipeBarrier<PIPE_V>();
                }
                QuantTokenFp32(xFp32Row, moeSmoothScaleTensor[index], yDenseTensor, outEventId);
                cachedRows |= bit;
                AscendC::SetFlag<AscendC::HardEvent::V_MTE2>(eventId);
                // SpreadTokenToBlocks waits for the quantized dense payload; the next QuantTokenFp32's
                // vector barrier protects reuse of that buffer. Release V->MTE3 after the spread.
                SpreadTokenToBlocks(yInt8Tensor[outIndex], yDenseTensor);
                AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(outEventId);

                AscendC::WaitFlag<AscendC::HardEvent::S_MTE3>(outEventId);
                AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(outEventId);

                // One transfer publishes payload and flags together, so the barrier that used to
                // order the token store before the scale/flag store is gone.
                AscendC::DataCopy(dstWinGMTensor, yInt8Tensor[outIndex], axisHCommu);
                AscendC::SetFlag<AscendC::HardEvent::MTE3_V>(outEventId);
                AscendC::SetFlag<AscendC::HardEvent::MTE3_S>(outEventId);
            }
        }
        for (int i = 0; i < outBufferNum; ++i) {
            AscendC::WaitFlag<AscendC::HardEvent::MTE3_S>(i);
            AscendC::WaitFlag<AscendC::HardEvent::MTE3_V>(i);
        }
        AscendC::WaitFlag<AscendC::HardEvent::V_MTE2>(0);
        AscendC::WaitFlag<AscendC::HardEvent::V_MTE2>(1);
        AscendC::GlobalTensor<int32_t> expandIdxGMTensor;
        expandIdxGMTensor.SetGlobalBuffer((__gm__ int32_t *)gmExpandIdx + startTokenId);
        AscendC::DataCopyExtParams expertIdsCntParams = {1U, static_cast<uint32_t>(sendTokenNum * sizeof(uint32_t)),
                                                         0U, 0U, 0U};
        AscendC::SetFlag<AscendC::HardEvent::S_MTE3>(0);
        AscendC::WaitFlag<AscendC::HardEvent::S_MTE3>(0);
        AscendC::DataCopyPad(expandIdxGMTensor, expertCountTensor, expertIdsCntParams);
    }

    CATLASS_DEVICE void
    SendCoreFunc(GM_ADDR gmX, GM_ADDR gmExpertIds, GM_ADDR gmMoeSmoothScales, GM_ADDR gmX1, GM_ADDR gmX1Scale,
                 GM_ADDR gmExpandIdx, GM_ADDR gmXActiveMask)
    {
        // The expert-id copy and the count sweep already ran for every AIV in PrepareAndSendTokenCount,
        // so ubOffset carries on from there and SendToMoeExprt reuses the same base.
        sendToMoeAivNum = sendCoreNum;
        AscendC::SetDeqScale((half)1.000000e+00f);
        SendToMoeExprt(gmX, gmExpandIdx, gmMoeSmoothScales);
        AscendC::PipeBarrier<PIPE_ALL>();
    }

    CATLASS_DEVICE
    void shareQuantCoreFunc(GM_ADDR gmX, GM_ADDR gmShareSmoothScales, GM_ADDR gmShareX1Token, GM_ADDR gmShareX1Scale)
    {
        int64_t subUbOffset = 0;
        uint32_t quantTokenPerCore = axisBS / shareQuantCoreNum;
        uint32_t remainTokenNum = axisBS % shareQuantCoreNum;
        uint32_t startTokenId = quantTokenPerCore * shareQuantCoreIdx;
        if (shareQuantCoreIdx < remainTokenNum) {
            quantTokenPerCore += 1;
            startTokenId += shareQuantCoreIdx;
        } else {
            startTokenId += remainTokenNum;
        }
        uint32_t endTokenId = startTokenId + quantTokenPerCore;
        if (startTokenId >= axisBS) {
            return;
        }
        AscendC::SetDeqScale(static_cast<half>(1.0));
        AscendC::GlobalTensor<XType> srcXGMTensor;
        srcXGMTensor.SetGlobalBuffer((__gm__ XType*)gmX);
        AscendC::GlobalTensor<int8_t> dstXInt8GMTensor;
        dstXInt8GMTensor.SetGlobalBuffer((__gm__ int8_t*)gmShareX1Token);
        AscendC::GlobalTensor<float> dstXScaleGMTensor;
        dstXScaleGMTensor.SetGlobalBuffer((__gm__ float*)gmShareX1Scale);
        AscendC::GlobalTensor<float> shareSmoothScaleGMTensor;
        shareSmoothScaleGMTensor.SetGlobalBuffer((__gm__ float*)gmShareSmoothScales);

        AscendC::LocalTensor<XType> xInTensor[BUFFER_NUM];
        xInTensor[0] = resource.ubBuf.template GetBufferByByte<XType>(subUbOffset);
        subUbOffset += CEIL_UP(tokenLength * sizeof(XType));
        xInTensor[1] = resource.ubBuf.template GetBufferByByte<XType>(subUbOffset);
        subUbOffset += CEIL_UP(tokenLength * sizeof(XType));
        AscendC::LocalTensor shareSmoothScaleTensor = resource.ubBuf.template GetBufferByByte<float>(subUbOffset);
        if constexpr(EXEC_FLAG & EXEC_FLAG_SMOOTH_QUANT) {
            subUbOffset += CEIL_UP(tokenLength * sizeof(float));
            AscendC::DataCopy(shareSmoothScaleTensor, shareSmoothScaleGMTensor, tokenLength);
            AscendC::SetFlag<AscendC::HardEvent::MTE2_V>(EVENT_ID2);
            AscendC::WaitFlag<AscendC::HardEvent::MTE2_V>(EVENT_ID2);
        }
        xFp32TmpTensor_ = resource.ubBuf.template GetBufferByByte<float>(subUbOffset);
        subUbOffset += CEIL_UP(tokenLength * sizeof(float));
        xFp32AbsTensor_ = resource.ubBuf.template GetBufferByByte<float>(subUbOffset);
        subUbOffset += CEIL_UP(tokenLength * sizeof(float));
        xRowMaxTensor_ = resource.ubBuf.template GetBufferByByte<float>(subUbOffset);
        subUbOffset += CEIL_UP(UB_BLOCK_SIZE);

        int32_t outBufferNum = (UB_SIZE - subUbOffset) / hCommuSize;
        if (outBufferNum > MAX_OUT_BUFFER_NUM) {
            outBufferNum = MAX_OUT_BUFFER_NUM;
        }
        AscendC::LocalTensor<int8_t> yInt8Tensor[MAX_OUT_BUFFER_NUM];
        AscendC::LocalTensor<float> yFp32Tensor[MAX_OUT_BUFFER_NUM];
        for (int i = 0; i < outBufferNum; ++i) {
            yInt8Tensor[i] = resource.ubBuf.template GetBufferByByte<int8_t>(subUbOffset);
            yFp32Tensor[i] = yInt8Tensor[i].template ReinterpretCast<float>();
            subUbOffset += CEIL_UP(hCommuSize);
            AscendC::SetFlag<AscendC::HardEvent::MTE3_S>(i);
            AscendC::SetFlag<AscendC::HardEvent::MTE3_V>(i);
        }
        // double buffer
        AscendC::SetFlag<AscendC::HardEvent::V_MTE2>(0);
        AscendC::SetFlag<AscendC::HardEvent::V_MTE2>(1);
        AscendC::DataCopyExtParams dataCopyParamsFloat = {1U, sizeof(float), 0U, 0U, 0U};
        for (uint32_t tokenIndex = startTokenId; tokenIndex < endTokenId; ++tokenIndex) {
            uint32_t index = (tokenIndex & 1) ? 0 : 1;
            int32_t eventId = (tokenIndex & 1) ? 0 : 1;
            uint32_t outIndex = tokenIndex % outBufferNum;
            int32_t outEventId = tokenIndex % outBufferNum;
            AscendC::WaitFlag<AscendC::HardEvent::V_MTE2>(eventId);
            AscendC::DataCopy(xInTensor[index], srcXGMTensor[tokenIndex * tokenLength], tokenLength);
            AscendC::SetFlag<AscendC::HardEvent::MTE2_V>(eventId);
            AscendC::WaitFlag<AscendC::HardEvent::MTE2_V>(eventId);
            AscendC::WaitFlag<AscendC::HardEvent::MTE3_V>(outEventId);
            QuantToken(xInTensor[index], shareSmoothScaleTensor, yInt8Tensor[outIndex], outEventId);
            AscendC::SetFlag<AscendC::HardEvent::V_MTE2>(eventId);
            AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(outEventId);
            AscendC::WaitFlag<AscendC::HardEvent::S_MTE3>(outEventId);
            AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(outEventId);
            AscendC::DataCopy(dstXInt8GMTensor[tokenIndex * tokenLength], yInt8Tensor[outIndex], tokenLength);
            AscendC::DataCopyPad(
                dstXScaleGMTensor[tokenIndex], yFp32Tensor[outIndex][tokenLength / sizeof(float)], dataCopyParamsFloat);
            AscendC::SetFlag<AscendC::HardEvent::MTE3_V>(outEventId);
            AscendC::SetFlag<AscendC::HardEvent::MTE3_S>(outEventId);
        }
        for (int i = 0; i < outBufferNum; ++i) {
            AscendC::WaitFlag<AscendC::HardEvent::MTE3_S>(i);
            AscendC::WaitFlag<AscendC::HardEvent::MTE3_V>(i);
        }
        AscendC::WaitFlag<AscendC::HardEvent::V_MTE2>(0);
        AscendC::WaitFlag<AscendC::HardEvent::V_MTE2>(1);
        // Set GM to info AIC
        AscendC::PipeBarrier<PIPE_ALL>();
        AscendC::LocalTensor<int32_t> tmpLocalTensor = resource.ubBuf.template GetBufferByByte<int32_t>(subUbOffset);
        subUbOffset += CEIL_UP(UB_BLOCK_SIZE);
        tmpLocalTensor.SetValue(CV_FLAG_INDEX, vToCFlag);
        AscendC::SetFlag<AscendC::HardEvent::S_MTE3>(0);

        AscendC::GlobalTensor<int32_t> shareQuantTokenStateTensor;
        shareQuantTokenStateTensor.SetGlobalBuffer(
            (__gm__ int32_t*)(statusDataSpaceGm + SHARE_QUANT_SOFT_SYNC_OFFSET));
        AscendC::WaitFlag<AscendC::HardEvent::S_MTE3>(0);
        AscendC::SetAtomicAdd<int32_t>();
        // Atomic add
        AscendC::DataCopy(shareQuantTokenStateTensor, tmpLocalTensor, INT32_COUNT_PER_BLOCK);
        AscendC::SetAtomicNone();
        AscendC::PipeBarrier<PIPE_ALL>();
    }

    // Fallback for shapes the split poll cannot cover: every receive core builds the whole table from
    // the raw bucket heads, exactly as before this feature.
    CATLASS_DEVICE
    void RecvCountLegacy(int64_t ubOffset)
    {
        auto status = resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset);
        AscendC::GlobalTensor<int32_t> windowStatus;
        windowStatus.SetGlobalBuffer((__gm__ int32_t *)GetWindStateAddrByRankId(epRankId));
        const AscendC::DataCopyParams copyParams{static_cast<uint16_t>(expertCntUp), 1U,
            static_cast<uint16_t>(stateOffset / UB_BLOCK_SIZE - 1), 0U};
        const int32_t expectedFlag = state == 0 ? 0x3F800000 : 0;
        uint32_t readyPrefix = 0;
        // GetCumSumLegacy reads this same snapshot. Sum of the flag words can return NaN, and NaN
        // passes an out-of-range check because both comparisons are false, so a core would build its
        // prefix from a record that has not arrived. Each record's flag and count are published
        // together; require every flag in this copy before consuming the counts.
        while (readyPrefix < expertCntUp) {
            AscendC::DataCopy(status, windowStatus, copyParams);
            AscendC::SetFlag<AscendC::HardEvent::MTE2_S>(0);
            AscendC::WaitFlag<AscendC::HardEvent::MTE2_S>(0);
            for (readyPrefix = 0; readyPrefix < expertCntUp; ++readyPrefix) {
                if (status.GetValue(readyPrefix * INT32_COUNT_PER_BLOCK) != expectedFlag) {
                    break;
                }
            }
            if (readyPrefix < expertCntUp) {
                AscendC::SetFlag<AscendC::HardEvent::S_MTE2>(0);
                AscendC::WaitFlag<AscendC::HardEvent::S_MTE2>(0);
                SPIN_WAIT_CYCLES();
            }
        }
    }

    // Each group starts on a 32B boundary; only its first epRankSize entries are valid.
    __aicore__ inline uint32_t PrefixGroupStride() const
    {
        return (epRankSize + INT32_COUNT_PER_BLOCK - 1) / INT32_COUNT_PER_BLOCK * INT32_COUNT_PER_BLOCK;
    }

    CATLASS_DEVICE
    void GetCumSumLegacy(AscendC::LocalTensor<int32_t> &tokenPrefix, int64_t ubOffset)
    {
        auto statusTensor = resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset);
        const uint32_t prefixStride = PrefixGroupStride();
        int32_t tokenCount = 0;
        uint32_t statusIndex = 1;
        for (uint32_t group = 0; group < localExpertNum; ++group) {
            const uint32_t groupBase = group * prefixStride;
            for (uint32_t rank = 0; rank < epRankSize; ++rank) {
                tokenCount += statusTensor.GetValue(statusIndex);
                statusIndex += INT32_COUNT_PER_BLOCK;
                tokenPrefix.SetValue(groupBase + rank, tokenCount);
            }
        }
    }

    // The split poll needs one receive core per expert; with fewer cores than experts some expert would
    // never be published and every core would spin forever. The published record also has to fit in one
    // 512B line: header at word 0, prefix run starting at word 8. The per-core GM replica is that record
    // rounded to a 32B block, and RECV_PREFIX_COPY_STRIDE only holds it through EP64 (288B). A wider
    // record underflows the copy's dstStride, so those launches take the legacy prefix instead.
    __aicore__ inline bool UseSplitRecvCount() const
    {
        return Cam::FdmRecvState::UseSplit(localExpertNum, recvCoreNum, epRankSize);
    }

    // Words moved per record: the header plus one int32 per source rank, rounded up to a DataCopy
    // block so the strided publish stays 32B aligned. Derived from epRankSize, not a fixed floor, so
    // a wider world gets a wider record instead of silently truncating at a constant width.
    __aicore__ inline uint32_t PrefixCopyInts() const
    {
        return (RECV_PREFIX_DATA_INDEX + epRankSize + INT32_COUNT_PER_BLOCK - 1) /
               INT32_COUNT_PER_BLOCK * INT32_COUNT_PER_BLOCK;
    }

    __aicore__ inline uint32_t PrefixReplicateBytes() const
    {
        return recvCoreNum * PrefixCopyInts() * static_cast<uint32_t>(sizeof(int32_t));
    }

    // Record sits in the unused tail of the bucket-head block when that tail is long enough. One
    // expert per rank leaves no tail, so the record moves behind the replicate buffer instead of
    // being overwritten by the second core's copy.
    __aicore__ inline int64_t PrefixRecordBytes() const
    {
        return static_cast<int64_t>(PrefixCopyInts()) * static_cast<int64_t>(sizeof(int32_t));
    }

    __aicore__ inline int64_t PrefixExtraRecordBytes() const
    {
        int64_t heads = CEIL_UP(static_cast<int64_t>(expertCntUp) * UB_BLOCK_SIZE);
        int64_t recordInGap = static_cast<int64_t>(epRankSize) * UB_BLOCK_SIZE;
        return (recordInGap + PrefixRecordBytes() <= heads) ? 0 : PrefixRecordBytes();
    }

    __aicore__ inline int64_t ExpertPrefixRecordOffset(int64_t ubOffset) const
    {
        if (PrefixExtraRecordBytes() == 0) {
            return ubOffset + static_cast<int64_t>(epRankSize) * UB_BLOCK_SIZE;
        }
        return ubOffset + CEIL_UP(static_cast<int64_t>(expertCntUp) * UB_BLOCK_SIZE) +
               CEIL_UP(static_cast<int64_t>(PrefixReplicateBytes()));
    }

    // UB that RecvToken claims below the notify buffer: the per-rank cursor, two ping-pong payload
    // slots, the strided flag landing area, the gathered flag run, the gather pattern, the reduce
    // workspace and the scalar sum target. Every term has to be here -- a reservation short of what
    // RecvToken actually lays out puts the notify buffer inside one of these scratch areas.
    __aicore__ inline int64_t RecvTokenUbBytes() const
    {
        int64_t cursor = CEIL_UP(static_cast<int64_t>(epRankSize) * sizeof(int32_t));
        int64_t payload = 2 * CEIL_UP(static_cast<int64_t>(blockCntPerToken) * SPLIT_BLOCK_DATA_SIZE);
        // The strided read lands one whole 32B block per token block, so this is sized in blocks, not
        // in the blockCntPerToken floats the sum finally consumes.
        int64_t flags = CEIL_UP(static_cast<int64_t>(blockCntPerToken) * UB_BLOCK_SIZE);
        int64_t gathered = CEIL_UP(static_cast<int64_t>(blockCntPerToken) * sizeof(float));
        return cursor + payload + flags + gathered + CEIL_UP(UB_BLOCK_SIZE) +
               CEIL_UP(UB_BLOCK_SIZE * 8) + CEIL_UP(UB_BLOCK_SIZE);
    }

    // The bucket flag word is 0x3F800000 (float 1.0) on one launch and 0 on the next, so a stale
    // value left by the previous launch can never pass for complete.
    CATLASS_DEVICE
    void WaitLocalExpertArrival(int64_t ubOffset)
    {
        const int32_t expectedFlag = (state == 0) ? 0x3F800000 : 0;
        const uint32_t group = recvCoreIdx;
        auto statusTensor = resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset);
        AscendC::GlobalTensor<int32_t> windowInstatusFp32Tensor_;
        windowInstatusFp32Tensor_.SetGlobalBuffer((__gm__ int32_t *)GetWindStateAddrByRankId(epRankId));
        // epRankSize bucket heads, 32B each, stateOffset / UB_BLOCK_SIZE - 1 blocks apart.
        AscendC::DataCopyParams intriParams{static_cast<uint16_t>(epRankSize), 1,
                                            static_cast<uint16_t>(stateOffset / UB_BLOCK_SIZE - 1), 0};
        uint32_t bucketBase = group * epRankSize * (stateOffset / sizeof(int32_t));
        // Fold the arrival check on the vector pipe. The flags sit one per 32B block, so a gather
        // with pattern 1 collects them contiguously, and the bucket flag is exactly 1.0f (or 0) --
        // so a plain Sum of the gathered float view is the arrival count. That replaces epRankSize
        // serial scalar reads inside the spin, which is where the cost actually sat at EP64.
        auto arriveGather = resource.ubBuf.template GetBufferByByte<float>(ubOffset + RECV_ARRIVE_GATHER_OFFSET);
        auto arriveTmp = resource.ubBuf.template GetBufferByByte<uint32_t>(ubOffset + RECV_ARRIVE_TMP_OFFSET);
        auto arriveSum = resource.ubBuf.template GetBufferByByte<float>(ubOffset + RECV_ARRIVE_SUM_OFFSET);
        auto arriveTargetSrc = resource.ubBuf.template GetBufferByByte<float>(ubOffset + RECV_ARRIVE_TSRC_OFFSET);
        auto arriveTargetDst = resource.ubBuf.template GetBufferByByte<float>(ubOffset + RECV_ARRIVE_TARGET_OFFSET);
        uint32_t innerArrive =
            (epRankSize * static_cast<uint32_t>(sizeof(float)) + UB_ALIGN - 1) / UB_ALIGN * UB_ALIGN /
            static_cast<uint32_t>(sizeof(float));
        AscendC::SumParams arriveParams{1, innerArrive, epRankSize};
        // Each flag is exactly 1.0f, so "all arrived" is epRankSize of them added up. The sum has to
        // be built on the vector pipe: an aicore scalar cannot convert between float and unsigned.
        AscendC::Duplicate(arriveTargetSrc, 1.0f, epRankSize);
        AscendC::PipeBarrier<PIPE_V>();
        AscendC::Sum(arriveTargetDst, arriveTargetSrc, arriveParams);
        AscendC::SetFlag<AscendC::HardEvent::V_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::V_S>(0);
        const float arriveTarget = (expectedFlag == 0) ? 0.0f : arriveTargetDst.GetValue(0);
        arriveTmp.SetValue(0, 1);
        AscendC::SetFlag<AscendC::HardEvent::S_V>(0);
        AscendC::WaitFlag<AscendC::HardEvent::S_V>(0);
        uint64_t rsvdCnt = 0;
        bool bucketsReady = false;
        while (!bucketsReady) {
            AscendC::DataCopy(statusTensor, windowInstatusFp32Tensor_[bucketBase], intriParams);
            AscendC::SetFlag<AscendC::HardEvent::MTE2_V>(0);
            AscendC::WaitFlag<AscendC::HardEvent::MTE2_V>(0);
            AscendC::GatherMask(arriveGather, statusTensor.template ReinterpretCast<float>(), arriveTmp, true, 1,
                                {1, static_cast<uint16_t>(epRankSize), 1, 0}, rsvdCnt);
            AscendC::PipeBarrier<PIPE_V>();
            AscendC::Sum(arriveSum, arriveGather, arriveParams);
            AscendC::SetFlag<AscendC::HardEvent::V_S>(0);
            AscendC::WaitFlag<AscendC::HardEvent::V_S>(0);
            if (arriveSum.GetValue(0) == arriveTarget) {
                bucketsReady = true;
            } else {
                AscendC::SetFlag<AscendC::HardEvent::S_V>(0);
                AscendC::WaitFlag<AscendC::HardEvent::S_V>(0);
                SPIN_WAIT_CYCLES();
            }
        }
    }

    // Assemble this expert's prefix record in UB. The prefix run is the vector scan below.
    CATLASS_DEVICE
    void BuildExpertPrefixRecord(int64_t ubOffset)
    {
        const uint32_t group = recvCoreIdx;
        auto statusTensor = resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset);
        auto record = resource.ubBuf.template GetBufferByByte<int32_t>(ExpertPrefixRecordOffset(ubOffset));
        // Prefix over the source ranks, on the vector pipe. Each count sits in its own 32B block, so
        // shifting by d blocks is a d*32B shift -- always aligned, which is the whole reason the
        // scalar loop existed. log2(epRankSize) block adds replace epRankSize serial reads, and at
        // EP64 that is the difference between four adds and sixty-four scalar round trips.
        auto scanBuf = resource.ubBuf.template GetBufferByByte<int32_t>(RECV_PREFIX_SCAN_OFFSET);
        auto prefixDense = resource.ubBuf.template GetBufferByByte<int32_t>(RECV_PREFIX_DENSE_OFFSET);
        auto countPattern = resource.ubBuf.template GetBufferByByte<uint32_t>(RECV_PREFIX_PATTERN_OFFSET);
        AscendC::Adds(scanBuf, statusTensor, 0, epRankSize * INT32_COUNT_PER_BLOCK);
        AscendC::PipeBarrier<PIPE_V>();
        for (uint32_t step = 1; step < epRankSize; step <<= 1) {
            uint32_t shift = step * INT32_COUNT_PER_BLOCK;
            AscendC::Add(scanBuf[shift], scanBuf[0], scanBuf[shift],
                         (epRankSize - step) * INT32_COUNT_PER_BLOCK);
            AscendC::PipeBarrier<PIPE_V>();
        }
        // Pull word 1 of every block back into a dense run. GATHER_SECOND_NUM selects the second
        // element of each block, which is the count.
        countPattern.SetValue(0, static_cast<uint32_t>(GATHER_SECOND_NUM));
        AscendC::SetFlag<AscendC::HardEvent::S_V>(0);
        AscendC::WaitFlag<AscendC::HardEvent::S_V>(0);
        uint64_t prefixRsvd = 0;
        AscendC::GatherMask(prefixDense, scanBuf, countPattern, true, static_cast<uint32_t>(GATHER_SECOND_NUM),
                            {1, static_cast<uint16_t>(epRankSize), 1, 0}, prefixRsvd);
        AscendC::PipeBarrier<PIPE_V>();
        AscendC::Adds(record[RECV_PREFIX_DATA_INDEX], prefixDense, 0, epRankSize);
        AscendC::SetFlag<AscendC::HardEvent::V_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::V_S>(0);
        int32_t running = prefixDense.GetValue(epRankSize - 1);
        record(RECV_PREFIX_MAGIC_INDEX) = static_cast<int32_t>(RECV_PREFIX_MAGIC);
        record(RECV_PREFIX_TOTAL_INDEX) = running;
        // This core is the publisher for `group`, so it never has to wait for its own record: the
        // prefix run is still sitting in prefixDense. Keep the total and remember which expert it
        // belongs to, so LoadGroupPrefix can answer without a GM round trip. Reading it back would
        // depend on the store below having reached memory already, which it need not have.
        ownPublishGroup = static_cast<int32_t>(group);
        ownPrefixTotal = running;
        AscendC::SetFlag<AscendC::HardEvent::S_MTE3>(0);
        AscendC::WaitFlag<AscendC::HardEvent::S_MTE3>(0);
    }

    // Reproduce the record once per receive core, then let one strided copy spread the copies one
    // stride apart, so no two cores read the same line.
    CATLASS_DEVICE
    void ReplicateExpertPrefix(int64_t ubOffset)
    {
        const uint32_t group = recvCoreIdx;
        auto record = resource.ubBuf.template GetBufferByByte<int32_t>(ExpertPrefixRecordOffset(ubOffset));
        auto replicate = resource.ubBuf.template GetBufferByByte<int32_t>(
            ubOffset + CEIL_UP(expertCntUp * UB_BLOCK_SIZE));
        AscendC::SetFlag<AscendC::HardEvent::S_V>(0);
        AscendC::WaitFlag<AscendC::HardEvent::S_V>(0);
        uint32_t prefixCopyInts = PrefixCopyInts();
        for (uint32_t core = 0; core < recvCoreNum; ++core) {
            AscendC::Adds(replicate[core * prefixCopyInts], record, 0, prefixCopyInts);
        }
        AscendC::PipeBarrier<PIPE_V>();
        AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(0);
        AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(0);
        uint32_t prefixBlocks = prefixCopyInts / INT32_COUNT_PER_BLOCK;
        uint32_t lineBlocks = RECV_PREFIX_COPY_STRIDE / UB_BLOCK_SIZE;
        AscendC::DataCopyParams copyParams{static_cast<uint16_t>(recvCoreNum),
                                           static_cast<uint16_t>(prefixBlocks), 0,
                                           static_cast<uint16_t>(lineBlocks - prefixBlocks)};
        AscendC::GlobalTensor<int32_t> copyTensor;
        copyTensor.SetGlobalBuffer((__gm__ int32_t *)(gmReserved_ + RECV_PREFIX_COPY_BASE), RECV_PREFIX_COPY_INTS);
        uint32_t copyInts = RECV_PREFIX_COPY_STRIDE / sizeof(int32_t);
        AscendC::DataCopy(copyTensor[group * recvCoreNum * copyInts], replicate, copyParams);
        AscendC::SetFlag<AscendC::HardEvent::MTE3_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE3_S>(0);
    }

    // Raise one flag per receive core. Each flag owns a whole cache line, so the copy steps 512B
    // between them rather than writing them back to back.
    CATLASS_DEVICE
    void PublishExpertReadyFlags(int64_t ubOffset)
    {
        const uint32_t group = recvCoreIdx;
        const int32_t publishFlag = (state == 0) ? 1 : 2;
        AscendC::GlobalTensor<int32_t> flagTensor;
        flagTensor.SetGlobalBuffer((__gm__ int32_t *)(statusDataSpaceGm + Cam::FdmRecvState::FLAG_BASE),
                                   RECV_PREFIX_MAX_GROUPS * RECV_PERFLAG_GROUP_INTS);
        int64_t flagUbOffset = ubOffset + CEIL_UP(static_cast<int64_t>(expertCntUp) * UB_BLOCK_SIZE) +
                               CEIL_UP(static_cast<int64_t>(PrefixReplicateBytes())) + PrefixExtraRecordBytes();
        auto flagBuf = resource.ubBuf.template GetBufferByByte<int32_t>(flagUbOffset);
        // One Duplicate writes every flag: the mask selects element 0 of each 32B block, and one
        // repeat steps a whole 512B line, so a single vector instruction replaces a store per core.
        {
            uint64_t flagMask[2] = {0x1ULL, 0ULL};
            AscendC::Duplicate<int32_t>(flagBuf, publishFlag, flagMask, static_cast<uint8_t>(recvCoreNum), 1,
                                        static_cast<uint8_t>(RECV_PERFLAG_CORE_INTS / INT32_COUNT_PER_BLOCK));
        }
        // The flags are written on the vector pipe now, so the hand-over to the copy below is V->MTE3.
        AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(0);
        AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(0);
        uint16_t flagStep = static_cast<uint16_t>(RECV_PERFLAG_CORE_INTS / INT32_COUNT_PER_BLOCK - 1);
        AscendC::DataCopyParams flagParams{static_cast<uint16_t>(recvCoreNum), 1U, flagStep, flagStep};
        AscendC::DataCopy(flagTensor[group * RECV_PERFLAG_GROUP_INTS], flagBuf, flagParams);
        AscendC::SetFlag<AscendC::HardEvent::MTE3_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE3_S>(0);
    }

    // One receive core owns one local expert: it polls only that expert's epRankSize bucket flags and
    // publishes its running prefix, so the expertCntUp-bucket sweep runs once per expert instead of
    // once per receive core. No barrier at the end: each expert gates its own consumers, so expert 0
    // can be received while the rest are still being counted.
    CATLASS_DEVICE
    void RecvCount(int64_t ubOffset)
    {
        if (!UseSplitRecvCount()) {
            RecvCountLegacy(ubOffset);
            return;
        }
        if (recvCoreIdx >= localExpertNum) {
            return;
        }
        WaitLocalExpertArrival(ubOffset);
        BuildExpertPrefixRecord(ubOffset);
        ReplicateExpertPrefix(ubOffset);
        PublishExpertReadyFlags(ubOffset);
    }

    // Loads one expert's published prefix and turns it into absolute bucket boundaries, so the caller can
    // start that expert's recvToken without waiting for any later expert. base is the running sum of the
    // experts before this one; the return value is this expert's total.
    CATLASS_DEVICE
    int32_t LoadGroupPrefix(uint32_t group, AscendC::LocalTensor<int32_t> &groupPrefix,
                            int64_t ubOffset, int32_t base)
    {
        // Fast path for the core that published this expert. It already computed the prefix run and is
        // holding it in UB, so it must not wait on its own flag nor read its own record back: the store
        // it issued need not have reached memory yet, and the round trip it would take to find out is
        // what made the first prefix-wait expensive even on the publisher.
        if (ownPublishGroup >= 0 && static_cast<uint32_t>(ownPublishGroup) == group) {
            auto prefixDense = resource.ubBuf.template GetBufferByByte<int32_t>(RECV_PREFIX_DENSE_OFFSET);
            AscendC::Adds(groupPrefix, prefixDense, base, epRankSize);
            AscendC::SetFlag<AscendC::HardEvent::V_S>(0);
            AscendC::WaitFlag<AscendC::HardEvent::V_S>(0);
            int32_t selfTotal = ownPrefixTotal;
            return selfTotal;
        }
        const int32_t publishFlag = (state == 0) ? 1 : 2;
        // This core's own flag word: no two waiters share an address.
        const uint32_t flagByteOffset = group * Cam::FdmRecvState::GROUP_BYTES +
                                        recvCoreIdx * Cam::FdmRecvState::SLOT_BYTES;
        AscendC::GlobalTensor<int32_t> flagTensor;
        flagTensor.SetGlobalBuffer(
            (__gm__ int32_t *)(statusDataSpaceGm + Cam::FdmRecvState::FLAG_BASE + flagByteOffset),
            RECV_FLAG_BLOCK_INTS);
        // Back off with a plain empty loop. The old form read SYS_CNT twice per round to bound the wait,
        // but that counter is just a MOV from the system register -- it is not precise across cores and
        // it costs scalar work inside the spin. A fixed instruction count is enough to keep the poll
        // rate down, which is what the backoff is for. The gap is much wider than before: at 24 cores
        // polling, the old tens-of-cycles spacing kept the L2 port saturated and the measured wait was
        // mostly queuing behind the other waiters.
        constexpr uint32_t SPIN_ROUNDS = 64;
        auto flagBuf = resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset + RECV_FLAG_READ_OFFSET);
        AscendC::DataCopyParams flagParams{1U, 1U, 0U, 0U};
        bool flagSeen = false;
        while (!flagSeen) {
            AscendC::DataCopy(flagBuf, flagTensor[0], flagParams);
            AscendC::SetFlag<AscendC::HardEvent::MTE2_S>(0);
            AscendC::WaitFlag<AscendC::HardEvent::MTE2_S>(0);
            if (flagBuf(RECV_PREFIX_FLAG_INDEX) == publishFlag) {
                flagSeen = true;
            } else {
                for (uint32_t spin = 0; spin < SPIN_ROUNDS; ++spin) {
                    __asm__ __volatile__("");
                }
            }
        }
        // Each core reads its own copy of the record, so the cores never queue on one address.
        AscendC::GlobalTensor<int32_t> publishTensor;
        publishTensor.SetGlobalBuffer((__gm__ int32_t *)(gmReserved_ + RECV_PREFIX_COPY_BASE +
                                                         (group * recvCoreNum + recvCoreIdx) *
                                                             RECV_PREFIX_COPY_STRIDE),
                                      RECV_PREFIX_COPY_STRIDE / sizeof(int32_t));
        auto line = resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset);
        AscendC::DataCopy(line, publishTensor, PrefixCopyInts());
        AscendC::SetFlag<AscendC::HardEvent::MTE2_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE2_S>(0);
        AscendC::Adds(groupPrefix, line[RECV_PREFIX_DATA_INDEX], base, epRankSize);
        AscendC::SetFlag<AscendC::HardEvent::V_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::V_S>(0);
        int32_t expertTotal = line.GetValue(RECV_PREFIX_TOTAL_INDEX);
        // line is reused by the next group's copy, so the vector read above must retire first.
        AscendC::SetFlag<AscendC::HardEvent::V_MTE2>(0);
        AscendC::WaitFlag<AscendC::HardEvent::V_MTE2>(0);
        return expertTotal;
    }

    CATLASS_DEVICE
    void InitRecvRankCursor(AscendC::LocalTensor<int32_t> &rankCursor,
                            AscendC::LocalTensor<int32_t> &groupPrefix, uint32_t expertStart,
                            uint32_t startTokenIdx, uint32_t endTokenIdx)
    {
        uint32_t bucketBegin = expertStart;
        for (uint32_t rank = 0; rank < epRankSize; ++rank) {
            const uint32_t bucketEnd = static_cast<uint32_t>(groupPrefix.GetValue(rank));
            uint32_t begin = startTokenIdx > bucketBegin ? startTokenIdx : bucketBegin;
            uint32_t end = endTokenIdx < bucketEnd ? endTokenIdx : bucketEnd;
            rankCursor.SetValue(rank, begin < end ? begin - bucketBegin : bucketEnd - bucketBegin);
            bucketBegin = bucketEnd;
        }
    }

    // Waits until every 512B block of one token has landed, by summing that token's block tails.
    // The tails were filled at the sender before any payload was written and are never rewritten, so
    // a tail becomes visible exactly when its own block's payload does -- the flag and the data it
    // guards travel in the same 512B unit. Consumed tails are cleared after all experts are received.
    CATLASS_DEVICE
    bool TokenBlocksReady(GM_ADDR tokAddr, AscendC::LocalTensor<float> &flagBuf,
                          AscendC::LocalTensor<float> &gatherBuf,
                          AscendC::LocalTensor<uint32_t> &flagPattern,
                          AscendC::LocalTensor<float> &reduceWork, AscendC::LocalTensor<float> &sumOut)
    {
        AscendC::GlobalTensor<float> flagGlobal;
        flagGlobal.SetGlobalBuffer((__gm__ float *)(tokAddr + SPLIT_BLOCK_DATA_SIZE));
        // One 32B block per 512B unit: blockLen 1 block, then skip the 480B payload (15 blocks), so the
        // period between flags is 16 blocks = 512B. Getting this wrong reads payload bytes as flags.
        AscendC::DataCopyParams flagParams{static_cast<uint16_t>(blockCntPerToken), 1U,
                                           static_cast<uint16_t>(SPLIT_BLOCK_DATA_INTS / INT32_COUNT_PER_BLOCK),
                                           0U};
        AscendC::DataCopy(flagBuf, flagGlobal, flagParams);
        AscendC::SetFlag<AscendC::HardEvent::MTE2_V>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE2_V>(0);
        // The tails land one whole 32B block each, so consecutive flags sit eight elements apart and
        // seven of every eight elements are padding copies of the same flag. Pull word 0 of every block
        // into a dense run before summing, the same way RecvCount reads the bucket flags: summing
        // flagBuf directly would weigh the early blocks eight times each and reach the target while
        // most of the token was still in flight. One repeat per block, mask bit 0 only, so the repeat
        // stride is a single block.
        uint64_t rsvdCnt = 0;
        AscendC::GatherMask(gatherBuf, flagBuf, flagPattern, true, 1,
                            {1, static_cast<uint16_t>(blockCntPerToken), 1, 0}, rsvdCnt);
        AscendC::PipeBarrier<PIPE_V>();
        AscendC::ReduceSum(sumOut, gatherBuf, reduceWork, static_cast<int32_t>(blockCntPerToken));
        AscendC::SetFlag<AscendC::HardEvent::V_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::V_S>(0);
        float arrived = sumOut.GetValue(0);
        AscendC::SetFlag<AscendC::HardEvent::S_MTE2>(0);
        AscendC::WaitFlag<AscendC::HardEvent::S_MTE2>(0);
        return arrived == blockFlagSum;
    }

    // Ping-pong so the write of one token overlaps the read of the next: the payload read is MTE2
    // and the output write is MTE3, two different pipes.
    CATLASS_DEVICE
    void LayoutRecvTokenScratch(int64_t ubOffset, AscendC::LocalTensor<int32_t> &rankCursor,
                                AscendC::LocalTensor<int8_t> (&dataBuf)[BUFFER_NUM],
                                AscendC::LocalTensor<float> &flagBuf, AscendC::LocalTensor<float> &gatherBuf,
                                AscendC::LocalTensor<uint32_t> &flagPattern, AscendC::LocalTensor<float> &reduceWork,
                                AscendC::LocalTensor<float> &sumOut)
    {
        int64_t subUbOffset = ubOffset;
        rankCursor = resource.ubBuf.template GetBufferByByte<int32_t>(subUbOffset);
        subUbOffset += CEIL_UP(epRankSize * sizeof(int32_t));
        for (int32_t bufIdx = 0; bufIdx < BUFFER_NUM; ++bufIdx) {
            dataBuf[bufIdx] = resource.ubBuf.template GetBufferByByte<int8_t>(subUbOffset);
            subUbOffset += CEIL_UP(blockCntPerToken * SPLIT_BLOCK_DATA_SIZE);
        }
        // Sized in 32B blocks: the strided read puts one whole block per token block here, and only
        // word 0 of each is the flag.
        flagBuf = resource.ubBuf.template GetBufferByByte<float>(subUbOffset);
        subUbOffset += CEIL_UP(blockCntPerToken * UB_BLOCK_SIZE);
        gatherBuf = resource.ubBuf.template GetBufferByByte<float>(subUbOffset);
        subUbOffset += CEIL_UP(blockCntPerToken * sizeof(float));
        flagPattern = resource.ubBuf.template GetBufferByByte<uint32_t>(subUbOffset);
        subUbOffset += CEIL_UP(UB_BLOCK_SIZE);
        reduceWork = resource.ubBuf.template GetBufferByByte<float>(subUbOffset);
        subUbOffset += CEIL_UP(UB_BLOCK_SIZE * 8);
        sumOut = resource.ubBuf.template GetBufferByByte<float>(subUbOffset);
    }

    // Walk forward while this rank keeps delivering. On the first token that is not fully landed,
    // move to the next rank instead of spinning: the ranks fill independently, so the token holding
    // us up is rarely the one that arrives next.
    CATLASS_DEVICE
    bool RecvReadyRanks(GM_ADDR gmX1, uint32_t groupId, uint32_t expertStart, uint32_t endTokenIdx,
                        uint32_t &curRecvTokenCount, AscendC::LocalTensor<int32_t> &rankCursor,
                        AscendC::LocalTensor<int32_t> &groupPrefix,
                        AscendC::LocalTensor<int8_t> (&dataBuf)[BUFFER_NUM],
                        AscendC::LocalTensor<float> &flagBuf, AscendC::LocalTensor<float> &gatherBuf,
                        AscendC::LocalTensor<uint32_t> &flagPattern, AscendC::LocalTensor<float> &reduceWork,
                        AscendC::LocalTensor<float> &sumOut, AscendC::GlobalTensor<int8_t> &tokGlobal,
                        AscendC::GlobalTensor<int8_t> &expandXOutGlobal,
                        AscendC::GlobalTensor<float> &scaleOut, AscendC::DataCopyExtParams &scaleParams,
                        AscendC::DataCopyParams &payloadParams)
    {
        bool progressed = false;
        // Restart at the expert boundary on every poll, including when the first ranks are empty.
        uint32_t bucketBegin = expertStart;
        for (uint32_t rank = 0; rank < epRankSize; ++rank) {
            const uint32_t bucketEnd = static_cast<uint32_t>(groupPrefix.GetValue(rank));
            uint32_t end = endTokenIdx < bucketEnd ? endTokenIdx : bucketEnd;
            uint32_t ordinalEnd = end > bucketBegin ? end - bucketBegin : 0;
            uint32_t winOffset = rank * moeExpertNumPerRank + groupId;
            GM_ADDR wAddr = (__gm__ uint8_t *)GetWindAddrByRankId(epRankId) + winOffset * expertPerSizeOnWin;
            for (uint32_t j = static_cast<uint32_t>(rankCursor.GetValue(rank)); j < ordinalEnd; ++j) {
                GM_ADDR tokAddr = wAddr + j * hCommuSize;
                if (!TokenBlocksReady(tokAddr, flagBuf, gatherBuf, flagPattern, reduceWork, sumOut)) {
                    break;
                }
                uint32_t outputRow = bucketBegin + j;
                uint32_t bufIdx = curRecvTokenCount & 1U;
                auto dense = dataBuf[bufIdx];
                auto denseFp32 = dense.template ReinterpretCast<float>();
                expandXOutGlobal.SetGlobalBuffer((__gm__ int8_t *)gmX1 + outputRow * tokenLength, tokenLength);
                // Release this slot only once its previous write has drained.
                AscendC::WaitFlag<AscendC::HardEvent::MTE3_MTE2>(bufIdx);
                tokGlobal.SetGlobalBuffer((__gm__ int8_t *)tokAddr);
                AscendC::DataCopy(dense, tokGlobal, payloadParams);
                AscendC::SetFlag<AscendC::HardEvent::MTE2_MTE3>(bufIdx);
                AscendC::WaitFlag<AscendC::HardEvent::MTE2_MTE3>(bufIdx);
                // The dequant scale rides at the end of the dense payload, where QuantTokenFp32 put it.
                AscendC::DataCopyPad(scaleOut[outputRow], denseFp32[tokenLength / sizeof(float)], scaleParams);
                AscendC::DataCopy(expandXOutGlobal, dense, tokenLength);
                AscendC::SetFlag<AscendC::HardEvent::MTE3_MTE2>(bufIdx);
                rankCursor.SetValue(rank, j + 1);
                ++curRecvTokenCount;
                progressed = true;
            }
            bucketBegin = bucketEnd;
        }
        return progressed;
    }

    // Reconstruct the same rotating assignment for receiving and for the later flag cleanup.
    CATLASS_DEVICE
    void GetRecvAssignment(uint32_t expertStart, uint32_t expertEnd, uint32_t startCoreIdx,
                           uint32_t &startTokenIdx, uint32_t &coreTokenCount)
    {
        uint32_t currentM = expertEnd - expertStart;
        uint32_t logicalCoreIdx = (recvCoreIdx + recvCoreNum - startCoreIdx) % recvCoreNum;
        uint32_t tokensPerCore = currentM / recvCoreNum;
        uint32_t remainder = currentM % recvCoreNum;
        startTokenIdx = expertStart + logicalCoreIdx * tokensPerCore +
                        (logicalCoreIdx < remainder ? logicalCoreIdx : remainder);
        coreTokenCount = tokensPerCore + (logicalCoreIdx < remainder ? 1 : 0);
    }

    // Each core clears only the tokens it received, after its receive loop for all experts has ended.
    CATLASS_DEVICE
    void ClearRecvTokenFlags(AscendC::LocalTensor<int32_t> &tokenPrefix, int64_t ubOffset,
                             uint32_t maxCoreTokenCount)
    {
        // RecvToken has drained both payload buffers. Reuse dataBuf[0] after rankCursor:
        // 480 bytes per block can stage 15 tokens' worth of 32-byte flag tails.
        static_assert(SPLIT_BLOCK_FLAG_BYTES == UB_BLOCK_SIZE);
        constexpr uint32_t maxBatch = SPLIT_BLOCK_DATA_SIZE / UB_BLOCK_SIZE;
        const uint32_t batchTokens = maxCoreTokenCount < maxBatch ? maxCoreTokenCount : maxBatch;
        const int64_t dataOffset = ubOffset + CEIL_UP(epRankSize * sizeof(int32_t));
        auto zeros = resource.ubBuf.template GetBufferByByte<float>(dataOffset);
        AscendC::Duplicate<float>(zeros, 0.0f, batchTokens * blockCntPerToken * UB_BLOCK_SIZE / sizeof(float));
        AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(0);
        AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(0);
        AscendC::DataCopyParams clearParams{1U, 1U, 0U, static_cast<uint16_t>(SPLIT_BLOCK_DATA_SIZE / UB_BLOCK_SIZE)};
        AscendC::GlobalTensor<float> flags;
        GM_ADDR window = GetWindAddrByRankId(epRankId);
        const uint32_t prefixStride = PrefixGroupStride();
        uint32_t expertStart = 0;
        uint32_t startCoreIdx = 0;
        for (uint32_t groupId = 0; groupId < localExpertNum; ++groupId) {
            const uint32_t groupBase = groupId * prefixStride;
            const uint32_t expertEnd = static_cast<uint32_t>(tokenPrefix.GetValue(groupBase + epRankSize - 1));
            uint32_t startTokenIdx;
            uint32_t coreTokenCount;
            GetRecvAssignment(expertStart, expertEnd, startCoreIdx, startTokenIdx, coreTokenCount);
            // Advance the same rotation as RecvCoreFunc even when this core owns no tokens.
            uint32_t bucketBegin = expertStart;
            startCoreIdx = (startCoreIdx + expertEnd - expertStart) % recvCoreNum;
            expertStart = expertEnd;
            if (coreTokenCount == 0) {
                continue;
            }
            const uint32_t endTokenIdx = startTokenIdx + coreTokenCount;
            for (uint32_t rank = 0; rank < epRankSize && bucketBegin < endTokenIdx; ++rank) {
                const uint32_t bucketEnd = static_cast<uint32_t>(tokenPrefix.GetValue(groupBase + rank));
                const uint32_t begin = startTokenIdx > bucketBegin ? startTokenIdx : bucketBegin;
                const uint32_t end = endTokenIdx < bucketEnd ? endTokenIdx : bucketEnd;
                // Flag tails stay 512 bytes apart across tokens only within this rank/expert bucket.
                for (uint32_t j = begin; j < end; j += batchTokens) {
                    const uint32_t count = end - j < batchTokens ? end - j : batchTokens;
                    const uint32_t winOffset = rank * moeExpertNumPerRank + groupId;
                    GM_ADDR wAddr = window + winOffset * expertPerSizeOnWin + (j - bucketBegin) * hCommuSize;
                    flags.SetGlobalBuffer((__gm__ float *)(wAddr + SPLIT_BLOCK_DATA_SIZE));
                    clearParams.blockCount = static_cast<uint16_t>(count * blockCntPerToken);
                    AscendC::DataCopy(flags, zeros, clearParams);
                }
                bucketBegin = bucketEnd;
            }
        }
        AscendC::PipeBarrier<PIPE_MTE3>();
    }

    CATLASS_DEVICE
    void RecvToken(GM_ADDR gmX1, GM_ADDR gmX1Scale, uint32_t groupId, uint32_t expertStart,
                   uint32_t startTokenIdx, uint32_t coreTokenCount,
                   AscendC::LocalTensor<int32_t> &groupPrefix, int64_t ubOffset)
    {
        AscendC::LocalTensor<int32_t> rankCursor;
        AscendC::LocalTensor<int8_t> dataBuf[BUFFER_NUM];
        AscendC::LocalTensor<float> flagBuf;
        AscendC::LocalTensor<float> gatherBuf;
        AscendC::LocalTensor<uint32_t> flagPattern;
        AscendC::LocalTensor<float> reduceWork;
        AscendC::LocalTensor<float> sumOut;
        LayoutRecvTokenScratch(ubOffset, rankCursor, dataBuf, flagBuf, gatherBuf, flagPattern, reduceWork, sumOut);

        uint32_t endTokenIdx = startTokenIdx + coreTokenCount;
        InitRecvRankCursor(rankCursor, groupPrefix, expertStart, startTokenIdx, endTokenIdx);

        AscendC::DataCopyExtParams scaleParams = {1U, sizeof(float), 0U, 0U, 0U};
        // One strided read takes the 480B payload of every block: blockLen 15 blocks (480B), stride
        // 1 block (32B), so the flag tails are stepped over and the payload lands dense.
        AscendC::DataCopyParams payloadParams{static_cast<uint16_t>(blockCntPerToken),
                                              static_cast<uint16_t>(SPLIT_BLOCK_DATA_INTS / INT32_COUNT_PER_BLOCK),
                                              1U, 0U};
        AscendC::GlobalTensor<int8_t> tokGlobal;
        AscendC::GlobalTensor<int8_t> expandXOutGlobal;
        AscendC::GlobalTensor<float> scaleOut;
        scaleOut.SetGlobalBuffer((__gm__ float *)gmX1Scale);
        // Mask bit 0 only, reused by every arrival check below, so it is written once here.
        flagPattern.SetValue(0, 1);
        AscendC::SetFlag<AscendC::HardEvent::S_V>(0);
        AscendC::WaitFlag<AscendC::HardEvent::S_V>(0);
        // Seed both slots so the first two reads have a matching release.
        AscendC::SetFlag<AscendC::HardEvent::MTE3_MTE2>(0);
        AscendC::SetFlag<AscendC::HardEvent::MTE3_MTE2>(1);
        uint32_t curRecvTokenCount = 0;
        while (curRecvTokenCount < coreTokenCount) {
            if (!RecvReadyRanks(gmX1, groupId, expertStart, endTokenIdx, curRecvTokenCount, rankCursor, groupPrefix,
                                dataBuf, flagBuf, gatherBuf, flagPattern, reduceWork, sumOut, tokGlobal,
                                expandXOutGlobal, scaleOut, scaleParams, payloadParams)) {
                SPIN_WAIT_CYCLES();
            }
        }
        AscendC::WaitFlag<AscendC::HardEvent::MTE3_MTE2>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE3_MTE2>(1);
        AscendC::PipeBarrier<PIPE_ALL>();
    }

    CATLASS_DEVICE
    void NotifyExpertTokens(AscendC::LocalTensor<int32_t> &notifyTensor, uint32_t groupId,
                            uint32_t coreTokenCount)
    {
        for (uint32_t field = 0; field < INT32_COUNT_PER_BLOCK; ++field) {
            notifyTensor.SetValue(field, 0);
        }
        notifyTensor.SetValue(CV_FLAG_INDEX, vToCFlag);
        notifyTensor.SetValue(GROUP_ID_INDEX, groupId);
        notifyTensor.SetValue(SELF_COUNT_INDEX, coreTokenCount);
        AscendC::SetFlag<AscendC::HardEvent::S_MTE3>(0);

        AscendC::GlobalTensor<int32_t> groupTokenNumStateTensor;
        groupTokenNumStateTensor.SetGlobalBuffer((__gm__ int32_t *)(statusDataSpaceGm + GROUP_TOKEN_NUM_OFFSET));
        AscendC::WaitFlag<AscendC::HardEvent::S_MTE3>(0);
        AscendC::SetAtomicAdd<int32_t>();
        AscendC::DataCopy(groupTokenNumStateTensor[groupId * GROUP_INFO_SIZE], notifyTensor,
                          INT32_COUNT_PER_BLOCK);
        AscendC::SetAtomicNone();
        AscendC::PipeBarrier<PIPE_ALL>();
    }

    // Group 0 writes a private fractal instead of joining the shared atomic-add record. Every other
    // expert still publishes through that record.
    CATLASS_DEVICE
    void NotifyExpertArrival(AscendC::LocalTensor<int32_t> &notifyTensor, uint32_t groupId,
                             uint32_t coreTokenCount)
    {
        AscendC::PipeBarrier<PIPE_ALL>();
        if (useFirstExpertPrivate && groupId == 0) {
            // Private slot, no atomics, so the 24 cores never serialise on one word. The slot is a
            // whole fractal filled with the flag: the cube-side fold needs the flag on every row of
            // its A tile, and a slot whose every byte is the same value gives it that whatever
            // fractal order the load imposes. Nothing else goes in -- no group id, no count. The
            // count would corrupt the byte sum, and it is already published, once per core, in the
            // receive-prefix record that RecvCount wrote before this flag.
            AscendC::Duplicate(notifyTensor, vToCFlag, FIRST_EXPERT_SLOT_INTS);
            AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(0);
            AscendC::GlobalTensor<int32_t> ackTensor;
            ackTensor.SetGlobalBuffer((__gm__ int32_t *)(statusDataSpaceGm + Cam::FdmRecvState::ACK_BASE +
                                                         recvCoreIdx * FIRST_EXPERT_SLOT_BYTES),
                                      FIRST_EXPERT_SLOT_INTS);
            AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(0);
            AscendC::DataCopy(ackTensor, notifyTensor, FIRST_EXPERT_SLOT_INTS);
            AscendC::PipeBarrier<PIPE_ALL>();
        } else {
            NotifyExpertTokens(notifyTensor, groupId, coreTokenCount);
        }
    }

    // Every boundary is in tokenPrefix by now, so the public table is written once instead of
    // competing with the per-expert publishes.
    CATLASS_DEVICE
    void PublishEpSendCount(GM_ADDR gmEpSendCount, AscendC::LocalTensor<int32_t> &tokenPrefix)
    {
        AscendC::GlobalTensor<int32_t> sendCountsGlobal;
        sendCountsGlobal.SetGlobalBuffer(reinterpret_cast<__gm__ int32_t *>(gmEpSendCount));
        // DataCopyPad rounds each UB row up to 32 bytes and writes only its valid bytes to GM.
        // With no row padding the entire table is one contiguous block.
        const bool packed = epRankSize == PrefixGroupStride();
        const uint32_t blockElems = packed ? expertCntUp : epRankSize;
        AscendC::DataCopyExtParams copyParams = {
            static_cast<uint16_t>(packed ? 1U : localExpertNum),
            static_cast<uint32_t>(blockElems * sizeof(int32_t)), 0U, 0U, 0U};
        AscendC::SetFlag<AscendC::HardEvent::S_MTE3>(0);
        AscendC::WaitFlag<AscendC::HardEvent::S_MTE3>(0);
        AscendC::DataCopyPad(sendCountsGlobal, tokenPrefix, copyParams);
        AscendC::PipeBarrier<PIPE_ALL>();
    }

    // Deep fuse only, recv core 0 only: zero the swiglu-done table (with its 25th publish
    // row) before anything can write it - the first producer write needs the AIC's group-0
    // MMADs, which need recv core 0's group-0 notify, which is issued well after this point.
    // Without this zero the table keeps the previous launch's counters and every
    // WaitSendCoresDone passes instantly - the barrier goes inert and the quant races the
    // dequant (reads in-flight swiglu rows, clobbers unconsumed x1/x1Scale).
    CATLASS_DEVICE
    void ZeroSendDoneTable()
    {
        if constexpr ((EXEC_FLAG & EXEC_FLAG_DEEP_FUSE) != 0) {
            if (recvCoreIdx == 0) {
                AscendC::LocalTensor<float> zeroTensor =
                    resource.ubBuf.template GetBufferByByte<float>(0);
                uint32_t zeroCount = NOTIFY_TABLE_ROWS * NOTIFY_TABLE_ROW_STRIDE;
                AscendC::Duplicate<float>(zeroTensor, 0.0f, zeroCount);
                AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(0);
                AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(0);
                AscendC::GlobalTensor<float> tableTensor;
                tableTensor.SetGlobalBuffer(
                    (__gm__ float *)(statusDataSpaceGm + SEND_DONE_TABLE_OFFSET));
                AscendC::DataCopy(tableTensor, zeroTensor, zeroCount);
                AscendC::PipeBarrier<PIPE_ALL>();
            }
        }
    }

    CATLASS_DEVICE
    void RecvCoreFunc(GM_ADDR gmX1, GM_ADDR gmX1Scale, GM_ADDR gmEpSendCount)
    {
        ZeroSendDoneTable();
        ubOffset = 0;
        // RecvCount's bucket heads and publish staging share this first block, so tokenPrefix starts
        // after both. The replicated staging grows with epRankSize; a record that does not fit in the
        // head-block tail is reserved behind it, and the per-core flags occupy a full block at the end.
        int64_t subUbOffset = CEIL_UP(static_cast<int64_t>(expertCntUp) * UB_BLOCK_SIZE) +
                              CEIL_UP(static_cast<int64_t>(PrefixReplicateBytes())) +
                              PrefixExtraRecordBytes() + CEIL_UP(RECV_FLAG_STAGE_BYTES);
        auto tokenPrefix = resource.ubBuf.template GetBufferByByte<int32_t>(subUbOffset);
        const uint32_t prefixStride = PrefixGroupStride();
        subUbOffset += static_cast<int64_t>(localExpertNum) * prefixStride * sizeof(int32_t);
        // Scratch for one published record line, loaded per expert below.
        int64_t recordUbOffset = subUbOffset;
        subUbOffset += CEIL_UP(RECV_PREFIX_GROUP_STRIDE);
        const bool splitRecv = UseSplitRecvCount();
        RecvCount(ubOffset);
        if (!splitRecv) {
            // The legacy path re-reads the same bucket heads RecvCount just filled, so it needs the
            // barrier. The split path does not: RecvCount ends on an MTE3_S wait, which leaves both its
            // MTE3 copies and its scalar stores retired, and the prefix line LoadGroupPrefix fills lives
            // in a different UB region from the bucket heads, so nothing downstream can observe a
            // half-finished publish.
            AscendC::PipeBarrier<PIPE_ALL>();
            GetCumSumLegacy(tokenPrefix, ubOffset);
            AscendC::PipeBarrier<PIPE_ALL>();
        }

        // RecvToken now holds two ping-pong payload slots plus the flag/reduce scratch, so the notify
        // buffer has to be reserved past all of that rather than past a single token copy. It is the
        // last claim below the high scratch at RECV_ARRIVE_GATHER_OFFSET and needs a full
        // FIRST_EXPERT_SLOT_BYTES, not one block: the group-0 path stages a whole fractal of flag words
        // here before copying it to this core's private slot.
        int64_t notifyUbOffset = subUbOffset + RecvTokenUbBytes();
        auto notifyTensor = resource.ubBuf.template GetBufferByByte<int32_t>(notifyUbOffset);
        uint32_t startCoreIdx = 0;
        uint32_t expertStart = 0;
        uint32_t maxCoreTokenCount = 0;
        int32_t prefixBase = 0;
        for (uint32_t groupId = 0; groupId < localExpertNum; ++groupId) {
            // Both Adds paths and all scalar readers share this 32-byte-aligned UB row.
            auto groupPrefix = tokenPrefix[groupId * prefixStride];
            uint32_t expertEnd;
            if (splitRecv) {
                // Only this expert's own record is needed, so an early expert starts moving tokens while
                // the later ones are still being counted. LoadGroupPrefix returns this expert's total and
                // the running prefix is exactly the last bucket boundary, so the caller does not need to
                // read that word back: a scalar read right after the vector add stalls the scalar unit
                // behind the vector pipe, and that stall showed up as a gap before recv-token.
                prefixBase += LoadGroupPrefix(groupId, groupPrefix, recordUbOffset, prefixBase);
                expertEnd = static_cast<uint32_t>(prefixBase);
            } else {
                expertEnd = static_cast<uint32_t>(groupPrefix.GetValue(epRankSize - 1));
            }
            uint32_t currentM = expertEnd - expertStart;
            uint32_t startTokenIdx;
            uint32_t coreTokenCount;
            GetRecvAssignment(expertStart, expertEnd, startCoreIdx, startTokenIdx, coreTokenCount);
            if (coreTokenCount > 0) {
                maxCoreTokenCount = coreTokenCount > maxCoreTokenCount ? coreTokenCount : maxCoreTokenCount;
                RecvToken(gmX1, gmX1Scale, groupId, expertStart, startTokenIdx, coreTokenCount,
                          groupPrefix, subUbOffset);
            }

            // Every receive core notifies every expert, including empty assignments.
            NotifyExpertArrival(notifyTensor, groupId, coreTokenCount);
            startCoreIdx = (startCoreIdx + currentM) % recvCoreNum;
            expertStart = expertEnd;
        }
        if (maxCoreTokenCount > 0) {
            ClearRecvTokenFlags(tokenPrefix, subUbOffset, maxCoreTokenCount);
        }
        if (recvCoreIdx == 0) {
            PublishEpSendCount(gmEpSendCount, tokenPrefix);
        }
    }

    CATLASS_DEVICE
    void CompCoreFunc(GM_ADDR gmCVSwapBuff, __gm__ ElementScale *gmShareMm1Scale, __gm__ ElementScale *gmScale,
                __gm__ ElementPerTokenScale *gmShareTokenScale, __gm__ ElementPerTokenScale *gmTokenScale,
                __gm__ float *gmShareSwigluOutput, __gm__ float *gmSwigluOutput, __gm__ ElementGroupList *gmGroupList,
                uint32_t shareN, uint32_t n, uint32_t k, LayoutScale layoutShareScale, LayoutScale layoutScale,
                LayoutPerTokenScale wholeLayoutPerTokenScale,
                __gm__ ElementDequantScale *gmDequantScale, LayoutDequantScale layoutDequantScale,
                __gm__ ElementOutput *gmOutput, LayoutOutput layoutOutput,
                __gm__ ElementDequantScale *gmShareX2Scale, __gm__ ElementOutput *gmShareX2,
                LayoutOutput layoutShareOutput)
    {
        uint32_t coreNumPerGroup = recvCoreNum;
        int64_t gmGroupOffsetC = 0;
        int64_t gmGroupOffsetScale = 0;
        int64_t gmGroupOffsetPerTokenScale = 0;
        int64_t gmGroupOffsetD = 0;
        // swiglu-quant output offsets, advanced per group right after each group's quant.
        int64_t gmPtrOutputOffset = 0;
        int64_t gmDequantScaleOffset = 0;
        // swiglu-output read offset for per-group quant (float rows of width n),
        // kept in lock-step with gmGroupOffsetD.
        int64_t gmSwigluOutputOffset = 0;

        {
            BlockScheduler blockScheduler;
            // BlockEpilogue and BlockQuant share the same UB region: the epilogue is allocated
            // first from offset 0 and BlockQuant later reuses the same region; their usage is
            // serialized per group by SyncEpilogueQuantHandoff(). Do NOT chain the quant buffers
            // after the epilogue's (epilogue ~134KB + quant ~110KB exceeds the 192KB UB of 910C).
            size_t ubOffset = 0;
            BlockEpilogue blockEpilogue(resource, EpilogueParams{}, &ubOffset);
            // Scratch for the swiglu-done row broadcast (768B = 24 cells x 32B), right
            // above the epilogue's UB region, clear of the wait scratch at 140KB.
            int64_t notifyUbOffset = static_cast<int64_t>((ubOffset + UB_ALIGN - 1) / UB_ALIGN * UB_ALIGN);
            // UB scratch for the partitioned swiglu-done wait (WaitSendCoresDone), ~2.5KB:
            // above the epilogue region and the notify scratch, inside the 192KB UB.
            int64_t quantWaitUbOffset = 140 * 1024;
            // UB stagings above the epilogue region (which ends at notifyUbOffset), back to
            // back and DISJOINT: the swiglu-done announce staging at notifyUbOffset (768B
            // for a normal core, but the LAST send core doubles it to 1536B so its one
            // contiguous DataCopy can carry its own row plus the 25th publish row), then
            // the currentM row staging (2304B). Disjoint means no restage can clobber a
            // pending copy's source in either direction - the old layout let the row
            // staging overlap the announce staging at notifyUbOffset, so a restage racing
            // a pending copy published one staging's content under the other's name.
            // 3.8KB total, inside the gap below the 140KB wait scratch.
            int64_t rowStagingUbOffset =
                notifyUbOffset + 2 * NOTIFY_TABLE_CELLS * INT32_COUNT_PER_BLOCK *
                                    static_cast<int64_t>(sizeof(int32_t));

            uint32_t target = 1;
            uint32_t currentM = 0;
            uint32_t startCoreIdx = 0;
            // Independent rotation cursor for the quant tiles. startCoreIdx MUST mirror the
            // AIC-side rotation exactly (it is the soft-sync block<->flag pairing contract), so
            // only the dequant loops may advance it; the quant loops rotate on their own cursor.
            uint32_t quantStartCoreIdx = 0;
            // Version switch: with QUANT_ON_RECV_CORE the deep-fuse quant runs on the recv
            // cores (RecvQuantCoreFunc); CompCoreFunc then only produces the swiglu output and
            // the per-group announcement. Shallow mode always quantizes here (no recv cores).
            constexpr bool kQuantOnSendCore = !QUANT_ON_RECV_CORE || ((EXEC_FLAG & EXEC_FLAG_DEEP_FUSE) == 0);
            AscendC::ListTensorDesc gmScaleListTensor;
            AscendC::GlobalTensor<ElementGroupList> groupList;
            groupList.SetGlobalBuffer(gmGroupList);
            AscendC::GlobalTensor<int32_t> groupTokenNumStateTensor;
            if constexpr (EXEC_FLAG & EXEC_FLAG_SHARED_EXPERT) {
                currentM = axisBS;
                GemmCoord inGroupProblemShape{currentM, shareN, k};
                layout::RowMajor layoutC = {currentM, shareN};
                LayoutPerTokenScale layoutPerTokenScale =
                    wholeLayoutPerTokenScale.GetTileLayout(inGroupProblemShape.template GetCoordByAxis<0>());
                LayoutD layoutD = layout::RowMajor{currentM, shareN};

                EpilogueParams epilogueParams{
                    reinterpret_cast<__gm__ ElementC *>(gmCVSwapBuff) + gmGroupOffsetC,
                    gmShareMm1Scale, layoutShareScale,
                    gmShareTokenScale, layoutPerTokenScale,
                    gmShareSwigluOutput, layoutD
                };

                blockScheduler.Update(inGroupProblemShape, L1TileShape::ToCoordMN());
                blockEpilogue.UpdateParams(epilogueParams);
                uint32_t coreLoops = blockScheduler.GetCoreLoops();

                GemmCoord blockShapeMNK = L1TileShape::ToCoord();
                uint32_t startLoopIdx = ((compCoreIdx < startCoreIdx) ? (compCoreIdx + aiCoreGroupNum) : compCoreIdx)
                                            - startCoreIdx;
                for (uint32_t loopIdx = startLoopIdx; loopIdx < coreLoops; loopIdx += aiCoreGroupNum) {
                    GemmCoord blockCoordMNK = blockScheduler.GetBlockCoord(loopIdx);
                    GemmCoord actualBlockShapeMNK = blockScheduler.GetActualBlockShape(blockCoordMNK);
                    CheckSyncFlag(statusDataSpaceGm + SOFT_SYNC_OFFSET, static_cast<uint8_t>(compCoreIdx), target,
                             resource.ubBuf.template GetBufferByByte<int32_t>(quantWaitUbOffset));
                    target += 1;
                    blockEpilogue(blockShapeMNK, blockCoordMNK, actualBlockShapeMNK,
                                  true, Callback{}, static_cast<bool>(EXEC_FLAG & EXEC_FLAG_DEEP_FUSE));
                }
                startCoreIdx = (startCoreIdx + coreLoops) % aiCoreGroupNum;
                gmGroupOffsetC += currentM * shareN;
                // swiglu-quant for shared expert: continue right after dequant on the same core,
                // no inter-core notification needed. The quant loop rotates on quantStartCoreIdx
                // (independent cursor), so the dequant rotation stays mirrored with the AIC side.
                {
                    // Hand the swiglu output (GM) and the shared UB region over to BlockQuant:
                    // wait for the epilogue's MTE3 writes to complete before reading in.
                    SyncEpilogueQuantHandoff();
                    // Announce that this core's shared swiglu writes are drained. The consumers
                    // (Version A: the send cores themselves below; Version B: the recv cores in
                    // RecvQuantCoreFunc) wait for every send core's announcement, which also
                    // implies the shared MMADs are done (shareX1 fully consumed). Event 1 is
                    // the shared expert's dequant.
                    NotifySendCoreDone(NOTIFY_EVENT_SEQ_SHARED_EXPERT, notifyUbOffset);
                    if constexpr (kQuantOnSendCore) {
                        WaitSendCoresDone(NOTIFY_EVENT_SEQ_SHARED_EXPERT, quantWaitUbOffset);
                        uint32_t nOut = shareN / 2;
                        uint32_t quantRowOnce = 0;
                        CalQuantRow(nOut, quantRowOnce);
                        typename BlockQuant<ArchTag>::Params quantParams;
                        auto swigluLayout = layout::RowMajor{currentM, shareN};
                        quantParams = typename BlockQuant<ArchTag>::Params {
                            gmShareSwigluOutput, swigluLayout,
                            gmShareX2Scale, layoutDequantScale,
                            gmShareX2, layoutShareOutput,
                            quantRowOnce,           nOut};
                        BlockQuant<ArchTag> blockQuant(resource, quantParams, /*isSharedExpert=*/true);
                        RunSwigluQuantBlocks(blockQuant, currentM, nOut, quantRowOnce,
                                             static_cast<bool>(EXEC_FLAG & EXEC_FLAG_DEEP_FUSE),
                                             compCoreIdx, quantStartCoreIdx);
                        // Hand the UB region back to BlockEpilogue for the routed expert groups.
                        SyncEpilogueQuantHandoff();
                        // gmm2 moving forward: announce the shared quant output is complete.
                        NotifyGmm2QuantDone(localExpertNum, notifyUbOffset);
                    }
                }
            }
            gmScaleListTensor = AscendC::ListTensorDesc(reinterpret_cast<__gm__ void *>(gmScale));
            __gm__ ElementScale* gmScalePtr;
            if constexpr (!(EXEC_FLAG & EXEC_FLAG_TENSOR_LIST)) {
                gmScalePtr = reinterpret_cast<__gm__ ElementScale*>(gmScaleListTensor.GetDataPtr<int32_t>(0));
            }
            // per-group BlockQuant: constructed once here (reusing the BlockEpilogue's UB region
            // from offset 0; the handoffs are serialized by SyncEpilogueQuantHandoff), and updated
            // per group via UpdateParams. Its event IDs (3,2) and UB region are disjoint in time
            // from BlockEpilogue's, so both stay alive together without conflict.
            uint32_t nOut = n / 2;
            uint32_t quantRowOnce = 0;
            CalQuantRow(nOut, quantRowOnce);
            typename BlockQuant<ArchTag>::Params quantParams;
            auto swigluLayout = layout::RowMajor{quantRowOnce, n};
            quantParams = typename BlockQuant<ArchTag>::Params {
                gmSwigluOutput, swigluLayout,
                gmDequantScale, layoutDequantScale,
                gmOutput, layoutOutput,
                quantRowOnce,           nOut};
            BlockQuant<ArchTag> blockQuant(resource, quantParams);
            for (uint32_t groupIdx = 0; groupIdx < localExpertNum; ++groupIdx) {
                if constexpr (EXEC_FLAG & EXEC_FLAG_DEEP_FUSE) {
                    if (useFirstExpertPrivate && groupIdx == 0) {
                        // Same as the cubes, on the second half of the published slots: group 0's
                        // completion lives in the folded sum because only the fold can decide when every
                        // receive core has arrived.
                        WaitFirstExpertSlot(FIRST_EXPERT_AIV_SLOT_BASE + compCoreIdx, coreNumPerGroup);
                        currentM = FirstExpertTokenCount(compCoreIdx);
                    } else {
                        // just like AIC
                        groupTokenNumStateTensor.SetGlobalBuffer((__gm__ int32_t *)
                                                                (statusDataSpaceGm + GROUP_TOKEN_NUM_OFFSET) +
                                                                groupIdx * GROUP_INFO_SIZE);
                        uint32_t expected = coreNumPerGroup * vToCFlag;
                        WaitGroupTokenNumReady(groupTokenNumStateTensor, expected);
                        currentM = groupTokenNumStateTensor.GetValue(GROUP_TOKEN_COUNT);
                    }
                } else {
                    currentM = (groupIdx == 0) ? groupList.GetValue(groupIdx)
                                                : (groupList.GetValue(groupIdx) - groupList.GetValue(groupIdx - 1));
                }
                GemmCoord inGroupProblemShape{currentM, n, k};
                LayoutPerTokenScale layoutPerTokenScale =
                    wholeLayoutPerTokenScale.GetTileLayout(inGroupProblemShape.template GetCoordByAxis<0>());
                LayoutD layoutD = layout::RowMajor{currentM, n};
                EpilogueParams epilogueParams;
                if constexpr (EXEC_FLAG & EXEC_FLAG_TENSOR_LIST) {
                    gmScalePtr = reinterpret_cast<__gm__ ElementScale*>(
                                    gmScaleListTensor.GetDataPtr<int32_t>(groupIdx));
                    epilogueParams = EpilogueParams {
                                                reinterpret_cast<__gm__ ElementC *>(gmCVSwapBuff) + gmGroupOffsetC,
                                                gmScalePtr, layoutScale,
                                                gmTokenScale + gmGroupOffsetPerTokenScale, layoutPerTokenScale,
                                                gmSwigluOutput + gmGroupOffsetD, layoutD};
                } else {
                    epilogueParams = EpilogueParams{
                                                reinterpret_cast<__gm__ ElementC *>(gmCVSwapBuff) + gmGroupOffsetC,
                                                gmScalePtr + gmGroupOffsetScale,
                                                layoutScale,
                                                gmTokenScale + gmGroupOffsetPerTokenScale,
                                                layoutPerTokenScale,
                                                gmSwigluOutput + gmGroupOffsetD,
                                                layoutD};
                }
                blockScheduler.Update(inGroupProblemShape, L1TileShape::ToCoordMN());
                blockEpilogue.UpdateParams(epilogueParams);
                uint32_t coreLoops = blockScheduler.GetCoreLoops();

                GemmCoord blockShapeMNK = L1TileShape::ToCoord();
                uint32_t startLoopIdx =
                    ((compCoreIdx < startCoreIdx) ? (compCoreIdx + aiCoreGroupNum) : compCoreIdx) - startCoreIdx;
                for (uint32_t loopIdx = startLoopIdx; loopIdx < coreLoops; loopIdx += aiCoreGroupNum) {
                    GemmCoord blockCoordMNK = blockScheduler.GetBlockCoord(loopIdx);
                    GemmCoord actualBlockShapeMNK = blockScheduler.GetActualBlockShape(blockCoordMNK);
                    CheckSyncFlag(statusDataSpaceGm + SOFT_SYNC_OFFSET, static_cast<uint8_t>(compCoreIdx), target,
                             resource.ubBuf.template GetBufferByByte<int32_t>(quantWaitUbOffset));
                    target += 1;
                    blockEpilogue(blockShapeMNK, blockCoordMNK, actualBlockShapeMNK,
                                  true, Callback{}, static_cast<bool>(EXEC_FLAG & EXEC_FLAG_DEEP_FUSE));
                }

                gmGroupOffsetC += currentM * n;
                if constexpr (!(EXEC_FLAG & EXEC_FLAG_TENSOR_LIST)) {
                    gmGroupOffsetScale += inGroupProblemShape.n();
                }
                gmGroupOffsetPerTokenScale += inGroupProblemShape.m();
                gmGroupOffsetD += currentM * n;

                startCoreIdx = (startCoreIdx + coreLoops) % aiCoreGroupNum;
                // swiglu-quant for this group: continue right after dequant on the same core
                // (Version A) or hand it to the recv cores (Version B). The quant loop rotates
                // on quantStartCoreIdx (independent cursor), so the dequant rotation stays
                // mirrored with the AIC side.
                {
                    // Hand the swiglu output (GM) and the shared UB region over to BlockQuant:
                    // wait for the epilogue's MTE3 writes to complete before reading in.
                    SyncEpilogueQuantHandoff();
                    // Announce that this core's group swiglu writes are drained: this group's
                    // quant tiles read swiglu rows written by every send core, and the quant's
                    // x2/x2Scale output overwrites the x1/x1Scale rows this group's MMADs have
                    // consumed, so nobody may quantize the group before every core has drained
                    // its group writes. Routed group g is event g + 2.
                    if constexpr (GMM2_MOVING_FORWARD && (EXEC_FLAG & EXEC_FLAG_DEEP_FUSE)) {
                        if (compCoreIdx == aiCoreGroupNum - 1) {
                            // gmm2 moving forward: publish this group's currentM - the value
                            // this core already read for its dequant params, no recomputation -
                            // into the currentM table (one 768B row = 24 private consumer
                            // cells) with ONE Duplicate + ONE contiguous MTE3 copy, BEFORE the
                            // announce below: the row lands first on this core's MTE3 FIFO,
                            // and the ReducePermute-side consumers gate on the publish row
                            // that this same announce writes out in one 1536B op (see
                            // NotifySendCoreDone), so each currentM read is ordered behind
                            // the write. The writer is the LAST send core, not core 0:
                            // blocks are dealt from core 0 forward, so the last core can
                            // never carry extra blocks (only it can end up with a blank
                            // tail), finishes each group's dequant earliest, and puts the
                            // per-group publish flag on the wire with the least lead for
                            // the gmm2 ReducePermute side to lose - which is what makes
                            // the per-group wait cheap enough to keep.
                            // 2304B staging right above the announce staging, disjoint
                            // from it (see rowStagingUbOffset at the top): a restage of
                            // either can no longer clobber the other's pending copy.
                            AscendC::LocalTensor<int32_t> mRowTensor =
                                resource.ubBuf.template GetBufferByByte<int32_t>(rowStagingUbOffset);
                            AscendC::PipeBarrier<PIPE_ALL>();
                            AscendC::Duplicate<int32_t>(mRowTensor, static_cast<int32_t>(currentM),
                                                        GMM2_GROUP_M_ROW_STRIDE);
                            AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(V_MTE3_STAGING_DRAIN_EVENT_ID);
                            AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(V_MTE3_STAGING_DRAIN_EVENT_ID);
                            AscendC::GlobalTensor<int32_t> mGm;
                            mGm.SetGlobalBuffer(Gmm2GroupMTable(gmGroupList) +
                                                static_cast<uint64_t>(groupIdx) * GMM2_GROUP_M_ROW_STRIDE);
                            AscendC::DataCopy(mGm, mRowTensor, GMM2_GROUP_M_ROW_STRIDE);
                            // Drain before the announce restages this scratch. Both this row
                            // copy and the announce's flag copy are MTE3 on this one core, so
                            // order them with the in-pipe MTE3 barrier - NOT the MTE3_S event
                            // pair: that gates only the S pipe while the announce's restage
                            // runs on V, and MTE3_S event 0 is already a handoff channel in
                            // this core's quant path, so the pair could be cross-satisfied and
                            // the drain was never guaranteed - the announce pattern overwrote
                            // the row staging mid-copy and every consumer read a poisoned
                            // currentM (the source of the old MTE-fault/precision failures).
                            AscendC::PipeBarrier<PIPE_MTE3>();
                        }
                    }
                    NotifySendCoreDone(groupIdx + NOTIFY_EVENT_SEQ_ROUTED_GROUP_BASE, notifyUbOffset);
                    if constexpr (kQuantOnSendCore) {
                        WaitSendCoresDone(groupIdx + NOTIFY_EVENT_SEQ_ROUTED_GROUP_BASE, quantWaitUbOffset);
                        auto swigluLayout = layout::RowMajor{currentM, n};
                        quantParams = typename BlockQuant<ArchTag>::Params {
                            gmSwigluOutput + gmSwigluOutputOffset, swigluLayout,
                            gmDequantScale + gmDequantScaleOffset, layoutDequantScale,
                            gmOutput + gmPtrOutputOffset, layoutOutput,
                            quantRowOnce,           nOut};
                        blockQuant.UpdateParams(quantParams);
                        RunSwigluQuantBlocks(blockQuant, currentM, nOut, quantRowOnce,
                                             static_cast<bool>(EXEC_FLAG & EXEC_FLAG_DEEP_FUSE),
                                             compCoreIdx, quantStartCoreIdx);
                        gmDequantScaleOffset += currentM;
                        gmPtrOutputOffset += currentM * nOut;
                        gmSwigluOutputOffset += currentM * n;
                        // Hand the UB region back to BlockEpilogue for the next group.
                        SyncEpilogueQuantHandoff();
                        // gmm2 moving forward: announce this group's quant output is complete.
                        NotifyGmm2QuantDone(groupIdx, notifyUbOffset);
                    }
                }
            }
        }
        AscendC::PipeBarrier<PIPE_ALL>();
    }

    // The shared expert's slice of RecvQuantCoreFunc: wait for every send core's shared
    // swiglu output to drain, quantize it, then announce the shared quant done to gmm2's
    // AIC. Runs before the routed groups' loop - the shared swiglu output is produced
    // first. Event 1 is the shared expert's dequant.
    CATLASS_DEVICE
    void RecvQuantSharedExpert(Params const &params, uint32_t &quantStartCoreIdx,
                               int64_t quantWaitUbOffset, int64_t gmm2NotifyUbOffset)
    {
        if constexpr (EXEC_FLAG & EXEC_FLAG_SHARED_EXPERT) {
            WaitSendCoresDone(NOTIFY_EVENT_SEQ_SHARED_EXPERT, quantWaitUbOffset);
            uint32_t currentM = params.bs;
            uint32_t nOut = params.shareN / 2;
            uint32_t quantRowOnce = 0;
            CalQuantRow(nOut, quantRowOnce);
            typename BlockQuant<ArchTag>::Params quantParams;
            auto swigluLayout = layout::RowMajor{currentM, params.shareN};
            quantParams = typename BlockQuant<ArchTag>::Params {
                reinterpret_cast<__gm__ float *>(params.gmShareSwigluOut), swigluLayout,
                (__gm__ ElementDequantScale *)params.gmShareX2Scale, params.layoutDequantScale,
                (__gm__ ElementOutput *)params.gmShareX2, params.layoutShareOutput,
                quantRowOnce,           nOut};
            BlockQuant<ArchTag> blockQuant(resource, quantParams, /*isSharedExpert=*/true);
            RunSwigluQuantBlocks(blockQuant, currentM, nOut, quantRowOnce, true, recvCoreIdx,
                                 quantStartCoreIdx);
            // Drain the shared quant writes, then announce to gmm2's AIC.
            SyncEpilogueQuantHandoff();
            NotifyGmm2QuantDone(localExpertNum, gmm2NotifyUbOffset);
        }
    }

    // Read this recv worker's private currentM cell for one routed group out of the gmm2
    // currentM table. The caller's swiglu-done wait has already seen every send core's
    // group-g announce, and the row writer writes the row before its announce (one core's
    // MTE3 FIFO), so the row has formally landed. The V core reads the 32B cell with ONE
    // MTE2 DataCopy (L2 path, no DCCI) - the wait scratch is dead once the wait returned.
    // GetValue is a SCALAR (S-pipe) read, so the drain sync is the MTE2->S event: an
    // MTE2_V here gated the V pipe only and left the S pipe free to read the scratch
    // before the copy landed - stale scratch content poisoned every downstream address
    // computed from currentM (the old MTE-fault trigger).
    CATLASS_DEVICE
    uint32_t ReadGroupMCell(Params const &params, uint32_t groupIdx, int64_t scratchUbOffset)
    {
        AscendC::LocalTensor<int32_t> mCellTensor =
            resource.ubBuf.template GetBufferByByte<int32_t>(scratchUbOffset);
        AscendC::GlobalTensor<int32_t> groupMTensor;
        groupMTensor.SetGlobalBuffer(
            Gmm2GroupMTable(reinterpret_cast<__gm__ ElementGroupList *>(params.ptrGroupList)) +
            static_cast<int64_t>(groupIdx) * GMM2_GROUP_M_ROW_STRIDE +
            static_cast<int64_t>(GMM2_GROUP_M_AIV_COL_BASE + aivIdx) * INT32_COUNT_PER_BLOCK);
        AscendC::DataCopy(mCellTensor, groupMTensor, INT32_COUNT_PER_BLOCK);
        AscendC::SetFlag<AscendC::HardEvent::MTE2_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE2_S>(0);
        return static_cast<uint32_t>(mCellTensor.GetValue(0));
    }

    // Version B of the per-group swiglu-quant (QUANT_ON_RECV_CORE): runs on the recv cores,
    // which are otherwise idle after RecvCoreFunc. The quant of group g overlaps with the send
    // cores' dequant of the following groups (each 1C2V group = epilogue AIV + quant AIV).
    // Sync: wait for the send cores' swiglu-done announcement of each group — that also implies
    // the group's MMADs are done, so the quant's x2/x2Scale output only overwrites x1/x1Scale
    // rows that have already been consumed. Only called in deep-fuse mode.
    CATLASS_DEVICE
    void RecvQuantCoreFunc(Params const &params)
    {
        // Make sure RecvCoreFunc's own pipe usage is complete before reusing its UB region.
        AscendC::PipeBarrier<PIPE_ALL>();
        auto gmSwigluOutput = reinterpret_cast<__gm__ float *>(params.gmSwigluOut);
        // Rotation cursor shared by the shared-expert and routed quant phases (recv cores).
        uint32_t quantStartCoreIdx = 0;
        // UB scratch for the partitioned swiglu-done wait (WaitSendCoresDone), ~2.5KB: above
        // the BlockQuant's worst-case footprint (~176.1KB), below the notify scratch.
        int64_t quantWaitUbOffset = 177 * 1024;
        // Scratch for the gmm2 quant-done notifications (32B): above the quant-wait scratch
        // at 177KB (it ends at ~179.5KB; a BlockQuant itself is bounded at ~176KB from
        // offset 0 by the CalQuantRow budget) and inside this file's 184KB UB budget - the
        // old 184KB base sat exactly on the budget line and only worked because the
        // physical UB is 192KB.
        int64_t gmm2NotifyUbOffset = 183 * 1024;

        RecvQuantSharedExpert(params, quantStartCoreIdx, quantWaitUbOffset, gmm2NotifyUbOffset);

        uint32_t n = params.problemShape.n();
        uint32_t nOut = n / 2;
        uint32_t quantRowOnce = 0;
        CalQuantRow(nOut, quantRowOnce);
        typename BlockQuant<ArchTag>::Params quantParams;
        auto swigluLayout = layout::RowMajor{quantRowOnce, n};
        quantParams = typename BlockQuant<ArchTag>::Params {
            gmSwigluOutput, swigluLayout,
            params.ptrDequantScale, params.layoutDequantScale,
            params.ptrOutput, params.layoutOutput,
            quantRowOnce,           nOut};
        BlockQuant<ArchTag> blockQuant(resource, quantParams);
        int64_t gmSwigluOutputOffset = 0;
        int64_t gmPtrOutputOffset = 0;
        int64_t gmDequantScaleOffset = 0;
        for (uint32_t groupIdx = 0; groupIdx < localExpertNum; ++groupIdx) {
            // Wait until every send core has drained this group's swiglu writes; by then the
            // group's MMADs are done as well and the token count (GROUP_TOKEN_COUNT) is stable.
            WaitSendCoresDone(groupIdx + NOTIFY_EVENT_SEQ_ROUTED_GROUP_BASE, quantWaitUbOffset);
            uint32_t currentM = ReadGroupMCell(params, groupIdx, quantWaitUbOffset);
            if (currentM > 0) {
                auto groupSwigluLayout = layout::RowMajor{currentM, n};
                quantParams = typename BlockQuant<ArchTag>::Params {
                    gmSwigluOutput + gmSwigluOutputOffset, groupSwigluLayout,
                    params.ptrDequantScale + gmDequantScaleOffset, params.layoutDequantScale,
                    params.ptrOutput + gmPtrOutputOffset, params.layoutOutput,
                    quantRowOnce,           nOut};
                blockQuant.UpdateParams(quantParams);
                RunSwigluQuantBlocks(blockQuant, currentM, nOut, quantRowOnce, true, recvCoreIdx,
                                     quantStartCoreIdx);
                gmDequantScaleOffset += currentM;
                gmPtrOutputOffset += currentM * nOut;
                gmSwigluOutputOffset += currentM * n;
                // Drain this group's quant writes.
                SyncEpilogueQuantHandoff();
            }
            // gmm2's AIC waits for EVERY group, empty ones included (its wait comes before it
            // even reads the group size) - the announcement must be unconditional, otherwise a
            // zero-token expert group deadlocks the AIC's WaitGmm2QuantReady spin.
            NotifyGmm2QuantDone(groupIdx, gmm2NotifyUbOffset);
        }
    }

    CATLASS_DEVICE
    void AivInitParams(Params const &params)
    {
        moeExpertNumPerRank = params.moeExpertNumPerRank;

        epRankSize = params.epRankSize;
        epRankId = params.epRankId;
        expertCntUp = epRankSize * moeExpertNumPerRank;
        localExpertNum = moeExpertNumPerRank;
        moeExpertNum = params.moeExpertNum;
        tokenLength = params.tokenLen;

        hOutSize = tokenLength * sizeof(int8_t);
        // The payload of one token is its quantised bytes followed by the per-token dequant scale, laid
        // out densely and then spread over 512B blocks with a 32B flag tail each. Rounding happens on
        // the dense payload, so a token that fills its last block exactly costs no extra block.
        uint32_t payloadBytes = hOutSize + static_cast<uint32_t>(sizeof(float));
        blockCntPerToken = (payloadBytes + SPLIT_BLOCK_DATA_SIZE - 1) / SPLIT_BLOCK_DATA_SIZE;
        denseTokenBytes = CEIL_UP(blockCntPerToken * SPLIT_BLOCK_DATA_SIZE);
        scaleParamPad = 0;
        hCommuSize = blockCntPerToken * SPLIT_BLOCK_SIZE;
        axisHCommu = hCommuSize / sizeof(int8_t);
        axisBS = params.bs;
        activeMaskBsCnt = axisBS;
        axisK = params.topK;
        uint32_t maxAxisBs = params.globalBs / epRankSize;

        stateOffset = expertCntUp > MAX_EXPERTS_FULL_STATE_SLOT ? STATE_OFFSET >> 1 : STATE_OFFSET;
        expertPerSizeOnWin = maxAxisBs * tokenLength * sizeof(XType);
        gmReserved_ = params.gmReserved;
        // Same predicate as the cube side: the slot array and the fold's matmul shape are sized for
        // exactly this many cores, and the token count comes from the record only the split path writes.
        useFirstExpertPrivate = (aiCoreGroupNum == FIRST_EXPERT_CORE_SLOT) && UseSplitRecvCount();
    }

    CATLASS_DEVICE
    void AivInitState()
    {
        // state of data sapce
        winDataSizeOffset = dataState * epRankSize * expertPerSizeOnWin * moeExpertNumPerRank;
        GM_ADDR statusSpaceGm_ = GetWindStateAddrByRankId(epRankId);
        AscendC::GlobalTensor<int32_t> selfStatusTensor;
        selfStatusTensor.SetGlobalBuffer((__gm__ int32_t *)(statusSpaceGm_ + SELF_STATE_OFFSET));
        // One 512B line per core. A scalar flush here cleans and invalidates a whole line, and at the
        // old 128B stride four cores shared one, so they took turns evicting each other's words. The
        // stride is the only thing that changes; the slot still only uses its first word, and the DMA
        // still moves a single 32B block, so neither the value nor the flip cadence moves with it.
        state = LoadStateSlotByDma(selfStatusTensor, aivIdx * SELF_STATE_SLOT_INTS);
        sumTarget = state == 0 ? 1.0f : 0.0f;
        tokenFlag = state == 0 ? TOKEN_FLAG_1 : TOKEN_FLAG_2;
        // aicore forbids an explicit unsigned-to-float cast. Multiplying by a float constant does the
        // conversion implicitly, which is the same reason the reference implementation writes it this way.
        blockFlagSum = 1.0f * static_cast<int32_t>(blockCntPerToken);
        StoreStateSlotByDma(selfStatusTensor, aivIdx * SELF_STATE_SLOT_INTS, state == 0 ? 0x3F800000 : 0);
    }

    CATLASS_DEVICE
    void UpdateAndCleanInfo(__gm__ ElementGroupList_ *ptrGroupList, GM_ADDR gmEpSendCount, GM_ADDR gmExpertTokenNums)
    {
        // Shallow mode only (deep fuse calls this from a !DEEP_FUSE guard): clean this core's
        // gmm1 soft-sync slot. The deep-fuse parts (GROUP_TOKEN_NUM / SHARE_QUANT cleans and
        // the groupList + expertTokenNums writes) moved to the gmm2 kernel's LateStateCleanup
        // so that the gmm1 AIV tail needs no SyncAll and the AIVs can roll straight into
        // gmm2's epilogue.
        (void)ptrGroupList;
        (void)gmEpSendCount;
        (void)gmExpertTokenNums;
        if (isCompCore && AscendC::GetSubBlockIdx() == 0) {
            AscendC::GlobalTensor<int32_t> softSyncTensor;
            softSyncTensor.SetGlobalBuffer((__gm__ int32_t*)(statusDataSpaceGm + SOFT_SYNC_OFFSET));
            AscendC::LocalTensor<int32_t> tmpZeroLocalTensor = resource.ubBuf.template GetBufferByByte<int32_t>(0);
            AscendC::Duplicate(tmpZeroLocalTensor, (int32_t)0, INT32_COUNT_PER_BLOCK);
            AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(0);
            AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(0);
            AscendC::DataCopy(softSyncTensor[compCoreIdx * CVSoftSync::SOFT_SYNC_SPACE_SIZE / sizeof(int32_t)],
                                                tmpZeroLocalTensor, INT32_COUNT_PER_BLOCK);
        }
    }

    template <>
    CATLASS_DEVICE void operator()<AscendC::AIV>(Params const &params)
    {
        AivInitParams(params);
        if constexpr (EXEC_FLAG & EXEC_FLAG_DEEP_FUSE) {
            AivInitState();
            // Share quant only needs the inputs from AivInitParams, so the cores that own it run it
            // before the count sweep. That lets the cubes start the shared GEMM while the count sweep
            // is still going. Send cores skip the quant and enter the sweep immediately; the
            // share-quant cores join the same sweep once their quant is done. The sweep still runs on
            // every core: RecvCount waits on the counts it publishes, and SendCoreFunc reuses the UB.
            if constexpr (EXEC_FLAG & EXEC_FLAG_SHARED_EXPERT) {
                if (isShareQuantCore) {
                    shareQuantCoreFunc((GM_ADDR)params.gmX, (GM_ADDR)params.gmShareSmoothScales,
                                        (GM_ADDR)params.gmShareX1, (GM_ADDR)params.gmShareX1Scale);
                }
            }
            PrepareAndSendTokenCount((GM_ADDR)params.gmexpertIds, (GM_ADDR)params.gmXActiveMask);
            if (isSendCore) {
                SendCoreFunc((GM_ADDR)params.gmX, (GM_ADDR)params.gmexpertIds, (GM_ADDR)params.gmMoeSmoothScales,
                            (GM_ADDR)params.ptrA, (GM_ADDR)params.ptrPerTokenScale, (GM_ADDR)params.gmExpandIdx,
                            (GM_ADDR)params.gmXActiveMask);
            }
            if (isRecvCore) {
                RecvCoreFunc((GM_ADDR)params.ptrA, (GM_ADDR)params.ptrPerTokenScale, (GM_ADDR)params.gmEpSendCount);
                if constexpr (QUANT_ON_RECV_CORE) {
                    // deep fuse only (this branch is inside the DEEP_FUSE guard): the recv
                    // cores take over the per-group swiglu-quant from the send cores.
                    RecvQuantCoreFunc(params);
                }
            }
        }

        auto gmSwigluOutput = reinterpret_cast<__gm__ float *>(params.gmSwigluOut);
        auto gmShareSwigluOutput = reinterpret_cast<__gm__ float *>(params.gmShareSwigluOut);

        if (isCompCore && (!(EXEC_FLAG & EXEC_FLAG_DEEP_FUSE) || isSendCore)) {
            CompCoreFunc(params.ptrWorkspace, params.ptrShareScale,  params.ptrScale,
                (__gm__ float*)params.gmShareX1Scale, (__gm__ float*)params.ptrPerTokenScale,
                gmShareSwigluOutput, gmSwigluOutput, params.ptrGroupList, params.shareN, params.problemShape.n(),
                params.problemShape.k(), params.layoutShareScale, params.layoutScale, params.layoutPerTokenScale,
                params.ptrDequantScale, params.layoutDequantScale,
                params.ptrOutput, params.layoutOutput,
                (__gm__ ElementDequantScale*)params.gmShareX2Scale, (__gm__ ElementOutput*)params.gmShareX2,
                params.layoutShareOutput);
        }

        icache_preload(8);
        if constexpr ((EXEC_FLAG & EXEC_FLAG_DEEP_FUSE) == 0) {
            // Shallow mode keeps the trailing cleanup here. In deep fuse the AIVs must roll
            // straight from the gmm1 quant into gmm2's epilogue, so the SyncAll +
            // UpdateAndCleanInfo moved to the tail of gmm2's AIV path (LateStateCleanup),
            // where they are barrier-free.
            AscendC::SyncAll<false>();
            AscendC::PipeBarrier<PIPE_ALL>();

            UpdateAndCleanInfo(params.ptrGroupList, params.gmEpSendCount, params.gmExpertTokenNums);
            AscendC::PipeBarrier<PIPE_ALL>();
        }
    }

private:
    friend struct AicSetFunc;
    struct AicSetFunc {
        CATLASS_DEVICE
        AicSetFunc() = default;

        CATLASS_DEVICE
        void operator()() const
        {
            // AIV: the writer owns its slot AND its running count (the callback is invoked
            // on this same object once per completed block), so the publish is a pure MTE3
            // copy - no read-modify-write and no DCCI per block. AIC: PublishSyncFlag
            // internally falls back to the old scalar RMW (the cube core has neither
            // Duplicate nor LocalTensor SetValue); the count argument is unused there.
            PublishSyncFlag(flagAddr, idx, ++count, scratch);
        }

        __gm__ uint8_t *flagAddr;
        uint8_t idx;
        AscendC::LocalTensor<int32_t> scratch;
        mutable int32_t count{0};  // int32 word-0 value, same type on both core paths
    };

    AicSetFunc aicSetFunc;
    Arch::Resource<ArchTag> resource;

    AscendC::LocalTensor<int32_t> expertIdsTensor_;
    AscendC::LocalTensor<int32_t> dstExpIdTensor_;
    AscendC::LocalTensor<int32_t> subExpIdTensor_;
    AscendC::LocalTensor<float> workLocalTensor_;
    AscendC::LocalTensor<float> xFp32TmpTensor_;
    AscendC::LocalTensor<float> xFp32AbsTensor_;
    AscendC::LocalTensor<float> xRowMaxTensor_;
    // rank and expert info
    uint32_t epRankSize{0};
    uint32_t epRankId{0};
    uint32_t expertCntUp{0};
    uint32_t localExpertNum{0};
    uint32_t moeExpertNumPerRank{0};
    uint32_t moeExpertNum{0};

    // token info
    uint32_t hOutSize{0};
    uint32_t scaleParamPad{0};
    uint32_t hCommuSize{0};
    uint32_t axisHCommu{0};
    uint32_t blockCntPerToken{0};   // 512B blocks per token, each with a 32B flag tail
    uint32_t denseTokenBytes{0};    // the 480B-per-block payload region, tight on both sides
    uint32_t axisBS{0};
    uint32_t activeMaskBsCnt{0};
    uint32_t axisK{0};
    uint32_t expertIdsCnt{0};
    uint32_t tokenLength{0};

    // state info
    int32_t tokenFlag{0};    // token flag
    float blockFlagSum{0.0f};  // blockCntPerToken: one token's fully-arrived sum
    int32_t vToCFlag{0};     // cv flag, decided by cvDataState
    int32_t dataState{0};    // data space state
    int32_t cvDataState{0};  // cv flag state
    int32_t state{0};        // count flag state
    float sumTarget{0.0};

    // memory info
    __gm__ HcclOpResParam *winContext_;
    GM_ADDR statusDataSpaceGm;
    uint32_t stateOffset{0};
    uint64_t expertPerSizeOnWin{0};
    uint64_t winDataSizeOffset{0};

    int64_t ubOffset;

    // core info
    bool isSendCore{false};
    bool isRecvCore{false};
    bool isCompCore{false};  // calculate deq_swiglu
    bool isShareQuantCore{false}; // calculate share quant
    uint32_t aiCoreGroupNum{0};
    uint32_t aiCoreGroupIdx{0};
    uint32_t subBlockNum{0};
    uint32_t aicNum{0};
    uint32_t aivNum{0};
    uint32_t sendCoreNum{0};
    uint32_t recvCoreNum{0};
    uint32_t compCoreNum{0};
    uint32_t shareQuantCoreNum{0};
    uint32_t aivIdx{0};
    uint32_t aicIdx{0};
    uint32_t sendCoreIdx{0};
    uint32_t recvCoreIdx{0};
    uint32_t compCoreIdx{0};
    uint32_t shareQuantCoreIdx{0};
    uint32_t aivStateGlobalCoreIdx{0};
    uint32_t aicStateGlobalCoreIdx{0};
    uint32_t sendToMoeAivNum{0};
    uint32_t sendToShareAivNum{0};
    // The expert this core publishes, and that expert's own record. The publishing core already holds
    // the answer in UB, so it must not round-trip through GM for it: the write it just issued is not
    // guaranteed to be visible to its own next read yet, which is what made the first prefix-wait
    // expensive even on the core that had just produced the value.
    int32_t ownPublishGroup{-1};
    int32_t ownPrefixTotal{0};
    // Group 0 skips the shared atomic-add record and goes through the private-slot fold instead.
    bool useFirstExpertPrivate{false};
    // Group 0's token count on the folding cube, read after the notification wait.
    uint32_t firstExpertTokenCount{0};
    // Reserved workspace, used by the receive-side prefix publish.
    GM_ADDR gmReserved_{nullptr};
};

}  // namespace Catlass::Gemm::Kernel
