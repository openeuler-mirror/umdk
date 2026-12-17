/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 * Description: FusedDeepMoeZb operator kernel function implementation file
 * Create: 2025-07-19
 * Note:
 * History: 2025-07-19 create FusedDeepMoeZb operator kernel function implementation file
 */
#ifndef FUSED_DEEP_MOE_ZB_GROUPED_MATMUL_SLICE_M_PER_TOKEN_DEQUANT_SWIGLU_QUANT_MULTISTAGE_WORKSPACE_H
#define FUSED_DEEP_MOE_ZB_GROUPED_MATMUL_SLICE_M_PER_TOKEN_DEQUANT_SWIGLU_QUANT_MULTISTAGE_WORKSPACE_H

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
#include "shmem.h"

#include "../../../fused_deep_moe_zb_base.h"
#include "../../../fused_deep_moe_zb_tiling.h"

constexpr uint32_t STATE_OFFSET = 512;
constexpr uint64_t WIN_STATE_OFFSET = 512 * 1024;
constexpr uint64_t STATE_WIN_OFFSET = 900 * 1024;
constexpr uint64_t GROUP_TOKEN_NUM_OFFSET = 932 * 1024;
constexpr uint64_t SOFT_SYNC_OFFSET = 964 * 1024;
constexpr uint64_t SHARE_QUANT_SOFT_SYNC_OFFSET = 988 * 1024;
constexpr uint32_t SELF_STATE_OFFSET = 256 * 1024;
constexpr uint32_t SUM_TMP_TENSOR_SIZE = 1024;
constexpr uint32_t UB_ALIGN = 32;
constexpr uint32_t TOKEN_EXTRA_SPACE = Cam::ROUTE_TOKEN_PADDING;
constexpr uint32_t INT32_COUNT_PER_BLOCK = 8;
constexpr uint32_t TOKEN_FLAG_SLOT_BYTES = sizeof(int32_t);
constexpr uint32_t SOFT_SYNC_SPACE_SIZE = 512;
constexpr int32_t SUB_AIV_NUM = 2;
constexpr int32_t ODD_EVEN_BASE = 2;
constexpr int32_t BUFFER_NUM = 2;
constexpr int32_t GATHER_SECOND_NUM = 2;
constexpr uint32_t MAX_QUANT_ROW_ONCE = 8;
constexpr uint32_t QUANT_SPACE_FACTOR = 176 * 1024 / 11;  // up to 176KB for quant
// AscendC::ReduceMax emits {value, index} at dst, so per-row results are spaced one
// 32B block apart to keep every destination address aligned and non-overlapping.
// One block is also what WholeReduceMax advances per repeat when it gathers them back.
constexpr uint32_t REDUCE_MAX_DST_STRIDE = UB_ALIGN / sizeof(float);
constexpr uint32_t SEND_CORE_NUM = 24;
constexpr uint32_t FLAG_CNT_ALIGN = 8;
constexpr uint32_t UB_32B_ALIGN = 32;
constexpr uint32_t ALIGNED_LEN_64 = 64;
constexpr uint32_t UB_MAX_SIZE = Cam::ROUTE_UB_BYTES;
constexpr uint32_t UB_PART_SIZE = 4;
constexpr uint32_t DISPATCH_SEND_CORE_NUM = Cam::ROUTE_SEND_CORES;
constexpr uint32_t DISPATCH_RECV_CORE_NUM = 12;
constexpr uint32_t COPY_FULL_EXPERT_IDS_BS = Cam::ROUTE_FULL_COPY_BS;
// half Sum is exact for integer 0/1 masks only through 2048; larger batches must chunk.
constexpr uint32_t MASK_SUM_CHUNK = 2048;
// 32B block holds 16 half elements; Sum's aligned extent must use this, not UB_ALIGN-as-elems.
constexpr uint32_t HALF_PER_BLOCK = 16;
constexpr uint32_t ROUND_SYNC_CLEAR_UB_OFFSET = 512;
constexpr uint32_t GMM1_ICACHE_PRELOAD_LEN = 8;
constexpr float CROSS_RANK_SYNC_FLAG = 2.0f;
#define OPT_RANK_OFFSET 512

#define CEIL_UP(x) (((x) + UB_ALIGN - 1) / UB_ALIGN * UB_ALIGN)
#define CEIL(x, y) (((x) + ((y) - 1)) / (y))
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
#define GROUP_TOKEN_COUNT 3  // equal to SELF_COUNT_INDEX
#define GROUP_INFO_SIZE 32
// Four-stage matmul reserves CrossCore flag IDs 0..7.
constexpr uint32_t FDM_GMM1_SHARED_READY_FLAG_ID = 9;

using namespace Cam;
namespace Catlass::Gemm::Kernel {

// W4A8 block-quantizer: int8 -> int4 post-processing, keeps the original fused quant path.
template <class ArchTag>
class BlockQuantW4A8 {
public:
    using ElementInput = float;
    using LayoutInput = layout::RowMajor;
    using ElementDequantScale = float;
    using LayoutDequantScale = layout::VectorLayout;
    using ElementOutput = int8_t;
    using LayoutOutput = layout::RowMajor;

    using InputType = GemmType<ElementInput, LayoutInput>;
    using DequantScaleType = GemmType<ElementDequantScale, LayoutDequantScale>;
    using OutputType = GemmType<ElementOutput, LayoutOutput>;

    using EpilogueTileSwizzle = Epilogue::Tile::EpilogueHorizontalTileSwizzle;

    struct Params {
        __gm__ ElementInput *ptrInput{nullptr};
        LayoutInput layoutInput;
        __gm__ ElementDequantScale *ptrDequantScale{nullptr};
        LayoutDequantScale layoutDequantScale;
        __gm__ ElementOutput *ptrOutput{nullptr};
        LayoutOutput layoutOutput;
        uint32_t tileRow;
        uint32_t tileColumn;

        CATLASS_DEVICE
        Params() {};

        CATLASS_DEVICE
        Params(__gm__ ElementInput *ptrInput_, LayoutInput const &layoutInput_,
               __gm__ ElementDequantScale *ptrQuantScale_, LayoutDequantScale const &layoutQuantScale_,
               __gm__ ElementOutput *ptrOutput_, LayoutOutput const layoutOutput_, const uint32_t tileRow_,
               const uint32_t tileColumn_)
            : ptrInput(ptrInput_),
              layoutInput(layoutInput_),
              ptrDequantScale(ptrQuantScale_),
              layoutDequantScale(layoutQuantScale_),
              ptrOutput(ptrOutput_),
              layoutOutput(layoutOutput_),
              tileRow(tileRow_),
              tileColumn(tileColumn_)
        {}
    };

    CATLASS_DEVICE
    BlockQuantW4A8(Arch::Resource<ArchTag> const &resource, Params const &params_) : params(params_)
    {
        int64_t ubOffset = 0;
        tileRow = params_.tileRow;
        tileColumn = params_.tileColumn;
        tileCount = tileRow * tileColumn;
        halfTileColumn = tileColumn >> 1U;
        halfTileCount = tileRow * halfTileColumn;

        ubInput = resource.ubBuf.template GetBufferByByte<ElementInput>(ubOffset);
        ubOffset += tileCount * sizeof(ElementInput);
        ubDequantScale = resource.ubBuf.template GetBufferByByte<ElementDequantScale>(ubOffset);
        ubOffset += CEIL_UP(tileRow * sizeof(ElementDequantScale));
        ubOutput = resource.ubBuf.template GetBufferByByte<ElementOutput>(ubOffset);
        ubOffset += tileCount * sizeof(ElementOutput);

        ubAbs = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
        ubOffset += tileCount * sizeof(float);
        ubMax = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
        ubOffset += halfTileCount * sizeof(float);
        ubReduceMax = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
        ubOffset += CEIL_UP(tileRow * REDUCE_MAX_DST_STRIDE * sizeof(float));
        ubQuantScale = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
        ubOffset += CEIL_UP(tileRow * sizeof(float));

        // W4A8: int8 -> int4 conversion buffers
        constexpr size_t LEN_128 = 128;
        xHighI4Tensor = resource.ubBuf.template GetBufferByByte<AscendC::int4b_t>(ubOffset);
        ubOffset += CEIL_UP(tileColumn / CONSTANT_TWO);
        xLowI4Tensor = resource.ubBuf.template GetBufferByByte<AscendC::int4b_t>(ubOffset);
        ubOffset += CEIL_UP(tileColumn / CONSTANT_TWO);
        xLowHalfTensor = resource.ubBuf.template GetBufferByByte<half>(ubOffset);
        ubOffset += CEIL_UP(tileColumn * sizeof(half));
        xLowHalfTensor2 = resource.ubBuf.template GetBufferByByte<half>(ubOffset);
        ubOffset += CEIL_UP(tileColumn * sizeof(half));
        xLowI16Tensor = resource.ubBuf.template GetBufferByByte<int16_t>(ubOffset);
        ubOffset += CEIL_UP(LEN_128 * sizeof(int16_t));
        ubInputTmp = ubAbs;
        ubInputRightHalf = ubAbs;
        ubQuantF32 = ubAbs;
        ubQuantS32 = ubAbs.ReinterpretCast<int32_t>();
        ubQuantF16 = ubAbs.ReinterpretCast<half>();

        AscendC::SetFlag<AscendC::HardEvent::MTE3_V>(EVENT_ID6);
        AscendC::SetFlag<AscendC::HardEvent::MTE3_V>(EVENT_ID7);
    }

    CATLASS_DEVICE
    ~BlockQuantW4A8()
    {
        AscendC::WaitFlag<AscendC::HardEvent::MTE3_V>(EVENT_ID6);
        AscendC::WaitFlag<AscendC::HardEvent::MTE3_V>(EVENT_ID7);
    }

    CATLASS_DEVICE
    void operator()(MatrixCoord const &blockShape, MatrixCoord const &blockCoord, MatrixCoord const &actualBlockShape)
    {
        MatrixCoord blockOffset = blockCoord * blockShape;

        AscendC::GlobalTensor<ElementInput> gmInput;
        gmInput.SetGlobalBuffer(params.ptrInput);
        AscendC::GlobalTensor<ElementDequantScale> gmDequantScale;
        gmDequantScale.SetGlobalBuffer(params.ptrDequantScale);
        AscendC::GlobalTensor<ElementOutput> gmOutput;
        gmOutput.SetGlobalBuffer(params.ptrOutput);

        auto ubTileStride = MakeCoord(static_cast<int64_t>(tileColumn), 1L);
        auto ubHalfTileStride = MakeCoord(static_cast<int64_t>(halfTileColumn), 1L);
        auto tileShape = MakeCoord(tileRow, tileColumn);
        EpilogueTileSwizzle epilogueTileSwizzle(actualBlockShape, tileShape);
        uint32_t tileLoops = epilogueTileSwizzle.GetLoops();
        uint32_t subblockIdx = AscendC::GetSubBlockIdx();
        uint32_t subblockNum = AscendC::GetSubBlockNum();
        for (uint32_t loopIdx = subblockIdx; loopIdx < tileLoops; loopIdx += subblockNum) {
            auto tileCoord = epilogueTileSwizzle.GetTileCoord(loopIdx);
            auto actualTileShape = epilogueTileSwizzle.GetActualTileShape(tileCoord);
            auto tileOffsetInBlock = tileCoord * tileShape;
            auto tileOffset = blockOffset + tileOffsetInBlock;

            auto gmTileInput = gmInput[params.layoutInput.GetOffset(tileOffset)];
            auto layoutGmTileInput = params.layoutInput.GetTileLayout(actualTileShape);

            layout::RowMajor layoutUbInput{actualTileShape, ubTileStride};

            // Only actualTileShape.row() rows were loaded from GM. Bound vector ops and the
            // high/low DataCopy loop to that count: the W8A8 path stops via
            // layoutOutput.GetTileLayout(actualTileShape), but raw DataCopy would otherwise spill
            // stale UB rows past this group's token range onto the next expert's x2.
            const uint32_t validRows = actualTileShape.row();
            if (validRows == 0) {
                continue;
            }
            const uint32_t validCount = validRows * tileColumn;

            AscendC::SetFlag<AscendC::HardEvent::V_MTE2>(0);
            AscendC::WaitFlag<AscendC::HardEvent::V_MTE2>(0);
            // continue swiglu computing here and then quant
            copyGmToUbInput(ubInput, gmTileInput, layoutUbInput, layoutGmTileInput);
            copyGmToUbInput(ubInputRightHalf, gmTileInput[params.layoutInput.shape(1) >> 1],
                            layoutUbInput, layoutGmTileInput);
            AscendC::SetFlag<AscendC::HardEvent::MTE2_V>(0);

            AscendC::WaitFlag<AscendC::HardEvent::MTE2_V>(0);
            AscendC::Mul(ubInput, ubInput, ubInputRightHalf, validCount);
            AscendC::PipeBarrier<PIPE_V>();
            AscendC::Abs(ubAbs, ubInput, validCount);
            AscendC::PipeBarrier<PIPE_V>();

            for (uint32_t rowIdx = 0; rowIdx < validRows; ++rowIdx) {
                AscendC::Max(ubMax[rowIdx * halfTileColumn], ubAbs[rowIdx * tileColumn],
                             ubAbs[rowIdx * tileColumn + halfTileColumn], halfTileColumn);
            }

            AscendC::PipeBarrier<PIPE_V>();
            // ubInput is dead after this and is reused as ReduceMax's work buffer below.
            AscendC::Muls(ubInputTmp, ubInput, 127.f, validCount);
            AscendC::PipeBarrier<PIPE_V>();

            // Rows of ubMax are halfTileColumn floats apart. The host guarantees that stride is
            // a whole number of 64-float vector repeats, which both keeps every ReduceMax source
            // address aligned and keeps the reduction free of a trailing partial repeat. Each row
            // also gets its own slice of the work buffer so the calls carry no mutual dependency.
            for (uint32_t rowIdx = 0; rowIdx < validRows; ++rowIdx) {
                AscendC::ReduceMax<float>(ubReduceMax[rowIdx * REDUCE_MAX_DST_STRIDE],
                    ubMax[rowIdx * halfTileColumn], ubInput[rowIdx * halfTileColumn], halfTileColumn, false);
            }
            AscendC::PipeBarrier<PIPE_V>();

            // Gather the per-row maxima back into validRows contiguous floats: one element per
            // repeat, with the source advancing one 32B block (REDUCE_MAX_DST_STRIDE floats).
            AscendC::WholeReduceMax(ubQuantScale, ubReduceMax, 1, validRows, 1, 1, 1,
                                    AscendC::ReduceOrder::ORDER_ONLY_VALUE);
            AscendC::SetFlag<AscendC::HardEvent::V_S>(0);
            AscendC::PipeBarrier<PIPE_V>();

            AscendC::SetFlag<AscendC::HardEvent::MTE3_V>(0);
            AscendC::WaitFlag<AscendC::HardEvent::MTE3_V>(0);
            AscendC::Muls(ubDequantScale, ubQuantScale, 1.0f / 127.0f, validRows);
            AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(0);

            auto dequantScaleTileOffset = tileOffset.template GetCoordByAxis<0>();
            auto dequantScaleTileShape = actualTileShape.template GetCoordByAxis<0>();

            auto gmTileDequantScale = gmDequantScale[params.layoutDequantScale.GetOffset(dequantScaleTileOffset)];
            auto layoutGmTileDequantScale = params.layoutDequantScale.GetTileLayout(dequantScaleTileShape);

            auto layoutUbDequantScale =
                LayoutDequantScale::template MakeLayoutInUb<ElementDequantScale>(dequantScaleTileShape);

            AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(0);
            copyUbToGmDequantScale(gmTileDequantScale, ubDequantScale, layoutGmTileDequantScale, layoutUbDequantScale);

            AscendC::WaitFlag<AscendC::HardEvent::V_S>(0);
            for (uint32_t rowIdx = 0; rowIdx < validRows; ++rowIdx) {
                AscendC::Muls(ubQuantF32[rowIdx * tileColumn], ubInputTmp[rowIdx * tileColumn],
                              1.f / ubReduceMax.GetValue(rowIdx * REDUCE_MAX_DST_STRIDE), tileColumn);
            }

            AscendC::PipeBarrier<PIPE_V>();
            AscendC::Cast(ubQuantS32, ubQuantF32, AscendC::RoundMode::CAST_RINT, validCount);
            AscendC::PipeBarrier<PIPE_V>();
            AscendC::SetDeqScale(static_cast<half>(1.0));
            AscendC::Cast(ubQuantF16, ubQuantS32, AscendC::RoundMode::CAST_RINT, validCount);
            AscendC::PipeBarrier<PIPE_V>();

            // W4A8: int8 -> int4 conversion with packing
            AscendC::Cast(ubOutput, ubQuantF16, AscendC::RoundMode::CAST_RINT, validCount);
            auto gmTileOutput = gmOutput[params.layoutOutput.GetOffset(tileOffset)];

            AscendC::PipeBarrier<PIPE_V>();
            // extra tensor for extracting low 4 bits
            constexpr int32_t MASK = 128;
            AscendC::Duplicate(xLowI16Tensor, static_cast<int16_t>(0x0F0F), MASK);
            AscendC::PipeBarrier<PIPE_V>();
            constexpr size_t LEN_128 = 128;
            const size_t LEN_VK = (tileColumn / CONSTANT_TWO) / LEN_128;
            const size_t LAST_LEN_VK = (tileColumn % 256) / CONSTANT_TWO;
            const half ONE_SIXTEENTH = static_cast<half>(0.0625f);

            // Interleaved high/low with per-row PIPE_ALL (correctness baseline).
            for (uint32_t rowIdx = 0; rowIdx < validRows; ++rowIdx) {
                auto inputOffset = rowIdx * tileColumn;
                auto outputOffset = inputOffset;
                // High 4-bit processing start
                AscendC::PipeBarrier<PIPE_ALL>();
                AscendC::Muls(ubQuantF16[inputOffset], ubQuantF16[inputOffset], ONE_SIXTEENTH, tileColumn);
                AscendC::PipeBarrier<PIPE_V>();
                AscendC::WaitFlag<AscendC::HardEvent::MTE3_V>(EVENT_ID6);
                AscendC::Cast(xHighI4Tensor, ubQuantF16[inputOffset], AscendC::RoundMode::CAST_FLOOR, tileColumn);
                AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(EVENT_ID6);
                AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(EVENT_ID6);
                AscendC::DataCopy(gmTileOutput[outputOffset],
                    xHighI4Tensor.template ReinterpretCast<int8_t>(),
                    tileColumn / CONSTANT_TWO);
                AscendC::SetFlag<AscendC::HardEvent::MTE3_V>(EVENT_ID6);
                // High 4-bit processing end

                // Low 4-bit processing start
                AscendC::And(xLowHalfTensor.template ReinterpretCast<int16_t>(),
                    ubOutput[inputOffset].template ReinterpretCast<int16_t>(),
                    xLowI16Tensor, LEN_128, LEN_VK, {1, 1, 1, 8, 8, 0});
                if (LAST_LEN_VK > 0) {
                    AscendC::And(xLowHalfTensor[LEN_VK * LEN_128].template ReinterpretCast<int16_t>(),
                        ubOutput[inputOffset + LEN_VK * LEN_128 * CONSTANT_TWO]
                        .template ReinterpretCast<int16_t>(),
                        xLowI16Tensor, LAST_LEN_VK, 1,
                        {1, 1, 1, 8, 8, 0});
                }
                AscendC::PipeBarrier<PIPE_V>();
                AscendC::Cast(xLowHalfTensor2.template ReinterpretCast<half>(),
                    xLowHalfTensor.template ReinterpretCast<int8_t>(),
                    AscendC::RoundMode::CAST_NONE, tileColumn);
                AscendC::PipeBarrier<PIPE_V>();
                const half MINUS_EIGHT = static_cast<half>(-8);
                AscendC::Adds(ubQuantF16[inputOffset], xLowHalfTensor2, MINUS_EIGHT, tileColumn);
                AscendC::PipeBarrier<PIPE_V>();
                AscendC::WaitFlag<AscendC::HardEvent::MTE3_V>(EVENT_ID7);
                AscendC::Cast(xLowI4Tensor,
                    ubQuantF16[inputOffset].template ReinterpretCast<half>(),
                    AscendC::RoundMode::CAST_NONE,
                    tileColumn);
                AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(EVENT_ID7);
                AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(EVENT_ID7);
                AscendC::DataCopy(gmTileOutput[outputOffset + tileColumn / CONSTANT_TWO],
                    xLowI4Tensor.template ReinterpretCast<int8_t>(),
                    tileColumn / CONSTANT_TWO);
                AscendC::SetFlag<AscendC::HardEvent::MTE3_V>(EVENT_ID7);
            }
        }
    }

private:
    Params params;
    uint32_t tileRow;
    uint32_t tileColumn;
    uint32_t tileCount;
    uint32_t halfTileColumn;
    uint32_t halfTileCount;

    AscendC::LocalTensor<ElementInput> ubInput;
    AscendC::LocalTensor<ElementDequantScale> ubDequantScale;
    AscendC::LocalTensor<ElementOutput> ubOutput;

    AscendC::LocalTensor<float> ubAbs;
    AscendC::LocalTensor<float> ubMax;
    AscendC::LocalTensor<float> ubReduceMax;
    AscendC::LocalTensor<float> ubQuantScale;
    AscendC::LocalTensor<float> ubQuantScaleBrcb;
    AscendC::LocalTensor<float> ubInputTmp;
    AscendC::LocalTensor<float> ubInputRightHalf;
    AscendC::LocalTensor<float> ubQuantF32;
    AscendC::LocalTensor<int32_t> ubQuantS32;
    AscendC::LocalTensor<half> ubQuantF16;

    // W4A8: post-process int8 -> int4
    AscendC::LocalTensor<AscendC::int4b_t> xLowI4Tensor;
    AscendC::LocalTensor<AscendC::int4b_t> xHighI4Tensor;
    AscendC::LocalTensor<half> xLowHalfTensor;
    AscendC::LocalTensor<half> xLowHalfTensor2;
    AscendC::LocalTensor<int16_t> xLowI16Tensor;

    Epilogue::Tile::CopyGm2Ub<ArchTag, InputType> copyGmToUbInput;
    Epilogue::Tile::CopyUb2Gm<ArchTag, DequantScaleType> copyUbToGmDequantScale;
    Epilogue::Tile::CopyUb2Gm<ArchTag, OutputType> copyUbToGmOutput;
};

// W8A8 block-quantizer, aligned with the proven cam_feature implementation.
template <class ArchTag>
class BlockQuantW8A8 {
public:
    using ElementInput = float;
    using LayoutInput = layout::RowMajor;
    using ElementDequantScale = float;
    using LayoutDequantScale = layout::VectorLayout;
    using ElementOutput = int8_t;
    using LayoutOutput = layout::RowMajor;

    using InputType = GemmType<ElementInput, LayoutInput>;
    using DequantScaleType = GemmType<ElementDequantScale, LayoutDequantScale>;
    using OutputType = GemmType<ElementOutput, LayoutOutput>;

    using EpilogueTileSwizzle = Epilogue::Tile::EpilogueHorizontalTileSwizzle;

    struct Params {
        __gm__ ElementInput *ptrInput{nullptr};
        LayoutInput layoutInput;
        __gm__ ElementDequantScale *ptrDequantScale{nullptr};
        LayoutDequantScale layoutDequantScale;
        __gm__ ElementOutput *ptrOutput{nullptr};
        LayoutOutput layoutOutput;
        uint32_t tileRow;
        uint32_t tileColumn;

        CATLASS_DEVICE
        Params() {};

        CATLASS_DEVICE
        Params(__gm__ ElementInput *ptrInput_, LayoutInput const &layoutInput_,
               __gm__ ElementDequantScale *ptrQuantScale_, LayoutDequantScale const &layoutQuantScale_,
               __gm__ ElementOutput *ptrOutput_, LayoutOutput const layoutOutput_, const uint32_t tileRow_,
               const uint32_t tileColumn_)
            : ptrInput(ptrInput_),
              layoutInput(layoutInput_),
              ptrDequantScale(ptrQuantScale_),
              layoutDequantScale(layoutQuantScale_),
              ptrOutput(ptrOutput_),
              layoutOutput(layoutOutput_),
              tileRow(tileRow_),
              tileColumn(tileColumn_)
        {}
    };

    CATLASS_DEVICE
    BlockQuantW8A8(Arch::Resource<ArchTag> const &resource, Params const &params_, bool isSharedExpert = false)
        : params(params_)
    {
        int64_t ubOffset = 0;
        tileRow = params_.tileRow;
        tileColumn = params_.tileColumn;
        tileCount = tileRow * tileColumn;
        halfTileColumn = tileColumn >> 1U;
        halfTileCount = tileRow * halfTileColumn;

        ubInput = resource.ubBuf.template GetBufferByByte<ElementInput>(ubOffset);
        ubOffset += tileCount * sizeof(ElementInput);
        ubDequantScale = resource.ubBuf.template GetBufferByByte<ElementDequantScale>(ubOffset);
        ubOffset += CEIL_UP(tileRow * sizeof(ElementDequantScale));
        ubOutput = resource.ubBuf.template GetBufferByByte<ElementOutput>(ubOffset);
        ubOffset += tileCount * sizeof(ElementOutput);

        ubAbs = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
        ubOffset += tileCount * sizeof(float);
        ubMax = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
        ubOffset += halfTileCount * sizeof(float);
        ubReduceMax = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
        ubOffset += CEIL_UP(tileRow * REDUCE_MAX_DST_STRIDE * sizeof(float));
        ubQuantScale = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
        ubOffset += CEIL_UP(tileRow * sizeof(float));
        ubInputTmp = ubAbs;
        ubInputRightHalf = ubAbs;
        ubQuantF32 = ubAbs;
        ubQuantS32 = ubAbs.ReinterpretCast<int32_t>();
        // Shared W8A8 reuses ubInput after ReduceMax to keep the FP16 cast separate from its INT32 source.
        ubQuantF16 = isSharedExpert ? ubInput.ReinterpretCast<half>() : ubAbs.ReinterpretCast<half>();

        AscendC::SetFlag<AscendC::HardEvent::V_MTE2>(0);
        AscendC::SetFlag<AscendC::HardEvent::MTE3_V>(0);
        AscendC::SetFlag<AscendC::HardEvent::MTE3_V>(1);
    }

    CATLASS_DEVICE
    ~BlockQuantW8A8()
    {
        AscendC::WaitFlag<AscendC::HardEvent::V_MTE2>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE3_V>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE3_V>(1);
    }

    CATLASS_DEVICE
    void operator()(MatrixCoord const &blockShape, MatrixCoord const &blockCoord, MatrixCoord const &actualBlockShape)
    {
        MatrixCoord blockOffset = blockCoord * blockShape;

        AscendC::GlobalTensor<ElementInput> gmInput;
        gmInput.SetGlobalBuffer(params.ptrInput);
        AscendC::GlobalTensor<ElementDequantScale> gmDequantScale;
        gmDequantScale.SetGlobalBuffer(params.ptrDequantScale);
        AscendC::GlobalTensor<ElementOutput> gmOutput;
        gmOutput.SetGlobalBuffer(params.ptrOutput);

        auto ubTileStride = MakeCoord(static_cast<int64_t>(tileColumn), 1L);
        auto ubHalfTileStride = MakeCoord(static_cast<int64_t>(halfTileColumn), 1L);
        auto tileShape = MakeCoord(tileRow, tileColumn);
        EpilogueTileSwizzle epilogueTileSwizzle(actualBlockShape, tileShape);
        uint32_t tileLoops = epilogueTileSwizzle.GetLoops();
        uint32_t subblockIdx = AscendC::GetSubBlockIdx();
        uint32_t subblockNum = AscendC::GetSubBlockNum();
        for (uint32_t loopIdx = subblockIdx; loopIdx < tileLoops; loopIdx += subblockNum) {
            auto tileCoord = epilogueTileSwizzle.GetTileCoord(loopIdx);
            auto actualTileShape = epilogueTileSwizzle.GetActualTileShape(tileCoord);
            // Only the valid rows of a tail tile are loaded from GM.
            const uint32_t validRows = actualTileShape.row();
            if (validRows == 0) {
                continue;
            }
            const uint32_t validCount = validRows * tileColumn;
            auto tileOffsetInBlock = tileCoord * tileShape;
            auto tileOffset = blockOffset + tileOffsetInBlock;

            auto gmTileInput = gmInput[params.layoutInput.GetOffset(tileOffset)];
            auto layoutGmTileInput = params.layoutInput.GetTileLayout(actualTileShape);

            layout::RowMajor layoutUbInput{actualTileShape, ubTileStride};

            AscendC::WaitFlag<AscendC::HardEvent::V_MTE2>(0);
            // continue swiglu computing here and then quant
            copyGmToUbInput(ubInput, gmTileInput, layoutUbInput, layoutGmTileInput);
            copyGmToUbInput(ubInputRightHalf, gmTileInput[params.layoutInput.shape(1) >> 1],
                            layoutUbInput, layoutGmTileInput);
            AscendC::SetFlag<AscendC::HardEvent::MTE2_V>(0);

            AscendC::WaitFlag<AscendC::HardEvent::MTE2_V>(0);
            AscendC::Mul(ubInput, ubInput, ubInputRightHalf, validCount);
            AscendC::PipeBarrier<PIPE_V>();
            AscendC::Abs(ubAbs, ubInput, validCount);
            AscendC::PipeBarrier<PIPE_V>();

            for (uint32_t rowIdx = 0; rowIdx < validRows; ++rowIdx) {
                AscendC::Max(ubMax[rowIdx * halfTileColumn], ubAbs[rowIdx * tileColumn],
                    ubAbs[rowIdx * tileColumn + halfTileColumn], halfTileColumn);
            }

            AscendC::PipeBarrier<PIPE_V>();
            // ubInput is dead after this and is reused as ReduceMax's work buffer below.
            AscendC::Muls(ubInputTmp, ubInput, 127.f, validCount);
            AscendC::PipeBarrier<PIPE_V>();

            // Rows of ubMax are halfTileColumn floats apart. The host guarantees that stride is
            // a whole number of 64-float vector repeats, which both keeps every ReduceMax source
            // address aligned and keeps the reduction free of a trailing partial repeat. Each row
            // also gets its own slice of the work buffer so the calls carry no mutual dependency.
            for (uint32_t rowIdx = 0; rowIdx < validRows; ++rowIdx) {
                AscendC::ReduceMax<float>(ubReduceMax[rowIdx * REDUCE_MAX_DST_STRIDE],
                    ubMax[rowIdx * halfTileColumn], ubInput[rowIdx * halfTileColumn], halfTileColumn, false);
            }
            AscendC::PipeBarrier<PIPE_V>();

            // Gather the per-row maxima back into validRows contiguous floats: one element per
            // repeat, with the source advancing one 32B block (REDUCE_MAX_DST_STRIDE floats).
            AscendC::WholeReduceMax(ubQuantScale, ubReduceMax, 1, validRows, 1, 1, 1,
                AscendC::ReduceOrder::ORDER_ONLY_VALUE);
            AscendC::SetFlag<AscendC::HardEvent::V_S>(0);
            AscendC::PipeBarrier<PIPE_V>();

            AscendC::WaitFlag<AscendC::HardEvent::MTE3_V>(0);
            AscendC::Muls(ubDequantScale, ubQuantScale, 1.0f / 127.0f, validRows);
            AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(0);

            auto dequantScaleTileOffset = tileOffset.template GetCoordByAxis<0>();
            auto dequantScaleTileShape = actualTileShape.template GetCoordByAxis<0>();

            auto gmTileDequantScale = gmDequantScale[params.layoutDequantScale.GetOffset(dequantScaleTileOffset)];
            auto layoutGmTileDequantScale = params.layoutDequantScale.GetTileLayout(dequantScaleTileShape);

            auto layoutUbDequantScale =
                LayoutDequantScale::template MakeLayoutInUb<ElementDequantScale>(dequantScaleTileShape);

            AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(0);
            copyUbToGmDequantScale(gmTileDequantScale, ubDequantScale, layoutGmTileDequantScale, layoutUbDequantScale);
            AscendC::SetFlag<AscendC::HardEvent::MTE3_V>(0);

            AscendC::WaitFlag<AscendC::HardEvent::V_S>(0);
            for (uint32_t rowIdx = 0; rowIdx < validRows; ++rowIdx) {
                AscendC::Muls(ubQuantF32[rowIdx * tileColumn], ubInputTmp[rowIdx * tileColumn],
                    1.f / ubReduceMax.GetValue(rowIdx * REDUCE_MAX_DST_STRIDE), tileColumn);
            }

            AscendC::PipeBarrier<PIPE_V>();
            AscendC::Cast(ubQuantS32, ubQuantF32, AscendC::RoundMode::CAST_RINT, validCount);
            AscendC::PipeBarrier<PIPE_V>();
            AscendC::SetDeqScale(static_cast<half>(1.0));
            AscendC::Cast(ubQuantF16, ubQuantS32, AscendC::RoundMode::CAST_RINT, validCount);
            AscendC::PipeBarrier<PIPE_V>();

            AscendC::WaitFlag<AscendC::HardEvent::MTE3_V>(1);
            AscendC::Cast(ubOutput, ubQuantF16, AscendC::RoundMode::CAST_RINT, validCount);
            AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(1);
            AscendC::SetFlag<AscendC::HardEvent::V_MTE2>(0);
            auto gmTileOutput = gmOutput[params.layoutOutput.GetOffset(tileOffset)];
            auto layoutGmTileOutput = params.layoutOutput.GetTileLayout(actualTileShape);

            LayoutOutput layoutUbOutput{actualTileShape, ubTileStride};

            AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(1);
            copyUbToGmOutput(gmTileOutput, ubOutput, layoutGmTileOutput, layoutUbOutput);
            AscendC::SetFlag<AscendC::HardEvent::MTE3_V>(1);
        }
    }

private:
    Params params;
    uint32_t tileRow;
    uint32_t tileColumn;
    uint32_t tileCount;
    uint32_t halfTileColumn;
    uint32_t halfTileCount;

    AscendC::LocalTensor<ElementInput> ubInput;
    AscendC::LocalTensor<ElementDequantScale> ubDequantScale;
    AscendC::LocalTensor<ElementOutput> ubOutput;

    AscendC::LocalTensor<float> ubAbs;
    AscendC::LocalTensor<float> ubMax;
    AscendC::LocalTensor<float> ubReduceMax;
    AscendC::LocalTensor<float> ubQuantScale;
    AscendC::LocalTensor<float> ubQuantScaleBrcb;
    AscendC::LocalTensor<float> ubInputTmp;
    AscendC::LocalTensor<float> ubInputRightHalf;
    AscendC::LocalTensor<float> ubQuantF32;
    AscendC::LocalTensor<int32_t> ubQuantS32;
    AscendC::LocalTensor<half> ubQuantF16;

    Epilogue::Tile::CopyGm2Ub<ArchTag, InputType> copyGmToUbInput;
    Epilogue::Tile::CopyUb2Gm<ArchTag, DequantScaleType> copyUbToGmDequantScale;
    Epilogue::Tile::CopyUb2Gm<ArchTag, OutputType> copyUbToGmOutput;
};

// Select the block-quantization implementation based on the quantization mode.
template <class ArchTag, uint32_t EXEC_FLAG>
using BlockQuantT = typename std::conditional<
    static_cast<bool>(EXEC_FLAG & EXEC_FLAG_W4A8),
    BlockQuantW4A8<ArchTag>,
    BlockQuantW8A8<ArchTag>>::type;

template <class BlockQuantImpl>
CATLASS_DEVICE uint32_t RunQuantTiles(BlockQuantImpl &blockQuant, MatrixCoord const &quantShape,
    MatrixCoord const &quantBlockShape, uint32_t startLoopIdx, uint32_t loopStride)
{
    Epilogue::Tile::EpilogueHorizontalTileSwizzle quantSwizzle(quantShape, quantBlockShape);
    uint32_t coreLoops = quantSwizzle.GetLoops();
    for (uint32_t loopIdx = startLoopIdx; loopIdx < coreLoops; loopIdx += loopStride) {
        auto blockCoord = quantSwizzle.GetTileCoord(loopIdx);
        auto actualBlockShape = quantSwizzle.GetActualTileShape(blockCoord);
        blockQuant(quantBlockShape, blockCoord, actualBlockShape);
    }
    return coreLoops;
}

__aicore__ inline static void EncreaseSyncFlag(__gm__ uint8_t *flagAddr, uint8_t idx)
{
    // flag++, like set flag
    AscendC::PipeBarrier<PIPE_ALL>();
    AscendC::GlobalTensor<uint32_t> global;
    if constexpr (g_coreType == AscendC::AIV) {
        global.SetGlobalBuffer((__gm__ uint32_t *)(flagAddr +
            idx * SOFT_SYNC_SPACE_SIZE + AscendC::GetSubBlockIdx() * (SOFT_SYNC_SPACE_SIZE / SUB_AIV_NUM)));
    } else {
        global.SetGlobalBuffer((__gm__ uint32_t *)(flagAddr + idx * SOFT_SYNC_SPACE_SIZE));
    }
    __asm__ __volatile__("");
    AscendC::DataCacheCleanAndInvalid<uint32_t, AscendC::CacheLine::SINGLE_CACHE_LINE, AscendC::DcciDst::CACHELINE_OUT>(
        global);
    __asm__ __volatile__("");
    uint32_t value = global.GetValue(0);
    global.SetValue(0, value + 1);
    __asm__ __volatile__("");
    AscendC::DataCacheCleanAndInvalid<uint32_t, AscendC::CacheLine::SINGLE_CACHE_LINE, AscendC::DcciDst::CACHELINE_OUT>(
        global);
    __asm__ __volatile__("");
    AscendC::PipeBarrier<PIPE_ALL>();
}

__aicore__ inline static void CheckSyncFlag(__gm__ uint8_t *flagAddr, uint8_t idx, uint32_t target)
{
    //  check flag, like wait flag
    AscendC::PipeBarrier<PIPE_ALL>();
    AscendC::GlobalTensor<uint32_t> global;
    if constexpr (g_coreType == AscendC::AIV) {
        global.SetGlobalBuffer((__gm__ uint32_t *)(flagAddr + idx * SOFT_SYNC_SPACE_SIZE));
        while (true) {
            __asm__ __volatile__("");
            AscendC::DataCacheCleanAndInvalid<uint32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                            AscendC::DcciDst::CACHELINE_OUT>(global);
            __asm__ __volatile__("");
            uint32_t value = global.GetValue(0);
            if (value >= target) {
                __asm__ __volatile__("");
                AscendC::DataCacheCleanAndInvalid<uint32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                                AscendC::DcciDst::CACHELINE_OUT>(global);
                __asm__ __volatile__("");
                break;
            }
            SPIN_WAIT_CYCLES();
        }
    } else {
        global.SetGlobalBuffer((__gm__ uint32_t *)(flagAddr + idx * SOFT_SYNC_SPACE_SIZE));
        while (true) {
            __asm__ __volatile__("");
            AscendC::DataCacheCleanAndInvalid<uint32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                            AscendC::DcciDst::CACHELINE_OUT>(global);
            __asm__ __volatile__("");
            uint32_t value = global.GetValue(0);
            if (value >= target) {
                __asm__ __volatile__("");
                AscendC::DataCacheCleanAndInvalid<uint32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                                AscendC::DcciDst::CACHELINE_OUT>(global);
                __asm__ __volatile__("");
                break;
            }
            SPIN_WAIT_CYCLES();
        }
        global.SetGlobalBuffer((__gm__ uint32_t *)(flagAddr + idx * SOFT_SYNC_SPACE_SIZE +
                                                   1 * (SOFT_SYNC_SPACE_SIZE / SUB_AIV_NUM)));
        while (true) {
            __asm__ __volatile__("");
            AscendC::DataCacheCleanAndInvalid<uint32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                            AscendC::DcciDst::CACHELINE_OUT>(global);
            __asm__ __volatile__("");
            uint32_t value = global.GetValue(0);
            if (value >= target) {
                __asm__ __volatile__("");
                AscendC::DataCacheCleanAndInvalid<uint32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                                AscendC::DcciDst::CACHELINE_OUT>(global);
                __asm__ __volatile__("");
                break;
            }
            SPIN_WAIT_CYCLES();
        }
    }
    AscendC::PipeBarrier<PIPE_ALL>();
}

__aicore__ inline static void CalQuantRow(const uint32_t column, uint32_t &row)
{
    row = QUANT_SPACE_FACTOR / column;
    row = row < MAX_QUANT_ROW_ONCE ? row : MAX_QUANT_ROW_ONCE;
}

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

    using ElementDequantScale = typename BlockQuantT<ArchTag, EXEC_FLAG>::ElementDequantScale;
    using LayoutDequantScale = typename BlockQuantT<ArchTag, EXEC_FLAG>::LayoutDequantScale;
    using ElementOutput = typename BlockQuantT<ArchTag, EXEC_FLAG>::ElementOutput;
    using LayoutOutput = typename BlockQuantT<ArchTag, EXEC_FLAG>::LayoutOutput;

    using BlockScheduler = BlockScheduler_;
    static constexpr uint32_t WORKSPACE_STAGES = WORKSPACE_STAGES_;
    using ElementGroupList = ElementGroupList_;

    using XType = ExpandXType;

    template<typename T>
    __aicore__ inline void CpGM2GMMTE(AscendC::GlobalTensor<T> inputTensor, AscendC::GlobalTensor<T> outputTensor,
                                      uint32_t elemNum)
    {
        constexpr uint32_t UB_DMA_MAX_SIZE = 190 * 1024;
        AscendC::DataCopyPadExtParams<T> padParams;
        uint32_t leftCopySize = elemNum * sizeof(T);
        uint32_t times = 0;
        uint32_t preCopyNum = UB_DMA_MAX_SIZE / sizeof(T);

        int64_t tempUbOffset = ubOffset;
        do {
            uint32_t curCopySize = (leftCopySize > UB_DMA_MAX_SIZE) ? UB_DMA_MAX_SIZE : leftCopySize;
            AscendC::LocalTensor<T> tempLocal = resource.ubBuf.template GetBufferByByte<T>(tempUbOffset);
            AscendC::DataCopyExtParams dataCopyParams(1, curCopySize, 0, 0, 0);
            AscendC::DataCopyPad(tempLocal, inputTensor[times * preCopyNum], dataCopyParams, padParams);
            AscendC::SetFlag<AscendC::HardEvent::MTE2_MTE3>(0);
            AscendC::WaitFlag<AscendC::HardEvent::MTE2_MTE3>(0);
            AscendC::DataCopyPad(outputTensor[times * preCopyNum], tempLocal, dataCopyParams);
            AscendC::SetFlag<AscendC::HardEvent::MTE3_MTE2>(0);
            AscendC::WaitFlag<AscendC::HardEvent::MTE3_MTE2>(0);
            leftCopySize = (leftCopySize > UB_DMA_MAX_SIZE) ? leftCopySize - UB_DMA_MAX_SIZE : 0;
            times++;
        } while (leftCopySize > 0);

        AscendC::PipeBarrier<PIPE_ALL>();
    }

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
        // W4A8: bias/compensation matrix pointers
        __gm__ float *gmBias{nullptr};
        __gm__ float *gmShareBias{nullptr};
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
        GM_ADDR ptrCVSwap;  // W4A8: 独立的C矩阵workspace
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
        GM_ADDR gmResvered;
        GM_ADDR gmExpertTokenNums;
        GM_ADDR metaInfoGm;
        GM_ADDR gmAllExpertTokenNums;
        GM_ADDR gmTokenFlag;

        uint32_t epRankSize;
        uint32_t epRankId;
        uint32_t moeExpertNum;
        uint32_t moeExpertNumPerRank;
        uint32_t quantMode;
        uint32_t globalBs;
        uint32_t bs;
        uint32_t topK;
        uint32_t tokenLen;
        uint32_t dispatchUbBytes;
        uint32_t shareN;
        uint32_t roundRecvTokenNum;
        uint32_t tokenFlagBytes;
        uint32_t roundIdx;
        uint32_t *roundNum;
        // Methods
        CATLASS_DEVICE
        Params() {}

        CATLASS_DEVICE
        Params(GemmCoord problemShape_, uint32_t problemCount_, GM_ADDR ptrGroupList_, GM_ADDR ptrA_,
               LayoutA const &layoutA_, GM_ADDR ptrShareB_, LayoutB const &layoutShareB_, GM_ADDR ptrB_,
               LayoutB const &layoutB_,
               GM_ADDR gmBias_, GM_ADDR gmShareBias_,
               GM_ADDR ptrShareScale_, LayoutScale const &layoutShareScale_,
               GM_ADDR ptrScale_, LayoutScale const &layoutScale_, GM_ADDR ptrPerTokenScale_,
               LayoutPerTokenScale const &layoutPerTokenScale_, GM_ADDR ptrOutput_, LayoutOutput const &layoutOutput_,
               GM_ADDR ptrDequantScale_, LayoutDequantScale const &layoutDequantScale_, GM_ADDR ptrWorkspace_,
               GM_ADDR ptrCVSwap_,
               GM_ADDR gmX_, GM_ADDR gmMoeSmoothScales_, GM_ADDR gmShareSmoothScales_, GM_ADDR gmexpertIds_,
               GM_ADDR gmExpandIdx_, GM_ADDR gmEpSendCount_, GM_ADDR gmXActiveMask_, GM_ADDR gmResvered_,
               GM_ADDR gmExpertTokenNums_, GM_ADDR gmShareX1_, GM_ADDR gmShareX1Scale_, GM_ADDR gmShareSwigluOut_,
               GM_ADDR gmShareX2_, LayoutOutput const &layoutShareOutput_, GM_ADDR gmShareX2Scale_,
               GM_ADDR gmSwigluOut_, GM_ADDR metaInfoGm_, GM_ADDR gmAllExpertTokenNums_, GM_ADDR gmTokenFlag_,
               const FusedDeepMoeZbInfo &disGmmDeqSwigluQuantGmmDeqComInfo, uint32_t roundRecvTokenNum_,
               uint32_t roundIdx_ = 0xFFFFFFFFU, uint32_t *roundNum_ = nullptr)
            : problemShape(problemShape_),
              problemCount(problemCount_),
              ptrGroupList(reinterpret_cast<__gm__ ElementGroupList *>(ptrGroupList_)),
              ptrA(reinterpret_cast<__gm__ ElementA *>(ptrA_)),
              layoutA(layoutA_),
              ptrShareB(reinterpret_cast<__gm__ ElementB *>(ptrShareB_)),
              layoutShareB(layoutShareB_),
              ptrB(reinterpret_cast<__gm__ ElementB *>(ptrB_)),
              layoutB(layoutB_),
              gmBias(reinterpret_cast<__gm__ float *>(gmBias_)),
              gmShareBias(reinterpret_cast<__gm__ float *>(gmShareBias_)),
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
              ptrCVSwap(ptrCVSwap_),
              gmX(gmX_),
              gmMoeSmoothScales(gmMoeSmoothScales_),
              gmShareSmoothScales(gmShareSmoothScales_),
              gmexpertIds(gmexpertIds_),
              gmExpandIdx(gmExpandIdx_),
              gmEpSendCount(gmEpSendCount_),
              gmExpertTokenNums(gmExpertTokenNums_),
              gmXActiveMask(gmXActiveMask_),
              gmResvered(gmResvered_),
              gmShareX1(gmShareX1_),
              gmShareX1Scale(gmShareX1Scale_),
              gmShareSwigluOut(gmShareSwigluOut_),
              gmShareX2(gmShareX2_),
              layoutShareOutput(layoutShareOutput_),
              gmShareX2Scale(gmShareX2Scale_),
              gmSwigluOut(gmSwigluOut_),
              metaInfoGm(metaInfoGm_),
              gmAllExpertTokenNums(gmAllExpertTokenNums_),
              gmTokenFlag(gmTokenFlag_),
              epRankSize(disGmmDeqSwigluQuantGmmDeqComInfo.epRankSize),
              epRankId(disGmmDeqSwigluQuantGmmDeqComInfo.epRankId),
              moeExpertNum(disGmmDeqSwigluQuantGmmDeqComInfo.moeExpertNum),
              moeExpertNumPerRank(disGmmDeqSwigluQuantGmmDeqComInfo.moeExpertNumPerRank),
              quantMode(disGmmDeqSwigluQuantGmmDeqComInfo.quantMode),
              globalBs(disGmmDeqSwigluQuantGmmDeqComInfo.globalBs),
              bs(disGmmDeqSwigluQuantGmmDeqComInfo.bs),
              topK(disGmmDeqSwigluQuantGmmDeqComInfo.k),
              tokenLen(disGmmDeqSwigluQuantGmmDeqComInfo.h),
              dispatchUbBytes(disGmmDeqSwigluQuantGmmDeqComInfo.totalUbSize < UB_MAX_SIZE ?
                  static_cast<uint32_t>(disGmmDeqSwigluQuantGmmDeqComInfo.totalUbSize) : UB_MAX_SIZE),
              shareN(disGmmDeqSwigluQuantGmmDeqComInfo.shareGmm1HLen),
              roundRecvTokenNum(roundRecvTokenNum_),
              tokenFlagBytes(disGmmDeqSwigluQuantGmmDeqComInfo.tokenFlagBytes),
              roundIdx(roundIdx_),
              roundNum(roundNum_)
        {}
    };

    // Methods
    CATLASS_DEVICE
    GroupedMatmulSliceMPerTokenDequantSwigluQuantMultiStageWorkspace() {}

    template <int32_t CORE_TYPE = g_coreType>
    CATLASS_DEVICE void operator()(Params const &params);

    CATLASS_DEVICE
    bool IsRoutingRound(Params const &params)
    {
        uint32_t roundNum = params.roundNum == nullptr ? 1 : *(params.roundNum);
        return params.roundIdx < roundNum;
    }

    CATLASS_DEVICE
    void UpdateCvFlagState(uint32_t stateIndex)
    {
        AscendC::GlobalTensor<int32_t> selfDataStatusTensor;
        selfDataStatusTensor.SetGlobalBuffer((__gm__ int32_t *)(statusDataSpaceGm + STATE_WIN_OFFSET));
        __asm__ __volatile__("");
        AscendC::DataCacheCleanAndInvalid<int32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                          AscendC::DcciDst::CACHELINE_OUT>(
            selfDataStatusTensor[stateIndex * UB_ALIGN]);
        __asm__ __volatile__("");
        cvDataState = selfDataStatusTensor(stateIndex * UB_ALIGN);
        if (cvDataState == 0) {
            selfDataStatusTensor(stateIndex * UB_ALIGN) = 1;
            vToCFlag = V_TO_C_FLAG_1;
        } else {
            selfDataStatusTensor(stateIndex * UB_ALIGN) = 0;
            vToCFlag = V_TO_C_FLAG_2;
        }
        __asm__ __volatile__("");
        AscendC::DataCacheCleanAndInvalid<int32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                          AscendC::DcciDst::CACHELINE_OUT>(
            selfDataStatusTensor[stateIndex * UB_ALIGN]);
        __asm__ __volatile__("");
    }

    CATLASS_DEVICE
    void AdvanceShmemMagicState()
    {
        AscendC::GlobalTensor<int32_t> magicValGTensor;
        GM_ADDR magicValAddr = GetShmemMagicValAddr(aivIdx);
        magicValGTensor.SetGlobalBuffer((__gm__ int32_t *)magicValAddr);

        AscendC::LocalTensor<int32_t> tempLocal = resource.ubBuf.template GetBufferByByte<int32_t>(0);
        __asm__ __volatile__("");
        AscendC::DataCacheCleanAndInvalid<int32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                         AscendC::DcciDst::CACHELINE_OUT>(magicValGTensor);
        __asm__ __volatile__("");
        tempLocal(0) = 1;

        AscendC::SetAtomicAdd<int32_t>();
        AscendC::SetFlag<AscendC::HardEvent::S_MTE3>(0);
        AscendC::WaitFlag<AscendC::HardEvent::S_MTE3>(0);
        AscendC::DataCopy(magicValGTensor, tempLocal, FLAG_CNT_ALIGN);
        AscendC::SetAtomicNone();
        AscendC::SetFlag<AscendC::HardEvent::MTE3_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE3_S>(0);

        __asm__ __volatile__("");
        AscendC::DataCacheCleanAndInvalid<int32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                         AscendC::DcciDst::CACHELINE_OUT>(magicValGTensor);
        __asm__ __volatile__("");
        magicVal_ = magicValGTensor.GetValue(0);
        AscendC::PipeBarrier<PIPE_ALL>();
        exp_flag_ = static_cast<float>(magicVal_);
        tokenFlag = magicVal_;
        state = (magicVal_ & 1) ? 0 : 1;
        sumTarget = (magicVal_ & 1) ? static_cast<float>(1.0) : static_cast<float>(0.0);
    }

    CATLASS_DEVICE
    void GetLocalBucketRange(GM_ADDR gmEpSendCount, uint32_t srcRank, uint32_t groupIdx,
                             uint32_t &bucketStart, uint32_t &bucketEnd)
    {
        AscendC::GlobalTensor<int32_t> sendCountsGlobalTensor;
        sendCountsGlobalTensor.SetGlobalBuffer((__gm__ int32_t *)gmEpSendCount);
        uint32_t globalExpertId = epRankId * moeExpertNumPerRank + groupIdx;
        uint32_t offsetIdx = globalExpertId * epRankSize + srcRank;
        uint32_t col = offsetIdx % moeExpertNum;

        __asm__ __volatile__("");
        AscendC::DataCacheCleanAndInvalid<int32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                          AscendC::DcciDst::CACHELINE_OUT>(sendCountsGlobalTensor[offsetIdx]);
        if (col != 0) {
            AscendC::DataCacheCleanAndInvalid<int32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                              AscendC::DcciDst::CACHELINE_OUT>(
                sendCountsGlobalTensor[offsetIdx - 1]);
        }
        __asm__ __volatile__("");

        bucketEnd = sendCountsGlobalTensor.GetValue(offsetIdx);
        bucketStart = (col == 0) ? 0 : sendCountsGlobalTensor.GetValue(offsetIdx - 1);
    }

    CATLASS_DEVICE
    void GetRoundGroupRange(GM_ADDR gmEpSendCount, uint32_t srcRank, uint32_t groupIdx, uint32_t roundIdx,
                            uint32_t &groupRoundStart, uint32_t &groupRoundEnd)
    {
        uint32_t bucketStart = 0;
        uint32_t bucketEnd = 0;
        GetLocalBucketRange(gmEpSendCount, srcRank, groupIdx, bucketStart, bucketEnd);
        uint32_t roundStart = roundIdx * roundRecvTokenNum;
        uint32_t roundEnd = roundStart + roundRecvTokenNum;

        if (roundStart >= bucketEnd || roundEnd <= bucketStart || bucketEnd <= bucketStart) {
            groupRoundStart = bucketStart;
            groupRoundEnd = bucketStart;
            return;
        }

        groupRoundStart = roundStart > bucketStart ? roundStart : bucketStart;
        groupRoundEnd = roundEnd < bucketEnd ? roundEnd : bucketEnd;
    }

    CATLASS_DEVICE
    void GetRoundExpertRange(GM_ADDR gmEpSendCount, uint32_t groupIdx, uint32_t roundIdx,
                             uint32_t &expertRoundStart, uint32_t &expertRoundEnd)
    {
        AscendC::GlobalTensor<int32_t> sendCountsGlobalTensor;
        sendCountsGlobalTensor.SetGlobalBuffer((__gm__ int32_t *)gmEpSendCount);
        uint32_t globalExpertId = epRankId * moeExpertNumPerRank + groupIdx;
        uint32_t firstOffsetIdx = globalExpertId * epRankSize;
        uint32_t lastOffsetIdx = firstOffsetIdx + epRankSize - 1;
        uint32_t col = firstOffsetIdx % moeExpertNum;

        __asm__ __volatile__("");
        AscendC::DataCacheCleanAndInvalid<int32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                          AscendC::DcciDst::CACHELINE_OUT>(
            sendCountsGlobalTensor[lastOffsetIdx]);
        if (col != 0) {
            AscendC::DataCacheCleanAndInvalid<int32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                              AscendC::DcciDst::CACHELINE_OUT>(
                sendCountsGlobalTensor[firstOffsetIdx - 1]);
        }
        __asm__ __volatile__("");

        uint32_t expertStart = (col == 0) ? 0 : sendCountsGlobalTensor.GetValue(firstOffsetIdx - 1);
        uint32_t expertEnd = sendCountsGlobalTensor.GetValue(lastOffsetIdx);
        uint32_t roundStart = roundIdx * roundRecvTokenNum;
        uint32_t roundEnd = roundStart + roundRecvTokenNum;
        expertRoundStart = roundStart > expertStart ? roundStart : expertStart;
        expertRoundEnd = roundEnd < expertEnd ? roundEnd : expertEnd;
        if (expertRoundEnd <= expertRoundStart) {
            expertRoundEnd = expertRoundStart;
        }
    }

    CATLASS_DEVICE
    uint32_t CalcRoundNum(GM_ADDR gmEpSendCount)
    {
        AscendC::GlobalTensor<int32_t> sendCountsGlobalTensor;
        sendCountsGlobalTensor.SetGlobalBuffer((__gm__ int32_t *)gmEpSendCount);

        uint32_t maxRecvTokenNum = 0;
        for (uint32_t recvRank = 0; recvRank < epRankSize; ++recvRank) {
            uint32_t rowLastIdx = (recvRank + 1) * moeExpertNum - 1;
            __asm__ __volatile__("");
            AscendC::DataCacheCleanAndInvalid<int32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                              AscendC::DcciDst::CACHELINE_OUT>(
                sendCountsGlobalTensor[rowLastIdx]);
            __asm__ __volatile__("");

            int32_t recvTokenNum = sendCountsGlobalTensor.GetValue(rowLastIdx);
            uint32_t rankRecvTokenNum = recvTokenNum > 0 ? static_cast<uint32_t>(recvTokenNum) : 0;
            maxRecvTokenNum = rankRecvTokenNum > maxRecvTokenNum ? rankRecvTokenNum : maxRecvTokenNum;
        }
        uint32_t roundNum = (maxRecvTokenNum + roundRecvTokenNum - 1) / roundRecvTokenNum;
        return roundNum == 0 ? 1 : roundNum;
    }

    __aicore__ inline void WaitGroupTokenNumReady(AscendC::GlobalTensor<int32_t>& groupTokenNumStateTensor,
                                                      uint32_t expected)
    {
        while (true) {
            __asm__ __volatile__("");
            AscendC::DataCacheCleanAndInvalid<int32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                            AscendC::DcciDst::CACHELINE_OUT>(groupTokenNumStateTensor);
            __asm__ __volatile__("");
            if (groupTokenNumStateTensor.GetValue(0) == static_cast<int32_t>(expected)) {
                break;
            }
            SPIN_WAIT_CYCLES();
        }
    }

    __aicore__ inline GM_ADDR GetShmemAddrByRankId(GM_ADDR baseAddr, int64_t rankId)
    {
        if (epRankId == rankId) {
            return baseAddr;
        }
        return (GM_ADDR)aclshmem_ptr(baseAddr, rankId);
    }

    __aicore__ inline GM_ADDR GetShmemMagicValAddr(int64_t coreId)
    {
        return GetShmemAddrByRankId(metaInfoGm + coreId * UB_32B_ALIGN, epRankId);
    }

    __aicore__ inline GM_ADDR GetShmemLayoutStatusAddr(int64_t rankId)
    {
        uint64_t offset = aivNum * UB_32B_ALIGN;
        return GetShmemAddrByRankId(metaInfoGm + offset, rankId);
    }

    __aicore__ inline GM_ADDR GetShmemLocalNotifyDataAddr(int64_t rankId)
    {
        uint64_t offset = aivNum * UB_32B_ALIGN + epRankSize * UB_32B_ALIGN;
        return GetShmemAddrByRankId(metaInfoGm + offset, rankId);
    }

    __aicore__ inline GM_ADDR GetShmemStateAddrByOffset(int64_t rankId, uint64_t offset)
    {
        return GetShmemAddrByRankId(metaInfoGm + offset + dataState * WIN_STATE_OFFSET, rankId);
    }

    CATLASS_DEVICE
    void ShmemLocalLayout()
    {
        if (startTokenId_ >= expertIdsCnt) {
            return;
        }

        AscendC::LocalTensor<int32_t> sendCountTensor = resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset);
        ubOffset += CEIL_UP(moeExpertNum * sizeof(int32_t));
        AscendC::Duplicate(sendCountTensor, (int32_t)0, moeExpertNum);

        AscendC::SetFlag<AscendC::HardEvent::V_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::V_S>(0);

        for (uint32_t i = startTokenId_; i < endTokenId_; ++i) {
            int32_t expertIdx = useFullExpertIdsCopy_ ? expertIdsTensor_(i) : expertIdsTensor_(i - startTokenId_);
            if (expertIdx < 0 || expertIdx >= static_cast<int32_t>(moeExpertNum)) {
                continue;
            }
            int32_t curCnt = sendCountTensor.GetValue(expertIdx) + 1;
            sendCountTensor.SetValue(expertIdx, curCnt);
        }

        AscendC::SetFlag<AscendC::HardEvent::S_MTE3>(0);
        AscendC::WaitFlag<AscendC::HardEvent::S_MTE3>(0);

        AscendC::GlobalTensor<int32_t> localNotifyDataTensor;
        GM_ADDR localNotifyDataAddr = GetShmemLocalNotifyDataAddr(epRankId);
        localNotifyDataTensor.SetGlobalBuffer((__gm__ int32_t *)localNotifyDataAddr);
        AscendC::DataCopyExtParams dataCopyParams = {1U, static_cast<uint32_t>(moeExpertNum * sizeof(int32_t)),
            0U, 0U, 0U};
        AscendC::SetAtomicAdd<int32_t>();
        AscendC::DataCopyPad(localNotifyDataTensor, sendCountTensor, dataCopyParams);
        AscendC::SetAtomicNone();
        AscendC::PipeBarrier<PIPE_MTE3>();
    }

    CATLASS_DEVICE
    void ShmemSetLayoutStatus()
    {
        uint32_t rankNumPerBlock = epRankSize / sendCoreNum;
        uint32_t remainderRankNum = epRankSize % sendCoreNum;
        uint32_t startRankId = rankNumPerBlock * sendCoreIdx;
        if (sendCoreIdx < remainderRankNum) {
            rankNumPerBlock += 1;
            startRankId += sendCoreIdx;
        } else {
            startRankId += remainderRankNum;
        }
        uint32_t endRankId = startRankId + rankNumPerBlock;
        if (startRankId >= epRankSize) {
            return;
        }

        AscendC::LocalTensor<float> statusTensor = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
        ubOffset += UB_32B_ALIGN;
        statusTensor.SetValue(0, exp_flag_);
        AscendC::SetFlag<AscendC::HardEvent::S_MTE3>(0);
        AscendC::WaitFlag<AscendC::HardEvent::S_MTE3>(0);

        AscendC::GlobalTensor<float> layoutStatusTensor;
        AscendC::DataCopyParams intriParams{1, static_cast<uint16_t>(sizeof(float)), 0, 0};
        for (uint32_t targetRankId = startRankId; targetRankId < endRankId; ++targetRankId) {
            GM_ADDR layoutStatusAddr = GetShmemLayoutStatusAddr(targetRankId);
            layoutStatusTensor.SetGlobalBuffer((__gm__ float *)layoutStatusAddr);
            AscendC::DataCopy(layoutStatusTensor[epRankId * INT32_COUNT_PER_BLOCK], statusTensor,
                INT32_COUNT_PER_BLOCK);
        }
        AscendC::SetFlag<AscendC::HardEvent::MTE3_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE3_S>(0);
    }

    CATLASS_DEVICE
    void ShmemSendCountNotify(GM_ADDR gmAllExpertTokenNums)
    {
        uint32_t rankNumPerBlock = epRankSize / sendCoreNum;
        uint32_t remainderRankNum = epRankSize % sendCoreNum;
        uint32_t startRankId = rankNumPerBlock * sendCoreIdx;
        if (sendCoreIdx < remainderRankNum) {
            rankNumPerBlock += 1;
            startRankId += sendCoreIdx;
        } else {
            startRankId += remainderRankNum;
        }
        uint32_t endRankId = startRankId + rankNumPerBlock;
        if (startRankId >= epRankSize) {
            return;
        }

        AscendC::LocalTensor<float> layoutWaitStatusTensor = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
        ubOffset += UB_32B_ALIGN;
        AscendC::GlobalTensor<float> layoutStatusTensor;
        AscendC::GlobalTensor<int32_t> localNotifyDataTensor;
        AscendC::GlobalTensor<int32_t> allExpertTokenNumsTensor;
        allExpertTokenNumsTensor.SetGlobalBuffer((__gm__ int32_t *)gmAllExpertTokenNums);

        AscendC::DataCopyExtParams dataCopyParams = {1U, static_cast<uint32_t>(moeExpertNum * sizeof(int32_t)),
            0U, 0U, 0U};

        float minFlagVal = exp_flag_ - static_cast<float>(0.5);
        float maxFlagVal = exp_flag_ + static_cast<float>(0.5);

        for (uint32_t targetRankId = startRankId; targetRankId < endRankId; ++targetRankId) {
            float curVal = static_cast<float>(-1.0);
            GM_ADDR layoutStatusAddr = GetShmemLayoutStatusAddr(epRankId);
            layoutStatusTensor.SetGlobalBuffer((__gm__ float *)layoutStatusAddr);

            while ((curVal < minFlagVal) || (curVal > maxFlagVal)) {
                AscendC::DataCopy(layoutWaitStatusTensor, layoutStatusTensor[targetRankId * INT32_COUNT_PER_BLOCK],
                    INT32_COUNT_PER_BLOCK);
                AscendC::SetFlag<AscendC::HardEvent::MTE2_S>(0);
                AscendC::WaitFlag<AscendC::HardEvent::MTE2_S>(0);
                curVal = layoutWaitStatusTensor.GetValue(0);
                if ((curVal < minFlagVal) || (curVal > maxFlagVal)) {
                    SPIN_WAIT_CYCLES();
                }
            }

            GM_ADDR localNotifyDataAddr = GetShmemLocalNotifyDataAddr(targetRankId);
            localNotifyDataTensor.SetGlobalBuffer((__gm__ int32_t *)localNotifyDataAddr);
            CpGM2GMMTE<int32_t>(localNotifyDataTensor, allExpertTokenNumsTensor[targetRankId * moeExpertNum],
                moeExpertNum);
            AscendC::PipeBarrier<PIPE_ALL>();
        }
        AscendC::SetFlag<AscendC::HardEvent::MTE3_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE3_S>(0);
    }

    CATLASS_DEVICE
    void ShmemWaitNotify(GM_ADDR gmEpSendCount, GM_ADDR gmAllExpertTokenNums)
    {
        AscendC::LocalTensor<int32_t> allExpertTokenNumsTensor = resource.ubBuf.template GetBufferByByte<int32_t>(
            ubOffset);
        AscendC::GlobalTensor<int32_t> allExpertTokenNumsGMTensor;
        allExpertTokenNumsGMTensor.SetGlobalBuffer((__gm__ int32_t *)gmAllExpertTokenNums);

        AscendC::DataCopyExtParams dataCopyParams = {
            1U,
            static_cast<uint32_t>(moeExpertNum * epRankSize * sizeof(int32_t)),
            0U,
            0U,
            0U
        };
        const AscendC::DataCopyPadExtParams<int32_t> copyPadParams{false, 0U, 0U, 0U};
        AscendC::DataCopyPad(allExpertTokenNumsTensor, allExpertTokenNumsGMTensor, dataCopyParams, copyPadParams);
        AscendC::PipeBarrier<PIPE_ALL>();

        AscendC::SetFlag<AscendC::HardEvent::MTE2_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE2_S>(0);

        uint32_t moeExpertNumPerRank = moeExpertNum / epRankSize;

        uint32_t rankNumPerCore = epRankSize / sendCoreNum;
        uint32_t remainderRankNum = epRankSize % sendCoreNum;
        uint32_t startRankId = rankNumPerCore * sendCoreIdx;
        if (sendCoreIdx < remainderRankNum) {
            rankNumPerCore += 1;
            startRankId += sendCoreIdx;
        } else {
            startRankId += remainderRankNum;
        }
        uint32_t endRankId = startRankId + rankNumPerCore;
        if (startRankId >= epRankSize) {
            return;
        }

        // DataCopyPad requires its UB side to be 32B aligned and recvTokenLt is the source of the
        // copy below. The tensor ahead of it holds moeExpertNum * epRankSize int32, which fills a
        // whole number of 32B blocks only when that product is a multiple of 8, so round the gap
        // up the way every other buffer here is placed.
        AscendC::LocalTensor<int32_t> recvTokenLt = resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset +
            CEIL_UP(moeExpertNum * epRankSize * sizeof(int32_t)));
        AscendC::GlobalTensor<int32_t> sendCountsGlobalTensor;
        sendCountsGlobalTensor.SetGlobalBuffer((__gm__ int32_t *)gmEpSendCount);

        for (uint32_t rank = startRankId; rank < endRankId; ++rank) {
            uint32_t startExpId = rank * moeExpertNumPerRank;
            uint32_t endExpId = rank * moeExpertNumPerRank + moeExpertNumPerRank;
            int32_t prefixSum = 0;
            for (uint32_t expId = startExpId; expId < endExpId; ++expId) {
                for (uint32_t srcRank = 0; srcRank < epRankSize; ++srcRank) {
                    uint32_t index = (expId - startExpId) * epRankSize + srcRank;
                    uint32_t pairIdx = srcRank * moeExpertNum + expId;
                    int32_t curCount = allExpertTokenNumsTensor.GetValue(pairIdx);
                    prefixSum += curCount;
                    recvTokenLt.SetValue(index, prefixSum);
                }
            }
            AscendC::PipeBarrier<PIPE_ALL>();
            AscendC::DataCopyExtParams copyParams{1, static_cast<uint32_t>(moeExpertNumPerRank * epRankSize *
                sizeof(int32_t)), 0, 0, 0};
            AscendC::DataCopyPad(sendCountsGlobalTensor[rank * moeExpertNum], recvTokenLt, copyParams);
            AscendC::PipeBarrier<PIPE_ALL>();
        }
    }

    // V-only pack buffers alias the QuantToken scratch. The caller reserves xHighI4/xLowI4
    // below scratchBase: MTE3 reads those across tokens, while this scratch is rewritten.
    CATLASS_DEVICE
    void BindW4A8PackScratch(int64_t scratchBase,
        AscendC::LocalTensor<half> &xLowHalfTensor,
        AscendC::LocalTensor<int16_t> &xLowI16Tensor,
        AscendC::LocalTensor<half> &packHalfScratch)
    {
        int64_t off = scratchBase;
        packHalfScratch = resource.ubBuf.template GetBufferByByte<half>(off);
        // The low-nibble cast runs after the high-nibble cast has consumed this row.
        off += CEIL_UP(tokenLength * sizeof(half));
        xLowHalfTensor = resource.ubBuf.template GetBufferByByte<half>(off);
        // And writes packed bytes here; the following cast reads tokenLength int8 elements.
        off += CEIL_UP(tokenLength);
        xLowI16Tensor = resource.ubBuf.template GetBufferByByte<int16_t>(off);
    }

    CATLASS_DEVICE
    void ShmemSendToMoeExprt(GM_ADDR gmX, GM_ADDR gmExpandIdx, GM_ADDR gmMoeSmoothScales, GM_ADDR gmEpSendCount,
                             GM_ADDR gmX1, GM_ADDR gmX1Scale, GM_ADDR gmSwigluOut,
                             uint32_t roundIdx = 0xFFFFFFFFU)
    {
        if (startTokenId_ >= expertIdsCnt) {
            return;
        }

        AscendC::LocalTensor<int32_t> expertCountTensor = resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset);
        ubOffset += CEIL_UP(localTokenNum_ * sizeof(int32_t));
        AscendC::Duplicate(expertCountTensor, (int32_t)0, localTokenNum_);
        AscendC::SetFlag<AscendC::HardEvent::V_S>(1);
        AscendC::WaitFlag<AscendC::HardEvent::V_S>(1);

        AscendC::LocalTensor<int32_t> dstExpertCntTensor = resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset);
        ubOffset += CEIL_UP(moeExpertNum * sizeof(int32_t));
        AscendC::Duplicate(dstExpertCntTensor, (int32_t)-1, moeExpertNum);
        AscendC::SetFlag<AscendC::HardEvent::V_S>(1);
        AscendC::WaitFlag<AscendC::HardEvent::V_S>(1);

        AscendC::LocalTensor<XType> xInTensor[BUFFER_NUM];
        AscendC::LocalTensor<int8_t> yInt8Tensor[BUFFER_NUM];
        AscendC::LocalTensor<float> yFp32Tensor[BUFFER_NUM];
        AscendC::LocalTensor<float> moeSmoothScaleTensor[BUFFER_NUM];
        AscendC::LocalTensor<int32_t> tmpFlagTensor;

        AscendC::GlobalTensor<XType> srcWinGMTensor;
        srcWinGMTensor.SetGlobalBuffer((__gm__ XType *)gmX);
        AscendC::GlobalTensor<float> moeSmoothScaleGMTensor;

        xInTensor[0] = resource.ubBuf.template GetBufferByByte<XType>(ubOffset);
        ubOffset += CEIL_UP(tokenLength * sizeof(XType));
        xInTensor[1] = resource.ubBuf.template GetBufferByByte<XType>(ubOffset);
        ubOffset += CEIL_UP(tokenLength * sizeof(XType));
        yInt8Tensor[0] = resource.ubBuf.template GetBufferByByte<int8_t>(ubOffset);
        yFp32Tensor[0] = yInt8Tensor[0].template ReinterpretCast<float>();
        ubOffset += CEIL_UP(axisHCommu * sizeof(int8_t));
        yInt8Tensor[1] = resource.ubBuf.template GetBufferByByte<int8_t>(ubOffset);
        yFp32Tensor[1] = yInt8Tensor[1].template ReinterpretCast<float>();
        ubOffset += CEIL_UP(axisHCommu * sizeof(int8_t));
        if constexpr(EXEC_FLAG & EXEC_FLAG_SMOOTH_QUANT) {
            moeSmoothScaleGMTensor.SetGlobalBuffer((__gm__ float*) gmMoeSmoothScales);
            moeSmoothScaleTensor[0] = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
            ubOffset += CEIL_UP(tokenLength * sizeof(float));
            moeSmoothScaleTensor[1] = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
            ubOffset += CEIL_UP(tokenLength * sizeof(float));
        }
        AscendC::DataCopyExtParams scaleCopyParams = {1U, sizeof(float), 0U, 0U, 0U};
        AscendC::DataCopyExtParams flagCopyParams = {1U, sizeof(int32_t), 0U, 0U, 0U};
        tmpFlagTensor = resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset);
        ubOffset += CEIL_UP(INT32_COUNT_PER_BLOCK * sizeof(int32_t));
        tmpFlagTensor.SetValue(0, tokenFlag);

        // sendCounts is read on every token, so keep it below the reused scratch.
        AscendC::GlobalTensor<int32_t> sendCountsGlobalTensor;
        sendCountsGlobalTensor.SetGlobalBuffer((__gm__ int32_t *)gmEpSendCount);
        AscendC::LocalTensor<int32_t> sendCountsTensor = resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset);
        ubOffset += CEIL_UP(moeExpertNum * epRankSize * sizeof(int32_t));

        // Int4 stays below the scratch. MTE3 reads it while QuantToken and CalExpandxIdx*
        // rewrite the scratch; those Casts already wait MTE3_V before reusing the int4 buffers.
        AscendC::LocalTensor<AscendC::int4b_t> xHighI4Tensor;
        AscendC::LocalTensor<AscendC::int4b_t> xLowI4Tensor;
        AscendC::LocalTensor<half> xLowHalfTensor;
        AscendC::LocalTensor<int16_t> xLowI16Tensor;
        AscendC::LocalTensor<half> packHalfScratch;
        if constexpr(EXEC_FLAG & EXEC_FLAG_W4A8) {
            xHighI4Tensor = resource.ubBuf.template GetBufferByByte<AscendC::int4b_t>(ubOffset);
            ubOffset += CEIL_UP(tokenLength / CONSTANT_TWO);
            xLowI4Tensor = resource.ubBuf.template GetBufferByByte<AscendC::int4b_t>(ubOffset);
            ubOffset += CEIL_UP(tokenLength / CONSTANT_TWO);
            BindW4A8PackScratch(ubOffset, xLowHalfTensor, xLowI16Tensor, packHalfScratch);
        }
        AscendC::SetFlag<AscendC::HardEvent::S_MTE3>(0);
        AscendC::WaitFlag<AscendC::HardEvent::S_MTE3>(0);

        AscendC::GlobalTensor<int8_t> dstWinGMTensor;
        AscendC::GlobalTensor<float> dstScaleGMTensor;
        AscendC::GlobalTensor<int32_t> dstTokenFlagGMTensor;
        AscendC::DataCopyExtParams sendCountsCopyParams = {
            1U,
            static_cast<uint32_t>(moeExpertNum * epRankSize * sizeof(int32_t)),
            0U, 0U, 0U
        };
        AscendC::DataCopyPadExtParams<int32_t> sendCountsCopyPadParams{false, 0U, 0U, 0U};
        AscendC::DataCopyPad(sendCountsTensor, sendCountsGlobalTensor, sendCountsCopyParams,
            sendCountsCopyPadParams);
        AscendC::SetFlag<AscendC::HardEvent::MTE2_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE2_S>(0);
        AscendC::SetFlag<AscendC::HardEvent::MTE3_MTE2>(0);
        AscendC::SetFlag<AscendC::HardEvent::MTE3_MTE2>(1);
        AscendC::SetFlag<AscendC::HardEvent::V_MTE2>(0);
        AscendC::SetFlag<AscendC::HardEvent::V_MTE2>(1);
        if constexpr(EXEC_FLAG & EXEC_FLAG_W4A8) {
            AscendC::SetFlag<AscendC::HardEvent::MTE3_V>(EVENT_ID6);
            AscendC::SetFlag<AscendC::HardEvent::MTE3_V>(EVENT_ID7);
        }

        // The live ID buffers now reflect the actual mask and this core's share of the routes.
        // Reserve one block for ReduceMax. A full smooth row reuses the scale buffer for Abs.
        constexpr uint32_t fullRowBuffers = (EXEC_FLAG & EXEC_FLAG_SMOOTH_QUANT) ? 1U : 2U;
        const uint32_t available = dispatchUbBytes - static_cast<uint32_t>(ubOffset) - UB_BLOCK_SIZE;
        const uint32_t dispatchQuantTile = fullRowBuffers * CEIL_UP(tokenLength * sizeof(float)) <= available
            ? tokenLength : available / (2 * sizeof(float) * ROUTE_QUANT_ALIGN) * ROUTE_QUANT_ALIGN;
        uint32_t sendValidTokenIndex = 0;
        for (uint32_t sendGroupIndex = 0; sendGroupIndex < moeExpertNumPerRank; ++sendGroupIndex) {
            for (uint32_t tokenIndex = startTokenId_; tokenIndex < endTokenId_; ++tokenIndex) {
                int32_t dstExpertId = useFullExpertIdsCopy_ ? expertIdsTensor_(tokenIndex) :
                    expertIdsTensor_(tokenIndex - startTokenId_);
                if (dstExpertId < 0 || dstExpertId >= static_cast<int32_t>(moeExpertNum)) {
                    continue;
                }
                if ((dstExpertId % moeExpertNumPerRank) != sendGroupIndex) {
                    continue;
                }
                int32_t curExpertCnt = dstExpertCntTensor.GetValue(dstExpertId);
                if (!useFullExpertIdsCopy_) {
                    if (curExpertCnt == -1) {
                        curExpertCnt = 0;
                        CalExpandxIdxInRound(dstExpertId, tokenIndex, curExpertCnt, ubOffset);
                    } else {
                        curExpertCnt++;
                    }
                    dstExpertCntTensor.SetValue(dstExpertId, curExpertCnt);
                    AscendC::SetFlag<AscendC::HardEvent::S_MTE3>(1);
                    AscendC::WaitFlag<AscendC::HardEvent::S_MTE3>(1);
                } else {
                    curExpertCnt = 0;
                    CalExpandxIdx(dstExpertId, tokenIndex, curExpertCnt, ubOffset);
                }
                expertCountTensor(tokenIndex - startTokenId_) = curExpertCnt;

                uint32_t tempRankId = dstExpertId / moeExpertNumPerRank;
                uint32_t offsetIdx = dstExpertId * epRankSize + epRankId;
                uint32_t col = offsetIdx % moeExpertNum;
                int32_t dstExpertOffset = (col == 0) ? 0 : sendCountsTensor.GetValue(offsetIdx - 1);
                int32_t dstOffset = dstExpertOffset + curExpertCnt;
                // Widen before multiplying by the W8A8 or packed W4A8 row size.
                int64_t roundBufferOffset = dstOffset;
                if (roundIdx != 0xFFFFFFFFU) {
                    uint32_t roundStart = roundIdx * roundRecvTokenNum;
                    uint32_t roundEnd = roundStart + roundRecvTokenNum;
                    if (dstOffset < static_cast<int32_t>(roundStart) || dstOffset >= static_cast<int32_t>(roundEnd)) {
                        continue;
                    }
                    roundBufferOffset -= roundStart;
                }

                uint32_t index = (sendValidTokenIndex & 1) ? 0 : 1;
                int32_t eventId = (sendValidTokenIndex & 1) ? 0 : 1;
                sendValidTokenIndex += 1;

                auto dstX1Addr = reinterpret_cast<__gm__ uint8_t *>(aclshmem_ptr(gmX1, tempRankId));
                auto dstX1ScaleAddr = reinterpret_cast<__gm__ uint8_t *>(aclshmem_ptr(gmX1Scale, tempRankId));
                auto dstSwigluOutAddr = reinterpret_cast<__gm__ uint8_t *>(aclshmem_ptr(gmSwigluOut, tempRankId));

                dstWinGMTensor.SetGlobalBuffer((__gm__ int8_t *)(dstX1Addr + hOutSize * roundBufferOffset));
                dstScaleGMTensor.SetGlobalBuffer((__gm__ float *)(dstX1ScaleAddr +
                    roundBufferOffset * sizeof(float)));
                dstTokenFlagGMTensor.SetGlobalBuffer((__gm__ int32_t *)(dstSwigluOutAddr +
                    roundBufferOffset * TOKEN_FLAG_SLOT_BYTES));

                AscendC::WaitFlag<AscendC::HardEvent::V_MTE2>(eventId);
                AscendC::WaitFlag<AscendC::HardEvent::MTE3_MTE2>(eventId);
                AscendC::DataCopy(xInTensor[index], srcWinGMTensor[tokenIndex / axisK * tokenLength], tokenLength);
                if constexpr(EXEC_FLAG & EXEC_FLAG_SMOOTH_QUANT) {
                    AscendC::PipeBarrier<PIPE_MTE2>();
                    AscendC::DataCopy(moeSmoothScaleTensor[index], moeSmoothScaleGMTensor[dstExpertId * tokenLength],
                        tokenLength);
                }
                AscendC::SetFlag<AscendC::HardEvent::MTE2_V>(eventId);
                AscendC::WaitFlag<AscendC::HardEvent::MTE2_V>(eventId);
                QuantToken<true>(xInTensor[index], moeSmoothScaleTensor[index], yInt8Tensor[index], ubOffset,
                    dispatchQuantTile);
                AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(eventId);

                AscendC::WaitFlag<AscendC::HardEvent::S_MTE3>(0);
                AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(eventId);

                if constexpr(EXEC_FLAG & EXEC_FLAG_W4A8) {
                    // W4A8: int8 -> int4 conversion with packing
                    AscendC::PipeBarrier<PIPE_V>();
                    constexpr int32_t MASK = 128;
                    AscendC::Duplicate(xLowI16Tensor, static_cast<int16_t>(0x0F0F), MASK);
                    AscendC::PipeBarrier<PIPE_V>();
                    constexpr size_t LEN_128 = 128;
                    const size_t LEN_VK = (tokenLength / CONSTANT_TWO) / LEN_128;
                    const size_t LAST_LEN_VK = (tokenLength % 256) / CONSTANT_TWO;
                    const half ONE_SIXTEENTH = static_cast<half>(0.0625f);

                    // W4A8: int4 row size is half of int8 row size
                    uint32_t w4a8RowSize = tokenLength / CONSTANT_TWO;

                    // High 4-bit processing: Cast int8 to half (value conversion, not bit reinterpret)
                    AscendC::Cast(packHalfScratch, yInt8Tensor[index], AscendC::RoundMode::CAST_NONE, tokenLength);
                    AscendC::PipeBarrier<PIPE_V>();
                    AscendC::Muls(packHalfScratch, packHalfScratch, ONE_SIXTEENTH, tokenLength);
                    AscendC::PipeBarrier<PIPE_V>();
                    AscendC::WaitFlag<AscendC::HardEvent::MTE3_V>(EVENT_ID7);
                    AscendC::Cast(xHighI4Tensor, packHalfScratch, AscendC::RoundMode::CAST_FLOOR, tokenLength);
                    AscendC::PipeBarrier<PIPE_V>();
                    // W4A8: send high 4-bit to row (roundBufferOffset * 2), each row is w4a8RowSize bytes
                    AscendC::GlobalTensor<int8_t> dstWinGMHigh;
                    dstWinGMHigh.SetGlobalBuffer((__gm__ int8_t *)(dstX1Addr +
                        w4a8RowSize * roundBufferOffset * CONSTANT_TWO));
                    AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(EVENT_ID6);
                    AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(EVENT_ID6);
                    AscendC::DataCopy(dstWinGMHigh, xHighI4Tensor.template ReinterpretCast<int8_t>(),
                        tokenLength / CONSTANT_TWO);
                    AscendC::PipeBarrier<PIPE_MTE3>();

                    // Low 4-bit processing: ReinterpretCast for bitwise AND operation
                    AscendC::SetFlag<AscendC::HardEvent::MTE3_V>(EVENT_ID7);
                    AscendC::And(xLowHalfTensor.template ReinterpretCast<int16_t>(),
                        yInt8Tensor[index].template ReinterpretCast<int16_t>(),
                        xLowI16Tensor, LEN_128, LEN_VK, {1, 1, 1, 8, 8, 0});
                    if (LAST_LEN_VK > 0) {
                        AscendC::And(xLowHalfTensor[LEN_VK * LEN_128].template ReinterpretCast<int16_t>(),
                            yInt8Tensor[index][LEN_VK * LEN_128 * CONSTANT_TWO].template ReinterpretCast<int16_t>(),
                            xLowI16Tensor, LAST_LEN_VK, 1,
                            {1, 1, 1, 8, 8, 0});
                    }
                    AscendC::PipeBarrier<PIPE_V>();
                    AscendC::Cast(packHalfScratch,
                        xLowHalfTensor.template ReinterpretCast<int8_t>(),
                        AscendC::RoundMode::CAST_NONE, tokenLength);
                    AscendC::PipeBarrier<PIPE_V>();
                    const half MINUS_EIGHT = static_cast<half>(-8);
                    AscendC::Adds(packHalfScratch, packHalfScratch, MINUS_EIGHT, tokenLength);
                    AscendC::PipeBarrier<PIPE_V>();
                    AscendC::WaitFlag<AscendC::HardEvent::MTE3_V>(EVENT_ID6);
                    AscendC::Cast(xLowI4Tensor, packHalfScratch, AscendC::RoundMode::CAST_NONE, tokenLength);
                    AscendC::PipeBarrier<PIPE_V>();

                    // W4A8: send low 4-bit to row (roundBufferOffset * 2 + 1), each row is w4a8RowSize bytes
                    AscendC::GlobalTensor<int8_t> dstWinGMLow;
                    dstWinGMLow.SetGlobalBuffer((__gm__ int8_t *)(dstX1Addr +
                        w4a8RowSize * (roundBufferOffset * CONSTANT_TWO + 1)));
                    AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(EVENT_ID7);
                    AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(EVENT_ID7);
                    AscendC::DataCopy(dstWinGMLow, xLowI4Tensor.template ReinterpretCast<int8_t>(),
                        tokenLength / CONSTANT_TWO);
                    AscendC::PipeBarrier<PIPE_MTE3>();
                    AscendC::SetFlag<AscendC::HardEvent::MTE3_V>(EVENT_ID6);
                    // W4A8: scale stored after all token rows
                    AscendC::DataCopyPad(dstScaleGMTensor, yFp32Tensor[index][tokenLength / sizeof(float)],
                        scaleCopyParams);
                    AscendC::PipeBarrier<PIPE_MTE3>();
                    AscendC::DataCopyPad(dstTokenFlagGMTensor, tmpFlagTensor, flagCopyParams);
                } else {
                    AscendC::DataCopy(dstWinGMTensor, yInt8Tensor[index], tokenLength);
                    AscendC::PipeBarrier<PIPE_MTE3>();
                    AscendC::DataCopyPad(dstScaleGMTensor, yFp32Tensor[index][tokenLength / sizeof(float)],
                        scaleCopyParams);
                    AscendC::PipeBarrier<PIPE_MTE3>();
                    AscendC::DataCopyPad(dstTokenFlagGMTensor, tmpFlagTensor, flagCopyParams);
                }
                AscendC::SetFlag<AscendC::HardEvent::MTE3_MTE2>(eventId);
                AscendC::SetFlag<AscendC::HardEvent::V_MTE2>(eventId);
            }
        }

        AscendC::WaitFlag<AscendC::HardEvent::MTE3_MTE2>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE3_MTE2>(1);
        AscendC::WaitFlag<AscendC::HardEvent::V_MTE2>(0);
        AscendC::WaitFlag<AscendC::HardEvent::V_MTE2>(1);
        if constexpr(EXEC_FLAG & EXEC_FLAG_W4A8) {
            AscendC::WaitFlag<AscendC::HardEvent::MTE3_V>(EVENT_ID6);
            AscendC::WaitFlag<AscendC::HardEvent::MTE3_V>(EVENT_ID7);
        }
        AscendC::GlobalTensor<int32_t> expandIdxGMTensor;
        expandIdxGMTensor.SetGlobalBuffer((__gm__ int32_t *)gmExpandIdx + startTokenId_);
        AscendC::DataCopyExtParams expertIdsCntParams = {1U, static_cast<uint32_t>(localTokenNum_ * sizeof(uint32_t)),
            0U, 0U, 0U};
        AscendC::SetFlag<AscendC::HardEvent::S_MTE3>(0);
        AscendC::WaitFlag<AscendC::HardEvent::S_MTE3>(0);
        AscendC::DataCopyPad(expandIdxGMTensor, expertCountTensor, expertIdsCntParams);
    }

    CATLASS_DEVICE
    void ShmemCleanUp()
    {
        if (sendCoreIdx != 0) {
            return;
        }

        AscendC::LocalTensor<int32_t> cleanTempLt = resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset);
        ubOffset += CEIL_UP(moeExpertNum * sizeof(int32_t));
        AscendC::Duplicate(cleanTempLt, (int32_t)0, moeExpertNum);
        AscendC::PipeBarrier<PIPE_ALL>();

        AscendC::GlobalTensor<int32_t> localNotifyDataTensor;
        GM_ADDR localNotifyDataAddr = GetShmemLocalNotifyDataAddr(epRankId);
        localNotifyDataTensor.SetGlobalBuffer((__gm__ int32_t *)localNotifyDataAddr);
        AscendC::DataCopyExtParams dataCopyParams = {1U, static_cast<uint32_t>(moeExpertNum * sizeof(int32_t)),
            0U, 0U, 0U};
        AscendC::DataCopyPad(localNotifyDataTensor, cleanTempLt, dataCopyParams);
        AscendC::PipeBarrier<PIPE_ALL>();
    }

    CATLASS_DEVICE
    void ShmemRecvCoreRound(GM_ADDR gmX1, GM_ADDR gmX1Scale, GM_ADDR gmEpSendCount, uint32_t roundIdx)
    {
        uint32_t recvCoreNumPerGroup = recvCoreNum;
        uint32_t recvCoreIdxInGroup = recvCoreIdx % recvCoreNumPerGroup;

        uint32_t subUbOffset = CEIL_UP(expertCntUp * UB_BLOCK_SIZE) + CEIL_UP(UB_BLOCK_SIZE) + CEIL_UP(expertCntUp *
            sizeof(float));

        AscendC::GlobalTensor<int32_t> sendCountsGlobalTensor;
        sendCountsGlobalTensor.SetGlobalBuffer((__gm__ int32_t *)gmEpSendCount);

        for (uint32_t groupId = 0; groupId < localExpertNum; ++groupId) {
            // Calculate total tokens for this expert in current round
            uint32_t expertRoundStart = 0;
            uint32_t expertRoundEnd = 0;
            GetRoundExpertRange(gmEpSendCount, groupId, roundIdx, expertRoundStart, expertRoundEnd);
            uint32_t totalTokensForExpert = expertRoundEnd - expertRoundStart;

            // Distribute tokens evenly across recv cores
            uint32_t tokensPerCore = totalTokensForExpert / recvCoreNumPerGroup;
            uint32_t remainderTokens = totalTokensForExpert % recvCoreNumPerGroup;

            uint32_t startTokenOffset = tokensPerCore * recvCoreIdxInGroup;
            if (recvCoreIdxInGroup < remainderTokens) {
                startTokenOffset += recvCoreIdxInGroup;
                tokensPerCore += 1;
            } else {
                startTokenOffset += remainderTokens;
            }
            uint32_t endTokenOffset = startTokenOffset + tokensPerCore;

            uint32_t coreTokenCount = 0;
            ShmemRecvTokenRound(gmX1, gmX1Scale, gmEpSendCount, coreTokenCount,
                ubOffset, groupId, roundIdx, expertRoundStart, startTokenOffset, endTokenOffset);

            AscendC::PipeBarrier<PIPE_ALL>();
            AscendC::LocalTensor<int32_t> tmpLocalTensor = resource.ubBuf.template GetBufferByByte<int32_t>(
                subUbOffset);
            tmpLocalTensor.SetValue(CV_FLAG_INDEX, vToCFlag);
            tmpLocalTensor.SetValue(GROUP_ID_INDEX, groupId);
            tmpLocalTensor.SetValue(SELF_COUNT_INDEX, coreTokenCount);
            AscendC::SetFlag<AscendC::HardEvent::S_MTE3>(0);

            AscendC::GlobalTensor<int32_t> groupTokenNumStateTensor;
            groupTokenNumStateTensor.SetGlobalBuffer((__gm__ int32_t *)(statusDataSpaceGm + GROUP_TOKEN_NUM_OFFSET));
            AscendC::WaitFlag<AscendC::HardEvent::S_MTE3>(0);
            AscendC::SetAtomicAdd<int32_t>();
            AscendC::DataCopy(groupTokenNumStateTensor[groupId * GROUP_INFO_SIZE], tmpLocalTensor,
                INT32_COUNT_PER_BLOCK);
            AscendC::SetAtomicNone();
            AscendC::PipeBarrier<PIPE_ALL>();
        }
    }

    CATLASS_DEVICE
    void ShmemRecvCoreFunc(GM_ADDR gmX1, GM_ADDR gmX1Scale, GM_ADDR gmEpSendCount)
    {
        uint32_t recvCoreNumPerGroup = recvCoreNum;
        uint32_t recvRankNumPerCore = epRankSize / recvCoreNumPerGroup;
        uint32_t remainderRankNum = epRankSize % recvCoreNumPerGroup;

        uint32_t recvCoreIdxInGroup = recvCoreIdx % recvCoreNumPerGroup;
        uint32_t startRankIdInGroup = recvRankNumPerCore * recvCoreIdxInGroup;
        if (recvCoreIdxInGroup < remainderRankNum) {
            recvRankNumPerCore += 1;
            startRankIdInGroup += recvCoreIdxInGroup;
        } else {
            startRankIdInGroup += remainderRankNum;
        }
        uint32_t endRankIdInGroup = startRankIdInGroup + recvRankNumPerCore;

        uint32_t subUbOffset = CEIL_UP(expertCntUp * UB_BLOCK_SIZE) + CEIL_UP(UB_BLOCK_SIZE) + CEIL_UP(expertCntUp *
            sizeof(float));

        for (uint32_t groupId = 0; groupId < localExpertNum; ++groupId) {
            uint32_t startRankId = startRankIdInGroup;
            uint32_t endRankId = endRankIdInGroup;

            uint32_t coreTokenCount = 0;
            ShmemRecvToken(gmX1, gmX1Scale, gmEpSendCount, coreTokenCount, startRankId, endRankId, recvRankNumPerCore,
                ubOffset, groupId);

            AscendC::PipeBarrier<PIPE_ALL>();
            AscendC::LocalTensor<int32_t> tmpLocalTensor = resource.ubBuf.template GetBufferByByte<int32_t>(
                subUbOffset);
            tmpLocalTensor.SetValue(CV_FLAG_INDEX, vToCFlag);
            tmpLocalTensor.SetValue(GROUP_ID_INDEX, groupId);
            tmpLocalTensor.SetValue(SELF_COUNT_INDEX, coreTokenCount);
            AscendC::SetFlag<AscendC::HardEvent::S_MTE3>(0);

            AscendC::GlobalTensor<int32_t> groupTokenNumStateTensor;
            groupTokenNumStateTensor.SetGlobalBuffer((__gm__ int32_t *)(statusDataSpaceGm + GROUP_TOKEN_NUM_OFFSET));
            AscendC::WaitFlag<AscendC::HardEvent::S_MTE3>(0);
            AscendC::SetAtomicAdd<int32_t>();
            AscendC::DataCopy(groupTokenNumStateTensor[groupId * GROUP_INFO_SIZE], tmpLocalTensor,
                INT32_COUNT_PER_BLOCK);
            AscendC::SetAtomicNone();
            AscendC::PipeBarrier<PIPE_ALL>();
        }
    }

    CATLASS_DEVICE
    void ShmemRecvTokenRound(GM_ADDR gmX1, GM_ADDR gmX1Scale, GM_ADDR gmEpSendCount, uint32_t &coreTokenCount,
                             int64_t ubOffset, uint32_t groupId, uint32_t roundIdx,
                             uint32_t expertRoundStart, uint32_t startTokenOffset, uint32_t endTokenOffset)
    {
        AscendC::GlobalTensor<int32_t> dstTokenFlagGMTensor;
        AscendC::LocalTensor<int32_t> tmpFlagTensor = resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset);

        coreTokenCount = endTokenOffset - startTokenOffset;
        if (coreTokenCount == 0) {
            AscendC::PipeBarrier<PIPE_ALL>();
            return;
        }

        uint32_t roundStart = roundIdx * roundRecvTokenNum;
        for (uint32_t j = startTokenOffset; j < endTokenOffset; j++) {
            uint32_t roundBufferOffset = (expertRoundStart + j) - roundStart;
            dstTokenFlagGMTensor.SetGlobalBuffer((__gm__ int32_t *)(gmTokenFlagGm +
                roundBufferOffset * TOKEN_FLAG_SLOT_BYTES));
            while (true) {
                AscendC::DataCopy(tmpFlagTensor, dstTokenFlagGMTensor, INT32_COUNT_PER_BLOCK);
                AscendC::SetFlag<AscendC::HardEvent::MTE2_S>(0);
                AscendC::WaitFlag<AscendC::HardEvent::MTE2_S>(0);
                if (tmpFlagTensor.GetValue(0) == tokenFlag) {
                    break;
                }
                SPIN_WAIT_CYCLES();
            }
        }
        AscendC::PipeBarrier<PIPE_ALL>();
    }

    CATLASS_DEVICE
    void ShmemRecvToken(GM_ADDR gmX1, GM_ADDR gmX1Scale, GM_ADDR gmEpSendCount, uint32_t &coreTokenCount,
                        uint32_t startRankId, uint32_t endRankId, uint32_t recvRankNumPerCore, int64_t ubOffset,
                        uint32_t groupId)
    {
        AscendC::GlobalTensor<int32_t> dstTokenFlagGMTensor;
        AscendC::LocalTensor<int32_t> tmpFlagTensor = resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset);
        AscendC::GlobalTensor<int32_t> sendCountsGlobalTensor;
        sendCountsGlobalTensor.SetGlobalBuffer((__gm__ int32_t *)gmEpSendCount);

        uint32_t globalExpertId = epRankId * moeExpertNumPerRank + groupId;

        for (uint32_t srcRank = startRankId; srcRank < endRankId; srcRank++) {
            uint32_t offsetIdx = globalExpertId * epRankSize + srcRank;
            uint32_t col = offsetIdx % moeExpertNum;
            __asm__ __volatile__("");
            AscendC::DataCacheCleanAndInvalid<int32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                              AscendC::DcciDst::CACHELINE_OUT>(
                sendCountsGlobalTensor[offsetIdx]);
            if (col != 0) {
                AscendC::DataCacheCleanAndInvalid<int32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                                  AscendC::DcciDst::CACHELINE_OUT>(
                    sendCountsGlobalTensor[offsetIdx - 1]);
            }
            __asm__ __volatile__("");
            int32_t prevOffset = (col == 0) ? 0 : sendCountsGlobalTensor.GetValue(offsetIdx - 1);
            int32_t count = sendCountsGlobalTensor.GetValue(offsetIdx) - prevOffset;
            if (count == 0) continue;
            coreTokenCount += count;
            for (uint32_t j = 0; j < count; j++) {
                dstTokenFlagGMTensor.SetGlobalBuffer((__gm__ int32_t *)(gmTokenFlagGm + (prevOffset + j) *
                    TOKEN_FLAG_SLOT_BYTES));
                while (true) {
                    AscendC::DataCopy(tmpFlagTensor, dstTokenFlagGMTensor, INT32_COUNT_PER_BLOCK);
                    AscendC::SetFlag<AscendC::HardEvent::MTE2_S>(0);
                    AscendC::WaitFlag<AscendC::HardEvent::MTE2_S>(0);
                    if (tmpFlagTensor.GetValue(0) == tokenFlag) {
                        break;
                    }
                    SPIN_WAIT_CYCLES();
                }
            }
        }
        AscendC::PipeBarrier<PIPE_ALL>();
    }

    template <>
    CATLASS_DEVICE void operator()<AscendC::AIC>(Params const &params)
    {
        uint32_t roundNum = params.roundNum == nullptr ? 1 : *(params.roundNum);
        if (params.roundIdx == 0) {
            AicInitParams(params);

            Arch::CrossCoreFlag gmm1SharedReady{
                static_cast<Arch::FlagID>(FDM_GMM1_SHARED_READY_FLAG_ID)};
            RunSharedAic(params);
            Arch::CrossCoreWaitFlag(gmm1SharedReady);
            roundNum = CalcRoundNum((GM_ADDR)params.gmEpSendCount);
            if (params.roundNum != nullptr) {
                *(params.roundNum) = roundNum;
            }
        } else {
            AicRestoreRoundState(params);
        }

        if (params.roundIdx >= roundNum) {
            return;
        }
        RunRoutingAicRound(params, params.roundIdx);
    }

    CATLASS_DEVICE
    void AicInitParams(Params const &params)
    {
        aicIdx = AscendC::GetBlockIdx();
        subBlockNum = AscendC::GetSubBlockNum();
        aiCoreGroupNum = AscendC::GetBlockNum();
        aicNum = aiCoreGroupNum;
        aivNum = aiCoreGroupNum * SUB_AIV_NUM;
        aicStateGlobalCoreIdx = aivNum + aicIdx;
        moeExpertNumPerRank = params.moeExpertNumPerRank;
        roundRecvTokenNum = params.roundRecvTokenNum;
        localExpertNum = moeExpertNumPerRank;
        recvCoreNum = aivNum;
        recvCoreNum = (localExpertNum > 1) ? aiCoreGroupNum : recvCoreNum;
        if constexpr (EXEC_FLAG & EXEC_FLAG_SHARED_EXPERT) {
            shareQuantCoreNum = aivNum;
        }

        metaInfoGm = params.metaInfoGm;
        epRankSize = params.epRankSize;
        epRankId = params.epRankId;
        moeExpertNum = params.moeExpertNum;
        uint64_t offset = aivNum * UB_32B_ALIGN + epRankSize * UB_32B_ALIGN +
                      moeExpertNum * sizeof(int32_t) +
                      4 * epRankSize * sizeof(uint64_t);
        statusDataSpaceGm = metaInfoGm + offset;

        UpdateCvFlagState(aicStateGlobalCoreIdx);
    }

    CATLASS_DEVICE
    void AicRestoreRoundState(Params const &params)
    {
        aicIdx = AscendC::GetBlockIdx();
        subBlockNum = AscendC::GetSubBlockNum();
        aiCoreGroupNum = AscendC::GetBlockNum();
        aicNum = aiCoreGroupNum;
        aivNum = aiCoreGroupNum * SUB_AIV_NUM;
        aicStateGlobalCoreIdx = aivNum + aicIdx;
        moeExpertNumPerRank = params.moeExpertNumPerRank;
        roundRecvTokenNum = params.roundRecvTokenNum;
        localExpertNum = moeExpertNumPerRank;
        recvCoreNum = aivNum;
        recvCoreNum = (localExpertNum > 1) ? aiCoreGroupNum : recvCoreNum;
        if constexpr (EXEC_FLAG & EXEC_FLAG_SHARED_EXPERT) {
            shareQuantCoreNum = aivNum;
        }

        metaInfoGm = params.metaInfoGm;
        epRankSize = params.epRankSize;
        epRankId = params.epRankId;
        moeExpertNum = params.moeExpertNum;
        uint64_t offset = aivNum * UB_32B_ALIGN + epRankSize * UB_32B_ALIGN +
                      moeExpertNum * sizeof(int32_t) +
                      4 * epRankSize * sizeof(uint64_t);
        statusDataSpaceGm = metaInfoGm + offset;

        if (IsRoutingRound(params)) {
            UpdateCvFlagState(aicStateGlobalCoreIdx);
        }
    }

    CATLASS_DEVICE
    void RunSharedAic(Params const &params)
    {
        if constexpr (!(EXEC_FLAG & EXEC_FLAG_SHARED_EXPERT)) {
            return;
        }
        BlockScheduler blockScheduler;
        BlockMmad blockMmad(resource);
        AscendC::GlobalTensor<ElementA> gmA;
        AscendC::GlobalTensor<ElementB> gmB;
        AscendC::GlobalTensor<ElementC> gmC;
        gmA.SetGlobalBuffer((__gm__ ElementA*)params.gmShareX1);
        gmB.SetGlobalBuffer((__gm__ ElementB*)params.ptrShareB);
        gmB.SetL2CacheHint(AscendC::CacheMode::CACHE_MODE_DISABLE);
        // W4A8: 使用独立的C矩阵workspace，避免与swiglu输出同时使用导致数据覆盖
        gmC.SetGlobalBuffer(reinterpret_cast<__gm__ ElementC *>(
            (EXEC_FLAG & EXEC_FLAG_W4A8) ? params.ptrCVSwap : params.ptrWorkspace));

        uint32_t startCoreIdx = 0;
        uint32_t target = 1;

        // wait AIV quantize needed tokens
        AscendC::GlobalTensor<int32_t> shareQuantTokenStateTensor;
        uint32_t waitFlagCount = params.bs < shareQuantCoreNum ? params.bs : shareQuantCoreNum;
        shareQuantTokenStateTensor.SetGlobalBuffer((__gm__ int32_t*)(
            statusDataSpaceGm + SHARE_QUANT_SOFT_SYNC_OFFSET));
        uint32_t expected = waitFlagCount * vToCFlag;
        WaitGroupTokenNumReady(shareQuantTokenStateTensor, expected);

        // W4A8: shared expert activation has 2x int4 rows (high/low 4-bit) in GM.
        uint32_t inGroupM = (EXEC_FLAG & EXEC_FLAG_W4A8) ? params.bs * CONSTANT_TWO : params.bs;
        aicSetFunc1 = {statusDataSpaceGm + SOFT_SYNC_OFFSET,
                       static_cast<uint8_t>(AscendC::GetBlockIdx())};

        auto layoutC = layout::RowMajor{inGroupM, params.shareN};
        GemmCoord inGroupProblemShape{inGroupM, params.shareN, params.problemShape.k()};
        LayoutA layoutA = params.layoutA.GetTileLayout(inGroupProblemShape.GetCoordMK());
        LayoutB layoutB = params.layoutShareB;
        blockScheduler.Update(inGroupProblemShape, MakeCoord(L1TileShape::M, L1TileShape::N));
        uint32_t coreLoops = blockScheduler.GetCoreLoops();
        // Determine the starting loopIdx of the current core under the current groupIdx
        uint32_t startLoopIdx = ((aicIdx < startCoreIdx) ? (aicIdx + aicNum) : aicIdx) - startCoreIdx;
        // Loop through the matmul of each groupIdx
        Callback callbackBeforeFixpipe{};
        Callback callbackAfterFixpipe = MakeCallback(&aicSetFunc1);
        for (uint32_t loopIdx = startLoopIdx; loopIdx < coreLoops; loopIdx += aicNum) {
            // Compute block location
            GemmCoord blockCoord = blockScheduler.GetBlockCoord(loopIdx);
            GemmCoord actualBlockShape = blockScheduler.GetActualBlockShape(blockCoord);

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

        if constexpr (BlockMmad::DispatchPolicy::ASYNC) {
            blockMmad.SynchronizeBlock();
        }
        AscendC::SyncAll<false>();
    }

    CATLASS_DEVICE
    void RunRoutingAicRound(Params const &params, uint32_t roundIdx)
    {
        BlockScheduler blockScheduler;
        BlockMmad blockMmad(resource);

        AscendC::GlobalTensor<ElementA> gmA;
        gmA.SetGlobalBuffer(params.ptrA);
        AscendC::GlobalTensor<ElementB> gmB;
        AscendC::ListTensorDesc gmBlistTensorDesc(reinterpret_cast<__gm__ void *>(params.ptrB));
        if constexpr (!(EXEC_FLAG & EXEC_FLAG_TENSOR_LIST)) {
            gmB.SetGlobalBuffer(reinterpret_cast<__gm__ ElementB *>(gmBlistTensorDesc.GetDataPtr<int32_t>(0)));
        }

        AscendC::GlobalTensor<ElementC> gmC;
        // W4A8: 使用独立的C矩阵workspace，避免与swiglu输出同时使用导致数据覆盖
        gmC.SetGlobalBuffer(reinterpret_cast<__gm__ ElementC *>(
            (EXEC_FLAG & EXEC_FLAG_W4A8) ? params.ptrCVSwap : params.ptrWorkspace));

        uint32_t startCoreIdx = 0;
        uint32_t target = 1;
        AscendC::GlobalTensor<int32_t> groupTokenNumStateTensor;
        aicSetFunc1 = {statusDataSpaceGm + SOFT_SYNC_OFFSET,
                       static_cast<uint8_t>(AscendC::GetBlockIdx())};  // AIV wait for flags in latter part

        int64_t gmGroupOffsetB = 0;
        for (uint32_t groupIdx = 0; groupIdx < localExpertNum; ++groupIdx) {
            if constexpr (EXEC_FLAG & EXEC_FLAG_TENSOR_LIST) {
                gmB.SetGlobalBuffer(reinterpret_cast<__gm__ ElementB *>(
                        gmBlistTensorDesc.GetDataPtr<int32_t>(groupIdx)));
            }

            uint32_t groupRoundStart = 0;
            uint32_t groupRoundEnd = 0;
            GetRoundExpertRange((GM_ADDR)params.gmEpSendCount, groupIdx, roundIdx,
                groupRoundStart, groupRoundEnd);
            uint32_t currentM = groupRoundEnd - groupRoundStart;
            if (currentM == 0) {
                if constexpr (!(EXEC_FLAG & EXEC_FLAG_TENSOR_LIST)) {
                    gmGroupOffsetB += params.problemShape.k() * params.problemShape.n();
                }
                continue;
            }

            groupTokenNumStateTensor.SetGlobalBuffer((__gm__ int32_t *)(statusDataSpaceGm +
                GROUP_TOKEN_NUM_OFFSET) + groupIdx * GROUP_INFO_SIZE);
            // wait AIV recv needed tokens
            uint32_t routingRecvCoreNum =
                localExpertNum > 1 ? DISPATCH_RECV_CORE_NUM : aivNum;
            uint32_t expected = routingRecvCoreNum * vToCFlag;
            WaitGroupTokenNumReady(groupTokenNumStateTensor, expected);

            // W4A8: each input token row is split into high/low 4-bit rows in GM, so M is doubled.
            uint32_t inGroupM = (EXEC_FLAG & EXEC_FLAG_W4A8) ? currentM * CONSTANT_TWO : currentM;
            GemmCoord inGroupProblemShape{inGroupM, params.problemShape.n(), params.problemShape.k()};
            LayoutA layoutA = params.layoutA.GetTileLayout(inGroupProblemShape.GetCoordMK());
            LayoutB layoutB = params.layoutB;
            LayoutC layoutC = {inGroupM, params.problemShape.n()};
            blockScheduler.Update(inGroupProblemShape, MakeCoord(L1TileShape::M, L1TileShape::N));
            uint32_t coreLoops = blockScheduler.GetCoreLoops();
            // Determine the starting loopIdx of the current core under the current groupIdx
            uint32_t startLoopIdx = ((aicIdx < startCoreIdx) ? (aicIdx + aicNum) : aicIdx) - startCoreIdx;
            // Loop through the matmul of each groupIdx
            Callback callbackBeforeFixpipe{};
            Callback callbackAfterFixpipe = MakeCallback(&aicSetFunc1);
            for (uint32_t loopIdx = startLoopIdx; loopIdx < coreLoops; loopIdx += aicNum) {
                // Compute block location
                GemmCoord blockCoord = blockScheduler.GetBlockCoord(loopIdx);
                GemmCoord actualBlockShape = blockScheduler.GetActualBlockShape(blockCoord);

                // Compute initial location in logical coordinates
                MatrixCoord offsetA{blockCoord.m() * L1TileShape::M, blockCoord.k() * L1TileShape::K};
                MatrixCoord offsetB{blockCoord.k() * L1TileShape::K, blockCoord.n() * L1TileShape::N};
                MatrixCoord offsetC{blockCoord.m() * L1TileShape::M, blockCoord.n() * L1TileShape::N};
                int64_t gmOffsetA = layoutA.GetOffset(offsetA);
                int64_t gmOffsetB = layoutB.GetOffset(offsetB);
                int64_t gmOffsetC = layoutC.GetOffset(offsetC);
                uint32_t roundBufferStart = groupRoundStart - roundIdx * roundRecvTokenNum;
                // W4A8: each round-buffer token occupies 2 int4 rows (high/low 4-bit) in GM.
                int64_t gmGroupOffsetA = (EXEC_FLAG & EXEC_FLAG_W4A8)
                    ? static_cast<int64_t>(roundBufferStart) * CONSTANT_TWO * params.problemShape.k()
                    : static_cast<int64_t>(roundBufferStart) * params.problemShape.k();
                int64_t gmGroupOffsetC = (EXEC_FLAG & EXEC_FLAG_W4A8)
                    ? static_cast<int64_t>(roundBufferStart) * CONSTANT_TWO * params.problemShape.n()
                    : static_cast<int64_t>(roundBufferStart) * params.problemShape.n();
                gmGroupOffsetC += (EXEC_FLAG & EXEC_FLAG_W4A8)
                    ? static_cast<int64_t>(params.bs) * CONSTANT_TWO * params.shareN
                    : static_cast<int64_t>(params.bs) * params.shareN;

                int64_t blockCOffset = gmGroupOffsetC + gmOffsetC;

                // Compute block-scoped matrix multiply-add
                if constexpr (BlockMmad::DispatchPolicy::ASYNC) {
                    blockMmad(gmA[gmGroupOffsetA + gmOffsetA], layoutA, gmB[gmGroupOffsetB + gmOffsetB],
                        layoutB, gmC[blockCOffset], layoutC, actualBlockShape, callbackBeforeFixpipe,
                        callbackAfterFixpipe);
                } else {
                    callbackBeforeFixpipe();
                    blockMmad(gmA[gmGroupOffsetA + gmOffsetA], layoutA, gmB[gmGroupOffsetB + gmOffsetB],
                        layoutB, gmC[blockCOffset], layoutC, actualBlockShape);
                    callbackAfterFixpipe();
                }
            }

            startCoreIdx = (startCoreIdx + coreLoops) % aicNum;
            if constexpr (!(EXEC_FLAG & EXEC_FLAG_TENSOR_LIST)) {
                gmGroupOffsetB += params.problemShape.k() * params.problemShape.n();
            }
        }

        if constexpr (BlockMmad::DispatchPolicy::ASYNC) {
            blockMmad.SynchronizeBlock();
        }
        AscendC::SyncAll<false>();
    }

    CATLASS_DEVICE
    void TokenActiveMaskCal(GM_ADDR gmXActiveMask, int64_t ubOffset)
    {
        // half Sum is exact for 0/1 masks only through MASK_SUM_CHUNK (2048). Larger
        // batches chunk and accumulate in int. Keep the 4-arg Sum + sharedTmp used
        // elsewhere in this kernel: 3-arg Sum(dst, src[offset]) on resource.ubBuf hit
        // UB OOB on device. Always rebuild each chunk via GetBufferByByte.
        if (axisBS == 0) {
            activeMaskBsCnt = 0;
            return;
        }

        int64_t subUbOffset = ubOffset;
        AscendC::LocalTensor<bool> maskInputTensor = (resource.ubBuf.template
                                                            GetBufferByByte<bool>(subUbOffset));
        AscendC::LocalTensor<int8_t> maskInputInt8Tensor = maskInputTensor.template ReinterpretCast<int8_t>();
        subUbOffset += CEIL_UP(axisBS * sizeof(bool));
        const int64_t halfBaseOffset = subUbOffset;
        const uint32_t halfElemAlloc = CEIL_UP(axisBS * sizeof(half)) / sizeof(half);
        AscendC::LocalTensor<half> maskHalfTensor = (resource.ubBuf.template
                                                            GetBufferByByte<half>(halfBaseOffset));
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
        // Zero the allocated half span so Sum's aligned tail past axisBS stays 0.
        AscendC::Duplicate(maskHalfTensor, static_cast<half>(0.0), halfElemAlloc);
        AscendC::PipeBarrier<PIPE_V>();
        AscendC::Cast(maskHalfTensor, maskInputInt8Tensor, AscendC::RoundMode::CAST_NONE, axisBS);
        AscendC::PipeBarrier<PIPE_V>();

        uint32_t cnt = 0;
        for (uint32_t maskOffset = 0; maskOffset < axisBS; maskOffset += MASK_SUM_CHUNK) {
            uint32_t maskCount = (axisBS - maskOffset < MASK_SUM_CHUNK) ?
                (axisBS - maskOffset) : MASK_SUM_CHUNK;
            // Align to a 32B half-block and never past the allocated half span (e.g. bs=2049
            // used to request 32 elems from offset 2048 while only 16 pad slots existed).
            uint32_t maskCountAligned = ((maskCount + HALF_PER_BLOCK - 1) / HALF_PER_BLOCK) * HALF_PER_BLOCK;
            uint32_t remainElems = halfElemAlloc - maskOffset;
            if (maskCountAligned > remainElems) {
                maskCountAligned = remainElems;
            }
            AscendC::LocalTensor<half> chunkSrc = resource.ubBuf.template GetBufferByByte<half>(
                halfBaseOffset + static_cast<int64_t>(maskOffset) * sizeof(half));
            AscendC::SumParams params{1, maskCountAligned, maskCount};
            AscendC::Sum(sumOutTensor, chunkSrc, sharedTmpBuffer, params);
            AscendC::SetFlag<AscendC::HardEvent::V_S>(0);
            AscendC::WaitFlag<AscendC::HardEvent::V_S>(0);
            cnt += static_cast<uint32_t>(static_cast<int32_t>(sumOutTensor.GetValue(0)));
            AscendC::SetFlag<AscendC::HardEvent::S_V>(0);
            AscendC::WaitFlag<AscendC::HardEvent::S_V>(0);
        }
        activeMaskBsCnt = (cnt > axisBS) ? axisBS : cnt;
    }

    CATLASS_DEVICE
    void CalExpandxIdx(int32_t dstExpertId, uint32_t tokenIndex, int32_t &curExpertCnt, int64_t ubOffset)
    {
        // calculate index in remote
        AscendC::LocalTensor<int32_t> dstExpIdTensor_ = (resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset));
        AscendC::LocalTensor<int32_t> subExpIdTensor_ = (resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset));
        AscendC::LocalTensor<float> workLocalTensor_ = (resource.ubBuf.template GetBufferByByte<float>(ubOffset));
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
    void CalExpandxIdxInRound(int32_t dstExpertId, uint32_t tokenIndex, int32_t &curExpertCnt, int64_t ubOffset)
    {
        curExpertCnt = 0;
        if (tokenIndex == 0) {
            return;
        }
        // Three of the four int32 workspaces are advanced with CEIL_UP. Reserve the worst-case
        // 31-byte pad on each so the last workspace cannot run past UB_MAX_SIZE.
        constexpr uint32_t kWorkspaceAlignSlack = (UB_PART_SIZE - 1) * (UB_ALIGN - 1);
        int64_t remainBytes = static_cast<int64_t>(UB_MAX_SIZE) - ubOffset;
        uint32_t roundSize = 0;
        if (remainBytes > static_cast<int64_t>(kWorkspaceAlignSlack)) {
            roundSize = static_cast<uint32_t>(
                (remainBytes - static_cast<int64_t>(kWorkspaceAlignSlack)) / (sizeof(int32_t) * UB_PART_SIZE));
        }
        if (roundSize == 0) {
            return;
        }
        // tokenIndex is the exclusive end of the prefix in flattened expert-ID units.
        if (roundSize > tokenIndex) {
            roundSize = tokenIndex;
        }

        int64_t subUbOffset = ubOffset;
        AscendC::LocalTensor<int32_t> roundExpertIds =
            (resource.ubBuf.template GetBufferByByte<int32_t>(subUbOffset));
        subUbOffset += CEIL_UP(roundSize * sizeof(int32_t));

        AscendC::LocalTensor<int32_t> dstExpIdTensor_ =
            (resource.ubBuf.template GetBufferByByte<int32_t>(subUbOffset));
        subUbOffset += CEIL_UP(roundSize * sizeof(int32_t));
        AscendC::LocalTensor<int32_t> subExpIdTensor_ =
            (resource.ubBuf.template GetBufferByByte<int32_t>(subUbOffset));
        subUbOffset += CEIL_UP(roundSize * sizeof(int32_t));
        AscendC::LocalTensor<float> workLocalTensor_ =
            (resource.ubBuf.template GetBufferByByte<float>(subUbOffset));

        AscendC::SetFlag<AscendC::HardEvent::V_MTE2>(EVENT_ID2);
        AscendC::SetFlag<AscendC::HardEvent::S_V>(EVENT_ID2);
        for (uint32_t roundStart = 0; roundStart < tokenIndex; roundStart += roundSize) {
            const uint32_t remaining = tokenIndex - roundStart;
            const uint32_t calcSize = remaining < roundSize ? remaining : roundSize;
            AscendC::DataCopyExtParams roundCopyParams = {
                1U, static_cast<uint32_t>(calcSize * sizeof(int32_t)), 0U, 0U, 0U};
            AscendC::DataCopyPadExtParams<int32_t> roundPadParams{false, 0U, 0U, 0U};
            AscendC::WaitFlag<AscendC::HardEvent::V_MTE2>(EVENT_ID2);
            AscendC::DataCopyPad(roundExpertIds, expertIdsGMTensor_[roundStart], roundCopyParams, roundPadParams);
            AscendC::SetFlag<AscendC::HardEvent::MTE2_V>(EVENT_ID2);
            AscendC::WaitFlag<AscendC::HardEvent::MTE2_V>(EVENT_ID2);

            AscendC::WaitFlag<AscendC::HardEvent::S_V>(EVENT_ID2);
            AscendC::Duplicate<int32_t>(dstExpIdTensor_, dstExpertId, calcSize);
            AscendC::PipeBarrier<PIPE_V>();
            AscendC::Sub(subExpIdTensor_, roundExpertIds, dstExpIdTensor_, calcSize);
            AscendC::PipeBarrier<PIPE_V>();
            AscendC::LocalTensor<float> tmpFp32 = subExpIdTensor_.ReinterpretCast<float>();
            AscendC::LocalTensor<float> tmpoutFp32 = dstExpIdTensor_.ReinterpretCast<float>();
            AscendC::Abs(tmpoutFp32, tmpFp32, calcSize);
            AscendC::PipeBarrier<PIPE_V>();
            AscendC::Mins(subExpIdTensor_, dstExpIdTensor_, 1, calcSize);
            AscendC::PipeBarrier<PIPE_V>();
            AscendC::ReduceSum<float>(tmpoutFp32, tmpFp32, workLocalTensor_, calcSize);
            AscendC::SetFlag<AscendC::HardEvent::V_S>(EVENT_ID2);
            AscendC::WaitFlag<AscendC::HardEvent::V_S>(EVENT_ID2);
            int32_t roundMatchCnt = dstExpIdTensor_(0);
            AscendC::SetFlag<AscendC::HardEvent::S_V>(EVENT_ID2);
            AscendC::SetFlag<AscendC::HardEvent::V_MTE2>(EVENT_ID2);

            curExpertCnt += (calcSize - roundMatchCnt);
        }
        AscendC::PipeBarrier<PIPE_ALL>();
        AscendC::WaitFlag<AscendC::HardEvent::S_V>(EVENT_ID2);
        AscendC::WaitFlag<AscendC::HardEvent::V_MTE2>(EVENT_ID2);
    }

    CATLASS_DEVICE
    void LoadQuantTile(AscendC::LocalTensor<float> tmp, AscendC::LocalTensor<XType> x,
        AscendC::LocalTensor<float> &smooth, uint32_t offset, uint32_t count)
    {
        AscendC::Cast(tmp, x[offset], AscendC::RoundMode::CAST_NONE, count);
        AscendC::PipeBarrier<PIPE_V>();
        if constexpr (EXEC_FLAG & EXEC_FLAG_SMOOTH_QUANT) {
            AscendC::Mul(tmp, tmp, smooth[offset], count);
            AscendC::PipeBarrier<PIPE_V>();
        }
    }

    CATLASS_DEVICE
    float QuantTileMax(AscendC::LocalTensor<float> tmp, AscendC::LocalTensor<float> abs,
        AscendC::LocalTensor<float> result, uint32_t count)
    {
        AscendC::Abs(abs, tmp, count);
        AscendC::PipeBarrier<PIPE_V>();
        AscendC::ReduceMax(result, abs, abs, count, false);
        AscendC::SetFlag<AscendC::HardEvent::V_S>(0);
        AscendC::WaitFlag<AscendC::HardEvent::V_S>(0);
        return result.GetValue(0);
    }

    CATLASS_DEVICE
    void StoreQuantTile(AscendC::LocalTensor<float> xFp32TmpTensor, AscendC::LocalTensor<int8_t> dst,
        float dynamicQuantScale, uint32_t count)
    {
        AscendC::LocalTensor<int32_t> ytmpInt32Tensor = xFp32TmpTensor.template ReinterpretCast<int32_t>();
        AscendC::LocalTensor<half> yHalfTensor = xFp32TmpTensor.template ReinterpretCast<half>();
        AscendC::Muls(xFp32TmpTensor, xFp32TmpTensor, dynamicQuantScale, count);
        AscendC::PipeBarrier<PIPE_V>();
        AscendC::Cast(ytmpInt32Tensor, xFp32TmpTensor, AscendC::RoundMode::CAST_RINT, count);
        AscendC::PipeBarrier<PIPE_V>();
        AscendC::Cast(yHalfTensor, ytmpInt32Tensor, AscendC::RoundMode::CAST_ROUND, count);
        AscendC::PipeBarrier<PIPE_V>();
        AscendC::Cast(dst, yHalfTensor, AscendC::RoundMode::CAST_TRUNC, count);
    }

    CATLASS_DEVICE
    float WriteQuantScale(AscendC::LocalTensor<int8_t> yInt8Tensor, float rowMax)
    {
        float dynamicQuantScale = float(127.0) / rowMax;
        auto yFp32Tensor = yInt8Tensor.template ReinterpretCast<float>();
        auto yInt32Tensor = yInt8Tensor.template ReinterpretCast<int32_t>();
        yFp32Tensor.SetValue(tokenLength / sizeof(float), float(1.0) / dynamicQuantScale);
        yInt32Tensor.SetValue(tokenLength / sizeof(int32_t) + 1, tokenFlag);
        AscendC::SetFlag<AscendC::HardEvent::S_V>(0);
        AscendC::SetFlag<AscendC::HardEvent::S_MTE3>(0);
        AscendC::WaitFlag<AscendC::HardEvent::S_V>(0);
        return dynamicQuantScale;
    }

    template<bool Routed>
    CATLASS_DEVICE
    void QuantToken(AscendC::LocalTensor<XType> &x, AscendC::LocalTensor<float> &smooth,
        AscendC::LocalTensor<int8_t> &yInt8Tensor, int64_t ubOffset, uint32_t tile)
    {
        auto tmp = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
        ubOffset += CEIL_UP(tile * sizeof(float));
        if (!Routed || tile == tokenLength) {
            LoadQuantTile(tmp, x, smooth, 0, tokenLength);
            AscendC::LocalTensor<float> abs;
            if constexpr (Routed && (EXEC_FLAG & EXEC_FLAG_SMOOTH_QUANT)) {
                // LoadQuantTile fences Mul; the next DMA into this slot waits on V_MTE2.
                abs = smooth;
            } else {
                abs = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
                ubOffset += CEIL_UP(tokenLength * sizeof(float));
            }
            auto result = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
            const float scale = WriteQuantScale(yInt8Tensor, QuantTileMax(tmp, abs, result, tokenLength));
            StoreQuantTile(tmp, yInt8Tensor, scale, tokenLength);
            return;
        }
        auto abs = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
        ubOffset += CEIL_UP(tile * sizeof(float));
        auto result = resource.ubBuf.template GetBufferByByte<float>(ubOffset);
        // Reduce the suffix first so the full first tile stays in tmp for the output pass.
        float suffixMax = 0.0f;
        for (uint32_t offset = tile; offset < tokenLength; offset += tile) {
            const uint32_t count = tokenLength - offset < tile ? tokenLength - offset : tile;
            LoadQuantTile(tmp, x, smooth, offset, count);
            float tileMax = QuantTileMax(tmp, abs, result, count);
            suffixMax = tileMax > suffixMax ? tileMax : suffixMax;
            AscendC::SetFlag<AscendC::HardEvent::S_V>(0);
            AscendC::WaitFlag<AscendC::HardEvent::S_V>(0);
        }
        LoadQuantTile(tmp, x, smooth, 0, tile);
        float rowMax = QuantTileMax(tmp, abs, result, tile);
        rowMax = suffixMax > rowMax ? suffixMax : rowMax;
        const float dynamicQuantScale = WriteQuantScale(yInt8Tensor, rowMax);
        StoreQuantTile(tmp, yInt8Tensor, dynamicQuantScale, tile);
        for (uint32_t offset = tile; offset < tokenLength; offset += tile) {
            const uint32_t count = tokenLength - offset < tile ? tokenLength - offset : tile;
            AscendC::PipeBarrier<PIPE_V>();
            LoadQuantTile(tmp, x, smooth, offset, count);
            StoreQuantTile(tmp, yInt8Tensor[offset], dynamicQuantScale, count);
        }
    }

    CATLASS_DEVICE void
    SendCoreLayoutFunc(GM_ADDR gmExpertIds, GM_ADDR gmXActiveMask, GM_ADDR gmEpSendCount, GM_ADDR gmAllExpertTokenNums)
    {
        ubOffset = 0;
        if constexpr (EXEC_FLAG & EXEC_FLAG_X_ACTIVE_MASK) {
            TokenActiveMaskCal(gmXActiveMask, ubOffset);
        }
        expertIdsCnt = activeMaskBsCnt * axisK;

        expertIdsGMTensor_.SetGlobalBuffer((__gm__ int32_t *)gmExpertIds);

        useFullExpertIdsCopy_ = (activeMaskBsCnt <= COPY_FULL_EXPERT_IDS_BS);

        // Phase 1: all cores do layout, token distributed across all send cores
        uint32_t layoutTokenNum = expertIdsCnt / sendCoreNum;
        uint32_t layoutRemainder = expertIdsCnt % sendCoreNum;
        startTokenId_ = layoutTokenNum * sendCoreIdx;
        if (sendCoreIdx < layoutRemainder) {
            layoutTokenNum += 1;
            startTokenId_ += sendCoreIdx;
        } else {
            startTokenId_ += layoutRemainder;
        }
        endTokenId_ = startTokenId_ + layoutTokenNum;
        localTokenNum_ = endTokenId_ - startTokenId_;

        // reserve UB for 36 cores size (used later in SendCoreDataFunc)
        uint32_t sendDataCoreNum = sendCoreNum / 2;
        uint32_t sendTokenNum = expertIdsCnt / sendDataCoreNum;
        uint32_t sendRemainder = expertIdsCnt % sendDataCoreNum;
        uint32_t reserveTokenNum = sendTokenNum + (sendRemainder > 0 ? 1 : 0);
        uint32_t expertIdsSize = useFullExpertIdsCopy_ ? expertIdsCnt : reserveTokenNum;
        expertIdsTensor_ = (resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset));
        ubOffset += CEIL_UP(expertIdsSize * sizeof(int32_t));

        // copy expertIds for layout phase
        uint32_t layoutCopySize = useFullExpertIdsCopy_ ? expertIdsCnt : localTokenNum_;
        uint32_t layoutCopyStart = useFullExpertIdsCopy_ ? 0 : startTokenId_;
        AscendC::DataCopyExtParams layoutCopyParams = {
            1U,
            static_cast<uint32_t>(layoutCopySize * sizeof(uint32_t)),
            0U, 0U, 0U
        };
        AscendC::DataCopyPadExtParams<int32_t> copyPadParams{false, 0U, 0U, 0U};
        AscendC::DataCopyPad(expertIdsTensor_, expertIdsGMTensor_[layoutCopyStart], layoutCopyParams, copyPadParams);
        AscendC::SetFlag<AscendC::HardEvent::MTE2_V>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE2_V>(0);

        ShmemLocalLayout();
        AscendC::SyncAll<true>();
        ShmemSetLayoutStatus();
        ShmemSendCountNotify(gmAllExpertTokenNums);
        AscendC::SyncAll<true>();
        ShmemWaitNotify(gmEpSendCount, gmAllExpertTokenNums);
        AscendC::SyncAll<true>();
    }

    CATLASS_DEVICE void
    SendCoreDataFunc(GM_ADDR gmX, GM_ADDR gmExpandIdx, GM_ADDR gmMoeSmoothScales, GM_ADDR gmEpSendCount,
                     GM_ADDR gmX1, GM_ADDR gmX1Scale,
                     uint32_t roundIdx = 0xFFFFFFFFU)
    {
        ubOffset = 0;
        // Phase 2: 36 cores do ShmemSendToMoeExprt
        // recalculate startTokenId_/endTokenId_ for 36 distribution
        uint32_t sendDataIdx = sendCoreIdx;
        uint32_t newTokenNum = expertIdsCnt / sendCoreNum;
        uint32_t newRemainder = expertIdsCnt % sendCoreNum;
        startTokenId_ = newTokenNum * sendDataIdx;
        if (sendDataIdx < newRemainder) {
            newTokenNum += 1;
            startTokenId_ += sendDataIdx;
        } else {
            startTokenId_ += newRemainder;
        }
        endTokenId_ = startTokenId_ + newTokenNum;
        localTokenNum_ = endTokenId_ - startTokenId_;

        uint32_t sendCopySize = useFullExpertIdsCopy_ ? expertIdsCnt : localTokenNum_;
        uint32_t sendCopyStart = useFullExpertIdsCopy_ ? 0 : startTokenId_;
        expertIdsTensor_ = resource.ubBuf.template GetBufferByByte<int32_t>(ubOffset);
        ubOffset += CEIL_UP(sendCopySize * sizeof(int32_t));
        AscendC::DataCopyExtParams sendCopyParams = {
            1U,
            static_cast<uint32_t>(sendCopySize * sizeof(uint32_t)),
            0U, 0U, 0U
        };
        AscendC::DataCopyPadExtParams<int32_t> copyPadParams{false, 0U, 0U, 0U};
        AscendC::DataCopyPad(expertIdsTensor_, expertIdsGMTensor_[sendCopyStart], sendCopyParams, copyPadParams);
        AscendC::SetFlag<AscendC::HardEvent::MTE2_V>(0);
        AscendC::WaitFlag<AscendC::HardEvent::MTE2_V>(0);

        AscendC::SetDeqScale((half)1.000000e+00f);
        ShmemSendToMoeExprt(gmX, gmExpandIdx, gmMoeSmoothScales, gmEpSendCount,
            gmX1, gmX1Scale, gmTokenFlagGm, roundIdx);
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
        AscendC::GlobalTensor<XType> srcXGMTensor; // token输入
        srcXGMTensor.SetGlobalBuffer((__gm__ XType*)gmX);
        AscendC::GlobalTensor<int8_t> dstXInt8GMTensor; // token输出
        dstXInt8GMTensor.SetGlobalBuffer((__gm__ int8_t*)gmShareX1Token);
        AscendC::GlobalTensor<float> dstXScaleGMTensor; // token scale输出
        dstXScaleGMTensor.SetGlobalBuffer((__gm__ float*)gmShareX1Scale);
        AscendC::GlobalTensor<float> shareSmoothScaleGMTensor;
        shareSmoothScaleGMTensor.SetGlobalBuffer((__gm__ float*)gmShareSmoothScales);

        AscendC::LocalTensor<XType> xInTensor[BUFFER_NUM];
        AscendC::LocalTensor<int8_t> yInt8Tensor[BUFFER_NUM];
        AscendC::LocalTensor<float> yFp32Tensor[BUFFER_NUM];
        xInTensor[0] = resource.ubBuf.template GetBufferByByte<XType>(subUbOffset);
        subUbOffset += CEIL_UP(tokenLength * sizeof(XType));
        xInTensor[1] = resource.ubBuf.template GetBufferByByte<XType>(subUbOffset);
        subUbOffset += CEIL_UP(tokenLength * sizeof(XType));
        yInt8Tensor[0] = resource.ubBuf.template GetBufferByByte<int8_t>(subUbOffset);
        yFp32Tensor[0] = yInt8Tensor[0].template ReinterpretCast<float>();
        subUbOffset += CEIL_UP(axisHCommu * sizeof(int8_t));
        yInt8Tensor[1] = resource.ubBuf.template GetBufferByByte<int8_t>(subUbOffset);
        yFp32Tensor[1] = yInt8Tensor[1].template ReinterpretCast<float>();
        subUbOffset += CEIL_UP(axisHCommu * sizeof(int8_t));

        AscendC::LocalTensor<AscendC::int4b_t> xHighI4Tensor;
        AscendC::LocalTensor<AscendC::int4b_t> xLowI4Tensor;
        AscendC::LocalTensor<half> xLowHalfTensor;
        AscendC::LocalTensor<int16_t> xLowI16Tensor;
        AscendC::LocalTensor<half> packHalfScratch;

        // Smooth stays live through QuantToken. Int4 is reserved below the scratch too.
        AscendC::LocalTensor shareSmoothScaleTensor = resource.ubBuf.template GetBufferByByte<float>(subUbOffset);
        if constexpr(EXEC_FLAG & EXEC_FLAG_SMOOTH_QUANT) {
            subUbOffset += CEIL_UP(tokenLength * sizeof(float));
            AscendC::DataCopy(shareSmoothScaleTensor, shareSmoothScaleGMTensor, tokenLength);
            AscendC::SetFlag<AscendC::HardEvent::MTE2_V>(EVENT_ID2);
            AscendC::WaitFlag<AscendC::HardEvent::MTE2_V>(EVENT_ID2);
        }
        if constexpr(EXEC_FLAG & EXEC_FLAG_W4A8) {
            xHighI4Tensor = resource.ubBuf.template GetBufferByByte<AscendC::int4b_t>(subUbOffset);
            subUbOffset += CEIL_UP(tokenLength / CONSTANT_TWO);
            xLowI4Tensor = resource.ubBuf.template GetBufferByByte<AscendC::int4b_t>(subUbOffset);
            subUbOffset += CEIL_UP(tokenLength / CONSTANT_TWO);
            BindW4A8PackScratch(subUbOffset, xLowHalfTensor, xLowI16Tensor, packHalfScratch);
        }
        // 输入输出开double buffer
        AscendC::SetFlag<AscendC::HardEvent::MTE3_MTE2>(0); // MTE2等MTE3
        AscendC::SetFlag<AscendC::HardEvent::MTE3_MTE2>(1); // MTE2等MTE3
        AscendC::SetFlag<AscendC::HardEvent::V_MTE2>(0);
        AscendC::SetFlag<AscendC::HardEvent::V_MTE2>(1);
        if constexpr(EXEC_FLAG & EXEC_FLAG_W4A8) {
            AscendC::SetFlag<AscendC::HardEvent::MTE3_V>(0);
            AscendC::SetFlag<AscendC::HardEvent::MTE3_V>(1);
        }
        AscendC::DataCopyExtParams dataCopyParamsFloat = {1U, sizeof(float), 0U, 0U, 0U};
        for (uint32_t tokenIndex = startTokenId; tokenIndex < endTokenId; ++tokenIndex) {
            uint32_t index = (tokenIndex & 1) ? 0 : 1;
            int32_t eventId = (tokenIndex & 1) ? 0 : 1;
            AscendC::WaitFlag<AscendC::HardEvent::V_MTE2>(eventId);
            AscendC::WaitFlag<AscendC::HardEvent::MTE3_MTE2>(eventId);
            AscendC::DataCopy(xInTensor[index], srcXGMTensor[tokenIndex * tokenLength], tokenLength);
            AscendC::SetFlag<AscendC::HardEvent::MTE2_V>(eventId);
            AscendC::WaitFlag<AscendC::HardEvent::MTE2_V>(eventId);
            QuantToken<false>(xInTensor[index], shareSmoothScaleTensor, yInt8Tensor[index], subUbOffset, tokenLength);
            AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(eventId);
            AscendC::WaitFlag<AscendC::HardEvent::S_MTE3>(0);
            AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(eventId);

            if constexpr(EXEC_FLAG & EXEC_FLAG_W4A8) {
                // W4A8: int8 -> int4 conversion with packing
                // W4A8: each token row is split into high/low 4-bit rows in GM
                // W4A8: int4 row size is half of int8 row size
                uint32_t w4a8RowSize = tokenLength / CONSTANT_TWO;
                AscendC::GlobalTensor<int8_t> dstXInt8GMHighTensor;
                AscendC::GlobalTensor<int8_t> dstXInt8GMLowTensor;
                dstXInt8GMHighTensor.SetGlobalBuffer((__gm__ int8_t*)gmShareX1Token +
                    tokenIndex * w4a8RowSize * CONSTANT_TWO);
                dstXInt8GMLowTensor.SetGlobalBuffer((__gm__ int8_t*)gmShareX1Token +
                    tokenIndex * w4a8RowSize * CONSTANT_TWO + w4a8RowSize);
                AscendC::GlobalTensor<float> dstXScaleGMHighTensor;
                dstXScaleGMHighTensor.SetGlobalBuffer((__gm__ float*)gmShareX1Scale + tokenIndex);

                AscendC::PipeBarrier<PIPE_V>();
                constexpr int32_t MASK = 128;
                AscendC::Duplicate(xLowI16Tensor, static_cast<int16_t>(0x0F0F), MASK);
                AscendC::PipeBarrier<PIPE_V>();
                constexpr size_t LEN_128 = 128;
                const size_t LEN_VK = (tokenLength / CONSTANT_TWO) / LEN_128;
                const size_t LAST_LEN_VK = (tokenLength % 256) / CONSTANT_TWO;
                const half ONE_SIXTEENTH = static_cast<half>(0.0625f);

                // High 4-bit processing: Cast int8 to half (value conversion, not bit reinterpret)
                AscendC::SetFlag<AscendC::HardEvent::MTE3_MTE2>(eventId);
                AscendC::Cast(packHalfScratch, yInt8Tensor[index], AscendC::RoundMode::CAST_NONE, tokenLength);
                AscendC::PipeBarrier<PIPE_V>();
                AscendC::Muls(packHalfScratch, packHalfScratch, ONE_SIXTEENTH, tokenLength);
                AscendC::PipeBarrier<PIPE_V>();
                AscendC::WaitFlag<AscendC::HardEvent::MTE3_V>(1);
                AscendC::Cast(xHighI4Tensor, packHalfScratch, AscendC::RoundMode::CAST_FLOOR, tokenLength);
                AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(0);
                AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(0);
                AscendC::DataCopy(dstXInt8GMHighTensor, xHighI4Tensor.template ReinterpretCast<int8_t>(),
                    tokenLength / CONSTANT_TWO);
                AscendC::PipeBarrier<PIPE_MTE3>();

                // Low 4-bit processing: ReinterpretCast for bitwise AND operation
                AscendC::SetFlag<AscendC::HardEvent::MTE3_V>(1);
                AscendC::And(xLowHalfTensor.template ReinterpretCast<int16_t>(),
                    yInt8Tensor[index].template ReinterpretCast<int16_t>(),
                    xLowI16Tensor, LEN_128, LEN_VK, {1, 1, 1, 8, 8, 0});
                if (LAST_LEN_VK > 0) {
                    AscendC::And(xLowHalfTensor[LEN_VK * LEN_128].template ReinterpretCast<int16_t>(),
                        yInt8Tensor[index][LEN_VK * LEN_128 * CONSTANT_TWO].template ReinterpretCast<int16_t>(),
                        xLowI16Tensor, LAST_LEN_VK, 1,
                        {1, 1, 1, 8, 8, 0});
                }
                AscendC::PipeBarrier<PIPE_V>();

                AscendC::SetFlag<AscendC::HardEvent::V_MTE2>(eventId);
                AscendC::Cast(packHalfScratch,
                    xLowHalfTensor.template ReinterpretCast<int8_t>(),
                    AscendC::RoundMode::CAST_NONE, tokenLength);
                AscendC::PipeBarrier<PIPE_V>();
                const half MINUS_EIGHT = static_cast<half>(-8);
                AscendC::Adds(packHalfScratch, packHalfScratch, MINUS_EIGHT, tokenLength);
                AscendC::PipeBarrier<PIPE_V>();
                AscendC::WaitFlag<AscendC::HardEvent::MTE3_V>(0);
                AscendC::Cast(xLowI4Tensor, packHalfScratch,
                    AscendC::RoundMode::CAST_NONE, tokenLength);
                AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(1);
                AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(1);
                AscendC::DataCopy(dstXInt8GMLowTensor, xLowI4Tensor.template ReinterpretCast<int8_t>(),
                    tokenLength / CONSTANT_TWO);
                AscendC::PipeBarrier<PIPE_MTE3>();
                AscendC::SetFlag<AscendC::HardEvent::MTE3_V>(0);

                // W4A8: scale (1 entry per token, same as w4a8 version)
                AscendC::DataCopyPad(dstXScaleGMHighTensor, yFp32Tensor[index][tokenLength / sizeof(float)],
                    dataCopyParamsFloat);
            } else {
                AscendC::DataCopy(dstXInt8GMTensor[tokenIndex * tokenLength], yInt8Tensor[index], tokenLength);
                AscendC::DataCopyPad(dstXScaleGMTensor[tokenIndex], yFp32Tensor[index][tokenLength / sizeof(float)],
                    dataCopyParamsFloat);
                AscendC::SetFlag<AscendC::HardEvent::MTE3_MTE2>(eventId);
                AscendC::SetFlag<AscendC::HardEvent::V_MTE2>(eventId);
            }
        }
        AscendC::WaitFlag<AscendC::HardEvent::MTE3_MTE2>(0); // MTE2等MTE3
        AscendC::WaitFlag<AscendC::HardEvent::MTE3_MTE2>(1); // MTE2等MTE3
        AscendC::WaitFlag<AscendC::HardEvent::V_MTE2>(0);
        AscendC::WaitFlag<AscendC::HardEvent::V_MTE2>(1);
        if constexpr(EXEC_FLAG & EXEC_FLAG_W4A8) {
            AscendC::WaitFlag<AscendC::HardEvent::MTE3_V>(0);
            AscendC::WaitFlag<AscendC::HardEvent::MTE3_V>(1);
        }

        // 量化完成，通过写GM告知C核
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
        // 用原子加，写入vToCFlag
        AscendC::DataCopy(shareQuantTokenStateTensor, tmpLocalTensor, INT32_COUNT_PER_BLOCK);
        AscendC::SetAtomicNone();
        AscendC::PipeBarrier<PIPE_ALL>();
    }

    CATLASS_DEVICE
    void RecvCoreFunc(GM_ADDR gmX1, GM_ADDR gmX1Scale, GM_ADDR gmEpSendCount)
    {
        ubOffset = 0;
        AscendC::SyncAll<true>();
        AscendC::SyncAll<true>();
        AscendC::SyncAll<true>();
        ShmemRecvCoreFunc(gmX1, gmX1Scale, gmEpSendCount);
    }

    CATLASS_DEVICE
    void CompCoreFunc(GM_ADDR gmCVSwapBuff, __gm__ ElementScale *gmShareMm1Scale, __gm__ ElementScale *gmScale,
                __gm__ float *gmBias, __gm__ float *gmShareBias,
                __gm__ ElementPerTokenScale *gmShareTokenScale, __gm__ ElementPerTokenScale *gmTokenScale,
                __gm__ float *gmShareSwigluOutput, __gm__ float *gmSwigluOutput, uint32_t shareN, uint32_t n,
                uint32_t k, LayoutScale layoutShareScale, LayoutScale layoutScale,
                LayoutPerTokenScale wholeLayoutPerTokenScale)
    {
        uint32_t coreNumPerGroup = DISPATCH_RECV_CORE_NUM;
        int64_t gmGroupOffsetScale = 0;
        int64_t gmGroupOffsetPerTokenScale = 0;
        int64_t gmGroupOffsetD = 0;

        AscendC::GlobalTensor<ElementC> gmC;
        gmC.SetGlobalBuffer(reinterpret_cast<__gm__ ElementC *>(gmCVSwapBuff));
        auto layoutC = layout::RowMajor{L1TileShape::M * aiCoreGroupNum * WORKSPACE_STAGES, L1TileShape::N};
        {
            BlockScheduler blockScheduler;
            BlockEpilogue blockEpilogue(resource);

            uint32_t stageId = 0;
            uint32_t target = 1;
            uint32_t startCoreIdx = 0;
            AscendC::ListTensorDesc gmScaleListTensor;
            AscendC::ListTensorDesc gmBiasListTensor;
            AscendC::GlobalTensor<int32_t> groupTokenNumStateTensor;
            // W4A8: only create bias list tensor when bias is valid
            if constexpr (EXEC_FLAG & EXEC_FLAG_W4A8) {
                gmBiasListTensor = AscendC::ListTensorDesc(reinterpret_cast<__gm__ void *>(gmBias));
            }
            if constexpr (EXEC_FLAG & EXEC_FLAG_SHARED_EXPERT) {
                // 前面不需要等待，C核已经等待过了
                uint32_t currentM = axisBS;
                GemmCoord inGroupProblemShape{
                    (EXEC_FLAG & EXEC_FLAG_W4A8) ? currentM * CONSTANT_TWO : currentM,
                    shareN, k};
                LayoutPerTokenScale layoutPerTokenScale =
                    wholeLayoutPerTokenScale.GetTileLayout(inGroupProblemShape.template GetCoordByAxis<0>());
                LayoutD layoutD = layout::RowMajor{currentM, shareN};

                EpilogueParams epilogueParams{
                    gmShareMm1Scale, layoutShareScale,
                    gmShareBias,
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

                    MatrixCoord offsetC{(stageId * aiCoreGroupNum + aiCoreGroupIdx) * L1TileShape::M, 0};
                    int64_t gmOffsetC = layoutC.GetOffset(offsetC);
                    auto gmBlockC = gmC[gmOffsetC];
                    auto layoutBlockC = layoutC.GetTileLayout(actualBlockShapeMNK.GetCoordMN());
                    CheckSyncFlag(statusDataSpaceGm + SOFT_SYNC_OFFSET,
                        static_cast<uint8_t>(compCoreIdx), target);
                    target += 1;
                    blockEpilogue(blockShapeMNK, blockCoordMNK, actualBlockShapeMNK, gmBlockC, layoutBlockC);
                    EncreaseSyncFlag(statusDataSpaceGm + SOFT_SYNC_OFFSET, static_cast<uint8_t>(compCoreIdx));
                    stageId = (stageId + 1 < WORKSPACE_STAGES) ? (stageId + 1) : 0;
                }
                startCoreIdx = (startCoreIdx + coreLoops) % aiCoreGroupNum;
            }
            gmScaleListTensor = AscendC::ListTensorDesc(reinterpret_cast<__gm__ void *>(gmScale));
            // W4A8: bias list tensor already created above
            __gm__ ElementScale* gmScalePtr;
            __gm__ float* gmBiasPtr = nullptr;
            if constexpr (!(EXEC_FLAG & EXEC_FLAG_TENSOR_LIST)) {
                gmScalePtr = reinterpret_cast<__gm__ ElementScale*>(gmScaleListTensor.GetDataPtr<int32_t>(0));
                if constexpr (EXEC_FLAG & EXEC_FLAG_W4A8) {
                    gmBiasPtr = reinterpret_cast<__gm__ float*>(gmBiasListTensor.GetDataPtr<int32_t>(0));
                }
            }
            for (uint32_t groupIdx = 0; groupIdx < localExpertNum; ++groupIdx) {
                // just like AIC
                groupTokenNumStateTensor.SetGlobalBuffer((__gm__ int32_t *)
                                                         (statusDataSpaceGm + GROUP_TOKEN_NUM_OFFSET) +
                                                         groupIdx * GROUP_INFO_SIZE);
                while (true) {
                    __asm__ __volatile__("");
                    AscendC::DataCacheCleanAndInvalid<int32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                                    AscendC::DcciDst::CACHELINE_OUT>(groupTokenNumStateTensor);
                    __asm__ __volatile__("");
                    if (groupTokenNumStateTensor.GetValue(0) == coreNumPerGroup * vToCFlag) {
                        break;
                    }
                    SPIN_WAIT_CYCLES();
                }
                uint32_t currentM = groupTokenNumStateTensor.GetValue(GROUP_TOKEN_COUNT);
                GemmCoord inGroupProblemShape{
                    (EXEC_FLAG & EXEC_FLAG_W4A8) ? currentM * CONSTANT_TWO : currentM,
                    n, k};
                GemmCoord newinGroupProblemShape{currentM, n, k};
                LayoutPerTokenScale layoutPerTokenScale =
                    wholeLayoutPerTokenScale.GetTileLayout(newinGroupProblemShape.template GetCoordByAxis<0>());
                LayoutD layoutD = layout::RowMajor{currentM, n};
                EpilogueParams epilogueParams;
                if constexpr (EXEC_FLAG & EXEC_FLAG_TENSOR_LIST) {
                    gmScalePtr = reinterpret_cast<__gm__ ElementScale*>(
                                    gmScaleListTensor.GetDataPtr<int32_t>(groupIdx));
                    if constexpr (EXEC_FLAG & EXEC_FLAG_W4A8) {
                        gmBiasPtr = reinterpret_cast<__gm__ float*>(
                                        gmBiasListTensor.GetDataPtr<int32_t>(groupIdx));
                    }
                    epilogueParams = EpilogueParams {
                                                gmScalePtr, layoutScale,
                                                gmBiasPtr,
                                                gmTokenScale + gmGroupOffsetPerTokenScale, layoutPerTokenScale,
                                                gmSwigluOutput + gmGroupOffsetD, layoutD};
                } else {
                    epilogueParams = EpilogueParams{gmScalePtr + gmGroupOffsetScale,
                                                layoutScale,
                                                gmBiasPtr + gmGroupOffsetScale,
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

                    MatrixCoord offsetC{(stageId * aiCoreGroupNum + aiCoreGroupIdx) * L1TileShape::M, 0};
                    int64_t gmOffsetC = layoutC.GetOffset(offsetC);
                    auto gmBlockC = gmC[gmOffsetC];
                    auto layoutBlockC = layoutC.GetTileLayout(actualBlockShapeMNK.GetCoordMN());
                    CheckSyncFlag(statusDataSpaceGm + SOFT_SYNC_OFFSET,
                        static_cast<uint8_t>(compCoreIdx), target);
                    target += 1;
                    blockEpilogue(blockShapeMNK, blockCoordMNK, actualBlockShapeMNK, gmBlockC, layoutBlockC);
                    EncreaseSyncFlag(statusDataSpaceGm + SOFT_SYNC_OFFSET, static_cast<uint8_t>(compCoreIdx));
                    stageId = (stageId + 1 < WORKSPACE_STAGES) ? (stageId + 1) : 0;
                }

                if constexpr (!(EXEC_FLAG & EXEC_FLAG_TENSOR_LIST)) {
                    gmGroupOffsetScale += inGroupProblemShape.n();
                }
                gmGroupOffsetPerTokenScale += (EXEC_FLAG & EXEC_FLAG_W4A8) ?
                    inGroupProblemShape.m() / CONSTANT_TWO : inGroupProblemShape.m();
                gmGroupOffsetD += currentM * n;

                startCoreIdx = (startCoreIdx + coreLoops) % aiCoreGroupNum;
            }
        }
        // clean
        AscendC::PipeBarrier<PIPE_ALL>();
    }

    CATLASS_DEVICE
    void ClearSharedSoftSyncState()
    {
        AscendC::GlobalTensor<int32_t> softSyncTensor;
        softSyncTensor.SetGlobalBuffer((__gm__ int32_t*)(statusDataSpaceGm + SOFT_SYNC_OFFSET));
        AscendC::LocalTensor<int32_t> tmpZeroLocalTensor =
            resource.ubBuf.template GetBufferByByte<int32_t>(0);
        AscendC::Duplicate(tmpZeroLocalTensor, (int32_t)0, INT32_COUNT_PER_BLOCK);
        AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(0);
        AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(0);
        if (AscendC::GetSubBlockIdx() == 0) {
            AscendC::DataCopy(softSyncTensor[compCoreIdx * SOFT_SYNC_SPACE_SIZE / sizeof(int32_t)],
                tmpZeroLocalTensor, INT32_COUNT_PER_BLOCK);
            AscendC::DataCopy(softSyncTensor[(compCoreIdx + compCoreNum) *
                SOFT_SYNC_SPACE_SIZE / sizeof(int32_t)], tmpZeroLocalTensor, INT32_COUNT_PER_BLOCK);
        } else {
            AscendC::DataCopy(softSyncTensor[compCoreIdx * SOFT_SYNC_SPACE_SIZE / sizeof(int32_t) +
                (SOFT_SYNC_SPACE_SIZE / SUB_AIV_NUM / sizeof(int32_t))],
                tmpZeroLocalTensor, INT32_COUNT_PER_BLOCK);
        }
        AscendC::PipeBarrier<PIPE_ALL>();
    }

    CATLASS_DEVICE
    void ClearRoundSyncState()
    {
        if (isCompCore) {
            AscendC::GlobalTensor<int32_t> softSyncTensor;
            softSyncTensor.SetGlobalBuffer((__gm__ int32_t*)(statusDataSpaceGm + SOFT_SYNC_OFFSET));
            AscendC::LocalTensor<int32_t> tmpZeroLocalTensor = resource.ubBuf.template GetBufferByByte<int32_t>(0);
            AscendC::Duplicate(tmpZeroLocalTensor, (int32_t)0, INT32_COUNT_PER_BLOCK);
            AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(0);
            AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(0);
            if (AscendC::GetSubBlockIdx() == 0) {
                AscendC::DataCopy(softSyncTensor[compCoreIdx * SOFT_SYNC_SPACE_SIZE / sizeof(int32_t)],
                    tmpZeroLocalTensor, INT32_COUNT_PER_BLOCK);
                AscendC::DataCopy(softSyncTensor[(compCoreIdx + compCoreNum) *
                    SOFT_SYNC_SPACE_SIZE / sizeof(int32_t)], tmpZeroLocalTensor, INT32_COUNT_PER_BLOCK);
            } else {
                AscendC::DataCopy(softSyncTensor[compCoreIdx * SOFT_SYNC_SPACE_SIZE / sizeof(int32_t) +
                    (SOFT_SYNC_SPACE_SIZE / SUB_AIV_NUM / sizeof(int32_t))],
                    tmpZeroLocalTensor, INT32_COUNT_PER_BLOCK);
            }
        }
        if (aivIdx == aiCoreGroupNum * subBlockNum - 1) {
            AscendC::GlobalTensor<int32_t> groupTokenNumStateTensor;
            groupTokenNumStateTensor.SetGlobalBuffer((__gm__ int32_t *)(statusDataSpaceGm + GROUP_TOKEN_NUM_OFFSET));
            AscendC::LocalTensor<int32_t> tmpZeroLocalTensor =
                resource.ubBuf.template GetBufferByByte<int32_t>(ROUND_SYNC_CLEAR_UB_OFFSET);
            AscendC::Duplicate(tmpZeroLocalTensor, (int32_t)0, GROUP_INFO_SIZE * localExpertNum);
            AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(0);
            AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(0);
            AscendC::DataCopy(groupTokenNumStateTensor, tmpZeroLocalTensor, GROUP_INFO_SIZE * localExpertNum);
        }
        AscendC::PipeBarrier<PIPE_ALL>();
    }

    CATLASS_DEVICE
    void RunSharedAiv(Params const &params)
    {
        if constexpr (!(EXEC_FLAG & EXEC_FLAG_SHARED_EXPERT)) {
            return;
        }

        auto gmShareSwigluOutput = reinterpret_cast<__gm__ float *>(params.gmShareSwigluOut);

        BlockScheduler blockScheduler;
        uint32_t stageId = 0;
        uint32_t target = 1;
        uint32_t startCoreIdx = 0;
        int64_t gmGroupOffsetC = 0;
        uint32_t currentM = axisBS;
        layout::RowMajor layoutC = {currentM, params.shareN};
        GemmCoord inGroupProblemShape{
            (EXEC_FLAG & EXEC_FLAG_W4A8) ? currentM * CONSTANT_TWO : currentM,
            params.shareN, params.problemShape.k()};
        LayoutPerTokenScale layoutPerTokenScale =
            params.layoutPerTokenScale.GetTileLayout(inGroupProblemShape.template GetCoordByAxis<0>());
        LayoutD layoutD = layout::RowMajor{currentM, params.shareN};
        EpilogueParams epilogueParams{
            reinterpret_cast<__gm__ ElementC *>(
                (EXEC_FLAG & EXEC_FLAG_W4A8) ? params.ptrCVSwap : params.ptrWorkspace) + gmGroupOffsetC,
            params.ptrShareScale, params.layoutShareScale,
            params.gmShareBias,
            (__gm__ ElementPerTokenScale *)params.gmShareX1Scale, layoutPerTokenScale,
            gmShareSwigluOutput, layoutD
        };
        blockScheduler.Update(inGroupProblemShape, L1TileShape::ToCoordMN());
        uint32_t coreLoops = blockScheduler.GetCoreLoops();
        GemmCoord blockShapeMNK = L1TileShape::ToCoord();
        uint32_t startLoopIdx = ((compCoreIdx < startCoreIdx) ? (compCoreIdx + aiCoreGroupNum) : compCoreIdx)
                                    - startCoreIdx;
        // Consume the epilogue's event flags before the quantizer reuses their IDs.
        {
            BlockEpilogue blockEpilogue(resource);
            blockEpilogue.UpdateParams(epilogueParams);
            for (uint32_t loopIdx = startLoopIdx; loopIdx < coreLoops; loopIdx += aiCoreGroupNum) {
                GemmCoord blockCoordMNK = blockScheduler.GetBlockCoord(loopIdx);
                GemmCoord actualBlockShapeMNK = blockScheduler.GetActualBlockShape(blockCoordMNK);
                CheckSyncFlag(statusDataSpaceGm + SOFT_SYNC_OFFSET, static_cast<uint8_t>(compCoreIdx), target);
                target += 1;
                blockEpilogue(blockShapeMNK, blockCoordMNK, actualBlockShapeMNK);
            }
            AscendC::PipeBarrier<PIPE_ALL>();
            AscendC::SyncAll<false>();
            AscendC::PipeBarrier<PIPE_ALL>();
        }

        totalTokenCount = axisBS;
        uint32_t n = params.shareN;
        uint32_t nOut = params.shareN / CONSTANT_TWO;
        uint32_t quantRowOnce = 0;
        CalQuantRow(nOut, quantRowOnce);
        typename BlockQuantT<ArchTag, EXEC_FLAG>::Params quantParams;
        auto swigluLayout = layout::RowMajor{totalTokenCount, n};
        quantParams = typename BlockQuantT<ArchTag, EXEC_FLAG>::Params {
            (__gm__ float*)params.gmShareSwigluOut, swigluLayout,
            (__gm__ float*)params.gmShareX2Scale, params.layoutDequantScale,
            (__gm__ int8_t*)params.gmShareX2, params.layoutShareOutput,
            quantRowOnce, nOut};
        MatrixCoord quantShape(totalTokenCount, nOut);
        MatrixCoord quantBlockShape((uint16_t)(subBlockNum * quantRowOnce), nOut);
        startLoopIdx =
            ((compCoreIdx < startCoreIdx) ? (compCoreIdx + aiCoreGroupNum) : compCoreIdx) - startCoreIdx;
        if constexpr (EXEC_FLAG & EXEC_FLAG_W4A8) {
            BlockQuantW4A8<ArchTag> blockQuant(resource, quantParams);
            coreLoops = RunQuantTiles(blockQuant, quantShape, quantBlockShape, startLoopIdx, aiCoreGroupNum);
        } else {
            BlockQuantW8A8<ArchTag> blockQuant(resource, quantParams, /*isSharedExpert=*/true);
            coreLoops = RunQuantTiles(blockQuant, quantShape, quantBlockShape, startLoopIdx, aiCoreGroupNum);
        }
        startCoreIdx = (startCoreIdx + coreLoops) % aiCoreGroupNum;
        AscendC::PipeBarrier<PIPE_ALL>();
    }

    CATLASS_DEVICE
    void CompCoreFuncRound(GM_ADDR gmCVSwapBuff, GM_ADDR gmEpSendCount, __gm__ ElementScale *gmScale,
                           __gm__ float *gmBias,
                           __gm__ ElementPerTokenScale *gmTokenScale, __gm__ float *gmSwigluOutput, uint32_t n,
                           uint32_t k, LayoutScale layoutScale, LayoutPerTokenScale wholeLayoutPerTokenScale,
                           uint32_t roundIdx, uint32_t shareN)
    {
        uint32_t coreNumPerGroup =
            localExpertNum > 1 ? DISPATCH_RECV_CORE_NUM : aivNum;
        int64_t gmGroupOffsetC = (EXEC_FLAG & EXEC_FLAG_W4A8)
            ? static_cast<int64_t>(axisBS) * CONSTANT_TWO * shareN
            : static_cast<int64_t>(axisBS) * shareN;
        uint32_t currentM = 0;

        BlockScheduler blockScheduler;
        BlockEpilogue blockEpilogue(resource);
        uint32_t stageId = 0;
        uint32_t target = 1;
        uint32_t startCoreIdx = 0;
        AscendC::ListTensorDesc gmScaleListTensor =
            AscendC::ListTensorDesc(reinterpret_cast<__gm__ void *>(gmScale));
        AscendC::ListTensorDesc gmBiasListTensor;
        // W4A8: only create bias list tensor when bias is valid
        if constexpr (EXEC_FLAG & EXEC_FLAG_W4A8) {
            gmBiasListTensor = AscendC::ListTensorDesc(reinterpret_cast<__gm__ void *>(gmBias));
        }
        AscendC::GlobalTensor<int32_t> groupTokenNumStateTensor;
        __gm__ ElementScale* gmScalePtr;
        __gm__ float* gmBiasPtr = nullptr;
        if constexpr (!(EXEC_FLAG & EXEC_FLAG_TENSOR_LIST)) {
            gmScalePtr = reinterpret_cast<__gm__ ElementScale*>(gmScaleListTensor.GetDataPtr<int32_t>(0));
            if constexpr (EXEC_FLAG & EXEC_FLAG_W4A8) {
                gmBiasPtr = reinterpret_cast<__gm__ float*>(gmBiasListTensor.GetDataPtr<int32_t>(0));
            }
        }

        for (uint32_t groupIdx = 0; groupIdx < localExpertNum; ++groupIdx) {
            uint32_t groupRoundStart = 0;
            uint32_t groupRoundEnd = 0;
            GetRoundExpertRange(gmEpSendCount, groupIdx, roundIdx,
                groupRoundStart, groupRoundEnd);
            uint32_t currentM = groupRoundEnd - groupRoundStart;
            if (currentM == 0) {
                continue;
            }

            groupTokenNumStateTensor.SetGlobalBuffer((__gm__ int32_t *)(statusDataSpaceGm +
                GROUP_TOKEN_NUM_OFFSET) + groupIdx * GROUP_INFO_SIZE);
            uint32_t expected = coreNumPerGroup * vToCFlag;
            WaitGroupTokenNumReady(groupTokenNumStateTensor, expected);

            GemmCoord inGroupProblemShape{
                (EXEC_FLAG & EXEC_FLAG_W4A8) ? currentM * CONSTANT_TWO : currentM,
                n, k};
            GemmCoord newinGroupProblemShape{currentM, n, k};
            LayoutPerTokenScale layoutPerTokenScale =
                wholeLayoutPerTokenScale.GetTileLayout(newinGroupProblemShape.template GetCoordByAxis<0>());
            LayoutD layoutD = layout::RowMajor{currentM, n};
            uint32_t roundBufferStart = groupRoundStart - roundIdx * roundRecvTokenNum;
            EpilogueParams epilogueParams;
            if constexpr (EXEC_FLAG & EXEC_FLAG_TENSOR_LIST) {
                gmScalePtr = reinterpret_cast<__gm__ ElementScale*>(
                                gmScaleListTensor.GetDataPtr<int32_t>(groupIdx));
                if constexpr (EXEC_FLAG & EXEC_FLAG_W4A8) {
                    gmBiasPtr = reinterpret_cast<__gm__ float*>(
                                    gmBiasListTensor.GetDataPtr<int32_t>(groupIdx));
                }
                epilogueParams = EpilogueParams {
                    reinterpret_cast<__gm__ ElementC *>(gmCVSwapBuff) + gmGroupOffsetC,
                    gmScalePtr, layoutScale,
                    gmBiasPtr,
                    gmTokenScale + roundBufferStart, layoutPerTokenScale,
                    gmSwigluOutput + static_cast<int64_t>(roundBufferStart) * n, layoutD};
            } else {
                epilogueParams = EpilogueParams{
                    reinterpret_cast<__gm__ ElementC *>(gmCVSwapBuff) + gmGroupOffsetC,
                    gmScalePtr + groupIdx * n,
                    layoutScale,
                    gmBiasPtr + groupIdx * n,
                    gmTokenScale + roundBufferStart,
                    layoutPerTokenScale,
                    gmSwigluOutput + static_cast<int64_t>(roundBufferStart) * n,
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
                CheckSyncFlag(statusDataSpaceGm + SOFT_SYNC_OFFSET, static_cast<uint8_t>(compCoreIdx), target);
                target += 1;
                blockEpilogue(blockShapeMNK, blockCoordMNK, actualBlockShapeMNK);
            }
            gmGroupOffsetC += (EXEC_FLAG & EXEC_FLAG_W4A8)
                ? static_cast<int64_t>(currentM) * CONSTANT_TWO * n
                : static_cast<int64_t>(currentM) * n;
            startCoreIdx = (startCoreIdx + coreLoops) % aiCoreGroupNum;
        }

        AscendC::PipeBarrier<PIPE_ALL>();
    }

    CATLASS_DEVICE
    void QuantRoutingRound(Params const &params, uint32_t roundIdx)
    {
        auto gmSwigluOutput = reinterpret_cast<__gm__ float *>(params.gmSwigluOut);
        uint32_t n = params.problemShape.n();
        uint32_t nOut = params.problemShape.n() / 2;
        uint32_t quantRowOnce = 0;
        CalQuantRow(nOut, quantRowOnce);
        uint32_t startCoreIdx = 0;

        for (uint32_t groupIdx = 0; groupIdx < localExpertNum; ++groupIdx) {
            uint32_t groupRoundStart = 0;
            uint32_t groupRoundEnd = 0;
            GetRoundExpertRange((GM_ADDR)params.gmEpSendCount, groupIdx, roundIdx,
                groupRoundStart, groupRoundEnd);
            uint32_t currentM = groupRoundEnd - groupRoundStart;
            if (currentM == 0) {
                continue;
            }

            uint32_t roundBufferStart = groupRoundStart - roundIdx * roundRecvTokenNum;
            typename BlockQuantT<ArchTag, EXEC_FLAG>::Params quantParams;
            auto swigluLayout = layout::RowMajor{currentM, n};
            auto dequantScaleLayout = layout::VectorLayout{currentM};
            auto outputLayout = layout::RowMajor{currentM, nOut};
            quantParams = typename BlockQuantT<ArchTag, EXEC_FLAG>::Params {
                gmSwigluOutput + static_cast<int64_t>(roundBufferStart) * n,
                swigluLayout,
                params.ptrDequantScale + roundBufferStart,
                dequantScaleLayout,
                params.ptrOutput + static_cast<int64_t>(roundBufferStart) * nOut,
                outputLayout,
                quantRowOnce,
                nOut};
            MatrixCoord quantShape(currentM, nOut);
            MatrixCoord quantBlockShape((uint16_t)(subBlockNum * quantRowOnce), nOut);
            uint32_t startLoopIdx =
                ((sendCoreIdx < startCoreIdx) ? (sendCoreIdx + aiCoreGroupNum) : sendCoreIdx) - startCoreIdx;
            uint32_t coreLoops = 0;
            if constexpr (EXEC_FLAG & EXEC_FLAG_W4A8) {
                BlockQuantW4A8<ArchTag> blockQuant(resource, quantParams);
                coreLoops = RunQuantTiles(blockQuant, quantShape, quantBlockShape, startLoopIdx, aiCoreGroupNum);
            } else {
                BlockQuantW8A8<ArchTag> blockQuant(resource, quantParams);
                coreLoops = RunQuantTiles(blockQuant, quantShape, quantBlockShape, startLoopIdx, aiCoreGroupNum);
            }
            startCoreIdx = (startCoreIdx + coreLoops) % aiCoreGroupNum;
        }
    }

    CATLASS_DEVICE
    void InitTokenFlags(uint32_t bytes)
    {
        static_assert(GM_ALIGN_BYTE % UB_32B_ALIGN == 0, "Flag region must be block aligned");
        constexpr uint32_t chunk = 512;  // int32 elements in temporary UB
        const uint32_t blocks = bytes / UB_32B_ALIGN;
        const uint32_t begin = (blocks * aivIdx / aivNum) * INT32_COUNT_PER_BLOCK;
        const uint32_t end = (blocks * (aivIdx + 1) / aivNum) * INT32_COUNT_PER_BLOCK;
        if (begin == end) {
            return;
        }

        AscendC::GlobalTensor<int32_t> flags;
        flags.SetGlobalBuffer((__gm__ int32_t *)gmTokenFlagGm);
        auto zeros = resource.ubBuf.template GetBufferByByte<int32_t>(0);
        AscendC::Duplicate(zeros, static_cast<int32_t>(0), chunk);
        AscendC::PipeBarrier<PIPE_ALL>();
        for (uint32_t offset = begin; offset < end; offset += chunk) {
            const uint32_t count = end - offset < chunk ? end - offset : chunk;
            AscendC::DataCopy(flags[offset], zeros, count);
        }
        AscendC::PipeBarrier<PIPE_ALL>();
    }

    CATLASS_DEVICE
    void PrepareAivDispatch(Params const &params)
    {
        AivInitParams(params);
        AivInitState();
        // Initialize the full reservation before layout synchronization lets peers send tokens.
        // Subsequent dispatches reuse the flags with a new magic value.
        if (magicVal_ == 1) {
            InitTokenFlags(params.tokenFlagBytes);
        }
        if constexpr (EXEC_FLAG & EXEC_FLAG_SHARED_EXPERT) {
            if (isShareQuantCore) {
                shareQuantCoreFunc((GM_ADDR)params.gmX, (GM_ADDR)params.gmShareSmoothScales,
                    (GM_ADDR)params.gmShareX1, (GM_ADDR)params.gmShareX1Scale);
            }
        }
        SendCoreLayoutFunc((GM_ADDR)params.gmexpertIds, (GM_ADDR)params.gmXActiveMask,
            (GM_ADDR)params.gmEpSendCount, (GM_ADDR)params.gmAllExpertTokenNums);
        if (localExpertNum > 1) {
            isRecvCore = aivIdx >= DISPATCH_SEND_CORE_NUM;
            isSendCore = aivIdx < DISPATCH_SEND_CORE_NUM;
            recvCoreIdx = aivIdx - DISPATCH_SEND_CORE_NUM;
            sendCoreIdx = aivIdx;
            sendCoreNum = DISPATCH_SEND_CORE_NUM;
            recvCoreNum = DISPATCH_RECV_CORE_NUM;
        }
        AscendC::PipeBarrier<PIPE_ALL>();
    }

    CATLASS_DEVICE
    void RunRoutingAivRound(Params const &params, uint32_t roundIdx)
    {
        if (localExpertNum > 1) {
            isRecvCore = aivIdx >= DISPATCH_SEND_CORE_NUM;
            isSendCore = aivIdx < DISPATCH_SEND_CORE_NUM;
            recvCoreIdx = aivIdx - DISPATCH_SEND_CORE_NUM;
            sendCoreIdx = aivIdx;
            sendCoreNum = DISPATCH_SEND_CORE_NUM;
            recvCoreNum = DISPATCH_RECV_CORE_NUM;
        }
        if (isSendCore) {
            SendCoreDataFunc((GM_ADDR)params.gmX, (GM_ADDR)params.gmExpandIdx,
                (GM_ADDR)params.gmMoeSmoothScales, (GM_ADDR)params.gmEpSendCount,
                (GM_ADDR)params.ptrA, (GM_ADDR)params.ptrPerTokenScale, roundIdx);
        }
        if (isRecvCore) {
            ShmemRecvCoreRound((GM_ADDR)params.ptrA, (GM_ADDR)params.ptrPerTokenScale,
                (GM_ADDR)params.gmEpSendCount, roundIdx);
        }

        isRecvCore = ((aivIdx % ODD_EVEN_BASE) == 0);
        isSendCore = ((aivIdx % ODD_EVEN_BASE) == 1);
        recvCoreIdx = aivIdx / subBlockNum;
        sendCoreIdx = aivIdx / subBlockNum;
        sendCoreNum = aiCoreGroupNum;
        recvCoreNum = aiCoreGroupNum;

        if (isCompCore) {
            // W4A8: 使用独立的C矩阵workspace，避免与swiglu输出同时使用导致数据覆盖
            CompCoreFuncRound((EXEC_FLAG & EXEC_FLAG_W4A8) ? params.ptrCVSwap : params.ptrWorkspace,
                (GM_ADDR)params.gmEpSendCount, params.ptrScale,
                params.gmBias,
                (__gm__ ElementPerTokenScale*)params.ptrPerTokenScale,
                (__gm__ float*)params.gmSwigluOut, params.problemShape.n(), params.problemShape.k(),
                params.layoutScale, params.layoutPerTokenScale, roundIdx, params.shareN);
        }
        icache_preload(GMM1_ICACHE_PRELOAD_LEN);
        AscendC::SyncAll<false>();
        AscendC::PipeBarrier<PIPE_ALL>();
        ClearRoundSyncState();
        QuantRoutingRound(params, roundIdx);
        AscendC::PipeBarrier<PIPE_ALL>();
    }

    CATLASS_DEVICE
    void AivInitParams(Params const &params)
    {
        aiCoreGroupNum = AscendC::GetBlockNum();
        subBlockNum = AscendC::GetSubBlockNum();  // 1C2V
        aicNum = aiCoreGroupNum;
        aivNum = aiCoreGroupNum * subBlockNum;
        aivIdx = AscendC::GetBlockIdx();
        aiCoreGroupIdx = aivIdx / subBlockNum;
        aivStateGlobalCoreIdx = aivNum + aicNum + aivIdx;

        isCompCore = true;
        compCoreNum = aiCoreGroupNum;
        compCoreIdx = aiCoreGroupIdx;
        // when localExpertNum=1, all cores send token and recv token in sequence
        isRecvCore = true;
        isSendCore = true;
        recvCoreIdx = aivIdx;
        sendCoreIdx = aivIdx;
        sendCoreNum = aivNum;
        recvCoreNum = aivNum;

        moeExpertNumPerRank = params.moeExpertNumPerRank;
        roundRecvTokenNum = params.roundRecvTokenNum;

        epRankSize = params.epRankSize;
        epRankId = params.epRankId;
        expertCntUp = epRankSize * moeExpertNumPerRank;
        localExpertNum = moeExpertNumPerRank;
        moeExpertNum = params.moeExpertNum;
        tokenLength = params.tokenLen;
        dispatchUbBytes = params.dispatchUbBytes;
        metaInfoGm = params.metaInfoGm;

        // when localExpertNum>1, all cores do layout phase first,
        // then half do ShmemSendToMoeExprt and half do ShmemRecvCoreFunc
        if (localExpertNum > 1) {
            isSendCore = true;
            isRecvCore = (aivIdx >= aiCoreGroupNum);
            sendCoreIdx = aivIdx;
            sendCoreNum = aivNum;
            recvCoreIdx = aivIdx - aiCoreGroupNum;
            recvCoreNum = aiCoreGroupNum;
        }
        if constexpr (EXEC_FLAG & EXEC_FLAG_SHARED_EXPERT) {
            // 接收核参与计算共享专家量化
            isShareQuantCore = true;
            shareQuantCoreNum = aivNum;
            shareQuantCoreIdx = aivIdx;
        }

        hOutSize = tokenLength * sizeof(int8_t);
        scaleParamPad = TOKEN_EXTRA_SPACE;  // 512B for dynamic quant scale
        hCommuSize = hOutSize + scaleParamPad;
        axisHCommu = hCommuSize / sizeof(int8_t);
        axisBS = params.bs;
        activeMaskBsCnt = axisBS;
        axisK = params.topK;

        stateOffset = STATE_OFFSET;
        uint64_t offset = aivNum * UB_32B_ALIGN + epRankSize * UB_32B_ALIGN +
                      moeExpertNum * sizeof(int32_t) +
                      4 * epRankSize * sizeof(uint64_t);
        statusDataSpaceGm = metaInfoGm + offset;
        gmTokenFlagGm = params.gmTokenFlag;
    }

    CATLASS_DEVICE
    void AivInitState()
    {
        // state of data sapce
        AscendC::GlobalTensor<int32_t> selfDataStatusTensor;
        selfDataStatusTensor.SetGlobalBuffer((__gm__ int32_t *)(statusDataSpaceGm + STATE_WIN_OFFSET));
        __asm__ __volatile__("");
        AscendC::DataCacheCleanAndInvalid<int32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                        AscendC::DcciDst::CACHELINE_OUT>(selfDataStatusTensor[aivIdx * UB_ALIGN]);
        __asm__ __volatile__("");
        dataState = selfDataStatusTensor(aivIdx * UB_ALIGN);
        if (dataState == 0) {
            selfDataStatusTensor(aivIdx * UB_ALIGN) = 1;
        } else {
            selfDataStatusTensor(aivIdx * UB_ALIGN) = 0;
        }
        __asm__ __volatile__("");
        AscendC::DataCacheCleanAndInvalid<int32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                        AscendC::DcciDst::CACHELINE_OUT>(selfDataStatusTensor[aivIdx * UB_ALIGN]);
        __asm__ __volatile__("");

        // state of cv flag
        UpdateCvFlagState(aivStateGlobalCoreIdx);

        AscendC::PipeBarrier<PIPE_ALL>();
        AdvanceShmemMagicState();
    }

    CATLASS_DEVICE
    void AivRestoreRoundState(Params const &params)
    {
        AivInitParams(params);
        ubOffset = 0;
        if constexpr (EXEC_FLAG & EXEC_FLAG_X_ACTIVE_MASK) {
            TokenActiveMaskCal((GM_ADDR)params.gmXActiveMask, ubOffset);
        }
        expertIdsCnt = activeMaskBsCnt * axisK;
        expertIdsGMTensor_.SetGlobalBuffer((__gm__ int32_t *)params.gmexpertIds);
        useFullExpertIdsCopy_ = (activeMaskBsCnt <= COPY_FULL_EXPERT_IDS_BS);
        uint32_t roundNum = params.roundNum == nullptr ? 1 : *(params.roundNum);
        bool isRoutingRound = params.roundIdx < roundNum;
        if (isRoutingRound) {
            UpdateCvFlagState(aivStateGlobalCoreIdx);
            AdvanceShmemMagicState();
        }
        AscendC::PipeBarrier<PIPE_ALL>();
    }

    CATLASS_DEVICE
    void UpdateAndCleanInfo(__gm__ ElementGroupList_ *ptrGroupList, GM_ADDR gmEpSendCount, GM_ADDR gmExpertTokenNums)
    {
        if (isCompCore) {
            // 清理软同步残留信息，避免影响别处或者下次运行
            AscendC::GlobalTensor<int32_t> softSyncTensor;
            softSyncTensor.SetGlobalBuffer((__gm__ int32_t*)(statusDataSpaceGm + SOFT_SYNC_OFFSET));
            AscendC::LocalTensor<int32_t> tmpZeroLocalTensor = resource.ubBuf.template GetBufferByByte<int32_t>(0);
            AscendC::Duplicate(tmpZeroLocalTensor, (int32_t)0, INT32_COUNT_PER_BLOCK);
            AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(0);
            AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(0);
            if (AscendC::GetSubBlockIdx() == 0) {
                // 前一半为V核写的Flag
                AscendC::DataCopy(softSyncTensor[compCoreIdx * SOFT_SYNC_SPACE_SIZE / sizeof(int32_t)],
                                                    tmpZeroLocalTensor, INT32_COUNT_PER_BLOCK);
                // 后一半为C核写的Flag
                AscendC::DataCopy(softSyncTensor[(compCoreIdx + compCoreNum)
                                * SOFT_SYNC_SPACE_SIZE / sizeof(int32_t)], tmpZeroLocalTensor, INT32_COUNT_PER_BLOCK);
            } else {
                AscendC::DataCopy(softSyncTensor[compCoreIdx * SOFT_SYNC_SPACE_SIZE / sizeof(int32_t) +
                                    (SOFT_SYNC_SPACE_SIZE / SUB_AIV_NUM / sizeof(int32_t))],
                                    tmpZeroLocalTensor, INT32_COUNT_PER_BLOCK);
            }
        }
        if (aivIdx == aiCoreGroupNum * subBlockNum - 1) {
            // clean
            AscendC::GlobalTensor<int32_t> groupTokenNumStateTensor;
            groupTokenNumStateTensor.SetGlobalBuffer((__gm__ int32_t *)(statusDataSpaceGm + GROUP_TOKEN_NUM_OFFSET));
            AscendC::LocalTensor<int32_t> tmpZeroLocalTensor =
                resource.ubBuf.template GetBufferByByte<int32_t>(ROUND_SYNC_CLEAR_UB_OFFSET);
            AscendC::Duplicate(tmpZeroLocalTensor, (int32_t)0, GROUP_INFO_SIZE * localExpertNum);
            AscendC::SetFlag<AscendC::HardEvent::V_MTE3>(0);
            AscendC::WaitFlag<AscendC::HardEvent::V_MTE3>(0);
            AscendC::DataCopy(groupTokenNumStateTensor, tmpZeroLocalTensor, GROUP_INFO_SIZE * localExpertNum);
            if constexpr (EXEC_FLAG & EXEC_FLAG_SHARED_EXPERT) {
                AscendC::GlobalTensor<int32_t> shareQuantTokenStateTensor;
                shareQuantTokenStateTensor.SetGlobalBuffer(
                    (__gm__ int32_t*)(statusDataSpaceGm + SHARE_QUANT_SOFT_SYNC_OFFSET));
                AscendC::DataCopy(shareQuantTokenStateTensor, tmpZeroLocalTensor, 8);
            }
        }

        if (isRecvCore && recvCoreIdx == (recvCoreNum - 1)) {
            // record token count for each local expert
            AscendC::GlobalTensor<int64_t> expertTokenNumsOutGMTensor_;
            expertTokenNumsOutGMTensor_.SetGlobalBuffer((__gm__ int64_t *)(ptrGroupList));
            AscendC::GlobalTensor<int32_t> sendCountsGlobal;
            sendCountsGlobal.SetGlobalBuffer(reinterpret_cast<__gm__ int32_t *>(gmEpSendCount));
            AscendC::GlobalTensor<int64_t> nonCumSumExpertTokenNumsTensor;
            nonCumSumExpertTokenNumsTensor.SetGlobalBuffer((__gm__ int64_t *)gmExpertTokenNums);
            uint32_t tmpTokenNum = 0;
            for (uint32_t localMoeIndex = 0; localMoeIndex < localExpertNum; ++localMoeIndex) {
                __asm__ __volatile__("");
                AscendC::DataCacheCleanAndInvalid<int32_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                                AscendC::DcciDst::CACHELINE_OUT>(
                    sendCountsGlobal[localMoeIndex * epRankSize + epRankSize - 1]);
                __asm__ __volatile__("");

                uint32_t tokenNum = sendCountsGlobal.GetValue(localMoeIndex * epRankSize + epRankSize - 1);
                expertTokenNumsOutGMTensor_.SetValue(localMoeIndex, tokenNum);
                uint32_t nonCumSumTokenNum = tokenNum - tmpTokenNum;
                nonCumSumExpertTokenNumsTensor.SetValue(localMoeIndex, nonCumSumTokenNum);
                tmpTokenNum = tokenNum;

                __asm__ __volatile__("");
                AscendC::DataCacheCleanAndInvalid<int64_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                                AscendC::DcciDst::CACHELINE_OUT>(
                    expertTokenNumsOutGMTensor_[localMoeIndex]);
                __asm__ __volatile__("");
                __asm__ __volatile__("");
                AscendC::DataCacheCleanAndInvalid<int64_t, AscendC::CacheLine::SINGLE_CACHE_LINE,
                                                AscendC::DcciDst::CACHELINE_OUT>(
                    nonCumSumExpertTokenNumsTensor[localMoeIndex]);
                __asm__ __volatile__("");
            }
        }
    }

    template <>
    CATLASS_DEVICE void operator()<AscendC::AIV>(Params const &params)
    {
        uint32_t roundNum = params.roundNum == nullptr ? 1 : *(params.roundNum);
        if (params.roundIdx == 0) {
            PrepareAivDispatch(params);
            roundNum = CalcRoundNum((GM_ADDR)params.gmEpSendCount);
            if (params.roundNum != nullptr) {
                *(params.roundNum) = roundNum;
            }

            Arch::CrossCoreFlag gmm1SharedReady{
                static_cast<Arch::FlagID>(FDM_GMM1_SHARED_READY_FLAG_ID)};
            RunSharedAiv(params);
            ClearSharedSoftSyncState();
            Arch::CrossCoreBarrier<0x0, PIPE_MTE3>();
            Arch::CrossCoreSetFlag<0x2, PIPE_MTE3>(gmm1SharedReady);
        } else {
            AivRestoreRoundState(params);
        }

        if (params.roundIdx >= roundNum) {
            PrepareFinalizeAivState();
            UpdateAndCleanInfo(params.ptrGroupList,
                params.gmEpSendCount + epRankId * epRankSize * moeExpertNumPerRank * sizeof(int32_t),
                params.gmExpertTokenNums);
            AscendC::PipeBarrier<PIPE_ALL>();
            return;
        }

        RunRoutingAivRound(params, params.roundIdx);
        if (roundNum == 1) {
            PrepareFinalizeAivState();
            UpdateAndCleanInfo(params.ptrGroupList,
                params.gmEpSendCount + epRankId * epRankSize * moeExpertNumPerRank * sizeof(int32_t),
                params.gmExpertTokenNums);
            AscendC::PipeBarrier<PIPE_ALL>();
        }
    }

    CATLASS_DEVICE
    void PrepareFinalizeAivState()
    {
        isRecvCore = ((aivIdx % ODD_EVEN_BASE) == 0);
        isSendCore = ((aivIdx % ODD_EVEN_BASE) == 1);
        recvCoreIdx = aivIdx / subBlockNum;
        sendCoreIdx = aivIdx / subBlockNum;
        sendCoreNum = aiCoreGroupNum;
        recvCoreNum = aiCoreGroupNum;
    }

private:
    friend struct AicWaitFunc1;
    friend struct AicSetFunc1;

    struct AicWaitFunc1 {
        CATLASS_DEVICE
        AicWaitFunc1() = default;

        CATLASS_DEVICE
        AicWaitFunc1(__gm__ uint8_t *flagAddr, uint8_t idx, uint32_t target) :
            flagAddr(flagAddr), idx(idx), target(target) {}

        CATLASS_DEVICE
        void operator()() const
        {
            CheckSyncFlag(flagAddr, idx, target);
        }

        __gm__ uint8_t *flagAddr;
        uint8_t idx;
        uint32_t target;
    };

    struct AicSetFunc1 {
        CATLASS_DEVICE
        AicSetFunc1() = default;

        CATLASS_DEVICE
        AicSetFunc1(__gm__ uint8_t *flagAddr, uint8_t idx) : flagAddr(flagAddr), idx(idx) {}

        CATLASS_DEVICE
        void operator()() const
        {
            EncreaseSyncFlag(flagAddr, idx);
        }

        __gm__ uint8_t *flagAddr;
        uint8_t idx;
    };

    AicWaitFunc1 aicWaitFunc1;
    AicSetFunc1 aicSetFunc1;
    Arch::Resource<ArchTag> resource;

    AscendC::LocalTensor<int32_t> expertIdsTensor_;
    AscendC::GlobalTensor<int32_t> expertIdsGMTensor_;
    uint32_t startTokenId_{0};
    uint32_t endTokenId_{0};
    uint32_t localTokenNum_{0};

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
    uint32_t axisBS{0};
    uint32_t activeMaskBsCnt{0};
    uint32_t axisK{0};
    uint32_t totalTokenCount{0};
    uint32_t expertIdsCnt{0};
    uint32_t tokenLength{0};
    uint32_t dispatchUbBytes{0};
    bool useFullExpertIdsCopy_{false};  // 是否全量拷贝 expertIds

    // state info
    int32_t tokenFlag{0};    // token flag
    int32_t vToCFlag{0};     // cv flag, decided by cvDataState
    int32_t dataState{0};    // data space state
    int32_t cvDataState{0};  // cv flag state
    int32_t state{0};        // count flag state
    int32_t magicVal_{0};    // magic value for SHMEM sync
    float exp_flag_{0.0f};   // magic value转换为float，用于范围比较
    float sumTarget{0.0};

    // memory info
    GM_ADDR statusDataSpaceGm;
    GM_ADDR metaInfoGm;
    GM_ADDR gmTokenFlagGm;
    uint32_t stateOffset{0};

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
    uint32_t sendToShareAivNum{0};
    uint32_t roundRecvTokenNum{0};
};

}  // namespace Catlass::Gemm::Kernel

#endif  // FUSED_DEEP_MOE_ZB_GROUPED_MATMUL_SLICE_M_PER_TOKEN_DEQUANT_SWIGLU_QUANT_MULTISTAGE_WORKSPACE_H
