/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <cstddef>
#include <cstdint>

namespace Cam {
// Preserve the tiling offsets of all payloads. Only the replicated prefix data is
// used here. Its producer finishes the DMA before publishing the ready slots.
constexpr std::size_t FUSED_DEEP_MOE_RECV_WORKSPACE_BYTES = 512 * 1024;

namespace FdmRecvState {
// Fixed byte offsets in localWindowsExp, independent of the dispatch/combine band.
// The domain supplies zero on first use. GMM2 clears the slots after the last
// reader on every normal exit. Other operators must not reuse these offsets.
constexpr uint32_t MAX_CORES = 24;
constexpr uint32_t MAX_GROUPS = 16;
constexpr uint32_t MAX_SPLIT_EP = 64;
constexpr uint32_t SLOT_BYTES = 512;
constexpr uint32_t GROUP_BYTES = MAX_CORES * SLOT_BYTES;
constexpr uint32_t OUT_SLOTS = 2 * MAX_CORES;

constexpr uint64_t FLAG_BASE = 280 * 1024;
constexpr uint64_t ACK_BASE = FLAG_BASE + MAX_GROUPS * GROUP_BYTES;
constexpr uint64_t OUT_BASE = ACK_BASE + MAX_CORES * SLOT_BYTES;
constexpr uint64_t END_OFFSET = OUT_BASE + OUT_SLOTS * SLOT_BYTES;

static_assert(FLAG_BASE % SLOT_BYTES == 0);
static_assert(ACK_BASE == 472 * 1024 && OUT_BASE == 484 * 1024 && END_OFFSET == 508 * 1024);
} // namespace FdmRecvState

namespace FdmSendDone {
// One 32B cell per consumer. The last producer also writes the currentM publish row.
constexpr uint64_t TABLE_OFFSET = 992 * 1024;
constexpr uint32_t CELLS_PER_ROW = FdmRecvState::MAX_CORES;
constexpr uint32_t ROW_STRIDE = CELLS_PER_ROW * 32 / sizeof(int32_t);
constexpr uint32_t PUBLISH_ROW_INDEX = FdmRecvState::MAX_CORES;
constexpr uint32_t TABLE_INTS = (PUBLISH_ROW_INDEX + 1) * ROW_STRIDE;
static_assert(TABLE_OFFSET + TABLE_INTS * sizeof(int32_t) <= 1024 * 1024);
} // namespace FdmSendDone
} // namespace Cam
