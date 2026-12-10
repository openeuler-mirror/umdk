/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 * Description: realize qbuf pool function
 * Create: 2025-7-26
 * Note:
 * History: 2025-7-26
 */

#include <pthread.h>
#include <sched.h>
#include <malloc.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <time.h>
#include <execinfo.h>

#include "umq_dfx_api.h"
#include "umq_errno.h"
#include "umq_huge_qbuf_pool.h"
#include "umq_rx_qbuf_pool.h"
#include "umq_tiny_qbuf_pool.h"
#include "umq_vlog.h"
#include "umq_qbuf_pool.h"
#ifndef UMQ_QBUF_DEBUG
#undef UMQ_VLOG_DEBUG
#define UMQ_VLOG_DEBUG(__type, __format, ...) ((void)0)
#define UMQ_VLOG_SUMMARY(__type, __format, ...) ((void)0)
#pragma GCC diagnostic ignored "-Wunused-variable"
#else
#define UMQ_VLOG_DEBUG_ORIG(__type, __format, ...) \
    UTIL_VLOG(umq_get_log_ctx(), UTIL_VLOG_LEVEL_DEBUG, __type, __format, ##__VA_ARGS__)
#undef UMQ_VLOG_DEBUG
#define UMQ_VLOG_DEBUG(__type, __format, ...) \
    do { if (qbuf_debug_on()) UMQ_VLOG_DEBUG_ORIG(__type, __format, ##__VA_ARGS__); } while (0)
#define UMQ_VLOG_SUMMARY(__type, __format, ...) \
    do { if (qbuf_debug_on()) UMQ_VLOG_INFO(__type, __format, ##__VA_ARGS__); } while (0)
#endif
#include "urpc_list.h"
#include "urpc_thread_closure.h"
#include "urpc_util.h"

#define QBUF_POOL_TLS_MAX (2048)        // max count of thread local buffer storage
#define QBUF_POOL_BATCH_CNT (64)        // batch size when fetch from global or return to global
#define QBUF_POOL_SHRINK_THRESHOLD (64) // self-driven shrink threshold: N/4 >= this value (N >= 256)
#define QBUF_POOL_SELF_SHRINK_RATIO (4) // adaptive shrink ratio(1/4)

#define QBUF_POOL_SHRINK_FREE_RATIO_PCT (80) // with_data shrink admission: post-shrink free ratio floor, in pct
#define QBUF_WALL_TIME_BUF_SIZE 24     // "HH:MM:SS.uuuuuu" + null terminator

#define QBUF_POOL_DEFAULT_EXPANSION_MEM_SIZE (2ULL * 1024 * 1024 * 1024)
#define QBUF_POOL_EXPANSION_SIZE_RAMP_0 (8ULL * 1024 * 1024)
#define QBUF_POOL_EXPANSION_THRESHOLD_MEM_CAP (32ULL * 1024 * 1024) // per-SC cap of expand threshold (in bytes)
#define QBUF_POOL_MEM_SIZE_MAX (6ULL * 1024 * 1024 * 1024)
#define QBUF_POOL_CHECK_ASYNC_PERIOD_US (1000)
#define QBUF_POOL_WITH_ASYNC_EXIT_TIMEOUT_S (60)
#define QBUF_MEMALIGN_SIZE (2ULL * 1024 * 1024)

#define QBUF_POOL_SHRINK_DECAY_SLICE_MS (100) // decay sleep slice: bounds pthread_join wait in uninit
#define QBUF_POOL_SHRINK_DECAY_MS_MAX (1800000) // decay window upper bound: 30min (aligns with ubsocket env)
#define QBUF_POOL_SHRINK_DECAY_MS_DEFAULT (300000) // fallback decay: 5min (aligns with ubsocket default)
/* Linux pthread_setname_np caps names at 16 bytes including the NUL terminator. */
#define QBUF_POOL_THREAD_NAME_MAX (16)

// Magic-number replacements (G.CNS.02)
#define QBUF_LAT_NS_PER_US (1000.0)          // ns -> us conversion factor
#define QBUF_BYTES_PER_MB (1024.0 * 1024.0)  // bytes per MB for human-readable sizes
#define QBUF_POOL_PERCENT_SCALE (100.0)       // percentage scale (e.g. 50.0% = value * 100.0 / total)
#define QBUF_POOL_EXPANSION_THRESHOLD_DENOM (100)  // expansion_threshold is a percentage (0-100)
#define QBUF_POOL_MIN_EXP_BLK_CNT (1)         // min expansion block count (avoid 0 when size > expansion_size)
#define QBUF_POOL_TLS_EXPAND_DEPTH_DIVISOR (2) // default expand pool depth = tls_qbuf_pool_depth / 2
#define QBUF_DBG_LC_PATH_ESCAPE (3)          // lifecycle path index: escape (see qbuf_lc_labels)
#define QBUF_POOL_MEMPOOL_ID_INVALID (0xFFFFU) // sentinel mempool_id when no buffer present
#define QBUF_BACKTRACE_FRAMES_MAX (32)       // max frames captured by backtrace()

typedef struct qbuf_expansion_pool_slot {
    urpc_list_t node;    // linkage in exp_pool.slot_list
    uint32_t slot_id;    // global id (0-indexed, mapped to mempool_id = slot_id + QBUF_POOL_EXP_SLOT_ID_MIN)
    uint32_t size_class; // which size_class this slot serves (UMQ_QBUF_SIZE_CLASS_MAX = without_data)
    void *buffer;
    void *header_buffer;
    uint64_t total_buf_size;

    uint64_t total_block_cnt;
    uint64_t free_block_cnt;
    umq_buf_list_t free_block_list;
    bool shrink_pending; // true if shrink task already pushed, prevents duplicate push
    uint64_t timing_memalign_us;  // memalign cost
    uint64_t timing_madvise_us;   // madvise cost
    uint64_t timing_touch_us;     // page touch cost
    uint64_t timing_urma_reg_us;  // urma register cost
} qbuf_expansion_pool_slot_t;

typedef struct local_qbuf_pool {
    urpc_list_t tls_node;
    bool inited;
    local_block_pool_t block_pool;
    local_qbuf_pool_stats_t stats;
} local_qbuf_pool_t;

typedef struct async_shrink_pool_param {
    urpc_list_t node;
    uint32_t slot_id;
    bool with_data;
    uint32_t sc;
    uint64_t push_time_ns;
} async_shrink_pool_param_t;

typedef struct async_shrink_pool_param_list {
    urpc_list_t head;
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    bool stop;
} async_shrink_pool_task_list_t;

/* Neutral alias: the same head+mutex+cond+stop queue type also backs the
 * per-pool resident expand thread (expand_task_list below). */
typedef async_shrink_pool_task_list_t qbuf_task_list_t;

typedef struct expansion_qbuf_pool {
    bool inited;
    pthread_spinlock_t expansion_pool_lock;
    volatile uint32_t is_expanding;
    volatile uint32_t last_expand_failed;
    pthread_t shrink_thread;
    bool shrink_thread_created;
    pthread_t expand_thread; /* dedicated resident expand worker of this pool */
    bool expand_thread_created;
    uint64_t trigger_expand_block_num;
    uint32_t expansion_block_count;
    uint32_t expansion_count;
    uint32_t partial_slot_count; // DFX: slots with 0 < free_block_cnt < total_block_cnt
    urpc_list_t slot_list;       // linked list of slots (replaces exp_slot_list array)
    uint32_t slot_count;         // number of slots in slot_list
    uint64_t exp_total_block_num;
    uint64_t exp_total_capacity;
    async_shrink_pool_task_list_t shrink_task_list;
    qbuf_task_list_t expand_task_list; /* same queue type, serves expand_thread */
    uint64_t total_expansion_count;
    uint64_t sync_expansion_count;   // expansion in alloc hot path (caller blocked)
    uint64_t async_expansion_count;  // expansion by background prefill
    uint64_t total_shrink_count;
    uint64_t sub_slot_blk_count;
    uint64_t sub_slot_count;
    uint64_t sub_slot_data_buf_size;
    umq_dfx_timing_stats_t fetch_timing;
} qbuf_expansion_pool_t;

/* Task pushed by the alloc hot path and executed by the pool's dedicated
 * resident expand thread (mirrors the per-pool shrink thread design: one
 * worker per expansion pool, so simultaneous expansions of different pools
 * run in parallel with no cross-pool head-of-line blocking). Per-pool
 * is_expanding single-flight bounds each queue to at most one task. */
typedef struct async_expand_pool_param {
    urpc_list_t node;
    bool with_data;
    uint32_t sc;
    uint64_t g_buf_cnt;
    bool sync_wait; // true: caller blocks in umq_qbuf_wait_expansion_done (DFX sync classification)
} async_expand_pool_param_t;

/* Entry of the per-pool resident expand thread (arg = qbuf_expansion_pool_t*).
 * Replaces the previous pthread_create-per-expansion model: thread creation
 * cost (clone + 8MB stack VMA churn) is off the alloc hot path; producers now
 * just push a task and signal the pool's condvar. */
static void *async_expand_global_pool_callback(void *arg);

// FLAT qbuf_pool_t (no base substruct): the test includes this file directly and accesses
// g_qbuf_pool.block_pool[sc], g_qbuf_pool.tls_qbuf_pool_depth, etc. without .base. indirection.
// qbuf_pool_base_t in base.h is kept for tiny/huge/shm pools (single-level, use [0]).
typedef struct qbuf_pool {
    bool inited;
    void *data_buffer;
    void *header_buffer;
    void *ext_header_buffer;
    uint64_t total_size;

    uint32_t size_class_count;
    uint32_t block_sizes[UMQ_QBUF_SIZE_CLASS_MAX];
    char *data_region_start[UMQ_QBUF_SIZE_CLASS_MAX];
    char *data_region_end[UMQ_QBUF_SIZE_CLASS_MAX];
    char *header_region_start[UMQ_QBUF_SIZE_CLASS_MAX];
    uint64_t per_sc_block_counts[UMQ_QBUF_SIZE_CLASS_MAX];
    uint32_t headroom_size;
    uint32_t data_size;

    uint64_t total_block_num;
    umq_buf_mode_t mode;

    global_block_pool_t block_pool[UMQ_QBUF_SIZE_CLASS_MAX];

    uint64_t expansion_mem_size_max;
    volatile uint64_t exp_total_mem_pool_size;
    uint64_t expansion_size;
    uint32_t expansion_threshold;
    mempool_segment_ops_t seg_ops;
    qbuf_expansion_pool_t exp_pool_with_data[UMQ_QBUF_SIZE_CLASS_MAX];
    qbuf_expansion_pool_t exp_pool_without_data;

    uint64_t tls_qbuf_pool_depth;
    uint64_t tls_expand_qbuf_pool_depth;
    uint64_t per_sc_tls_qbuf_pool_depth[UMQ_QBUF_SIZE_CLASS_MAX];

    bool disable_scale_cap;
    bool disable_malloc_escape;
    uint32_t shrink_decay_ms;
    // per-SC cumulative alloc/free counters (atomic, for DFX leak analysis)
    volatile uint64_t alloc_count[UMQ_QBUF_SIZE_CLASS_MAX];
    volatile uint64_t free_count[UMQ_QBUF_SIZE_CLASS_MAX];
    // per-SC historical max outstanding (alloc - free high-water mark)
    volatile uint64_t outstanding_max[UMQ_QBUF_SIZE_CLASS_MAX];
    // without_data cumulative alloc/free counters (single pool, no per-SC split)
    volatile uint64_t nodata_alloc_count;
    volatile uint64_t nodata_free_count;
    volatile uint64_t nodata_outstanding_max;
} qbuf_pool_t;

static qbuf_pool_t g_qbuf_pool = {0};

/*
 * Get current wall-clock time as a human-readable string "HH:MM:SS.uuuuuu".
 * Uses CLOCK_REALTIME for display purposes only.
 *
 * @param buf  output buffer for formatted time string
 * @param size size of buf, must be >= QBUF_WALL_TIME_BUF_SIZE
 */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-truncation"
static void fmt_wall_time(char *buf, size_t size)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm_val;
    (void)localtime_r(&ts.tv_sec, &tm_val);
    (void)snprintf(buf, size, "%02d:%02d:%02d.%06ld",
                   tm_val.tm_hour, tm_val.tm_min, tm_val.tm_sec, ts.tv_nsec / NS_PER_US);
}
#pragma GCC diagnostic pop

/*
 * Get monotonic time in nanoseconds for elapsed calculation.
 * CLOCK_MONOTONIC is immune to NTP step/settimeofday adjustments.
 */
static uint64_t get_monotonic_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * NS_PER_SEC + (uint64_t)ts.tv_nsec;
}

/* ---------- exp_addr lock-free lookup (per-slot-id atomic entries) ---------- */

#define EXP_ADDR_ARR_CAPACITY QBUF_POOL_EXP_SLOT_TABLE_SIZE

/*
 * Flat array indexed by slot_id for lock-free data_to_head.
 *
 * Zero dynamic allocation — statically embedded (BSS). Zero leak.
 *
 * Expand: atomically writes buf_start/buf_end/blk_size/sub_data_size at
 *   g_exp_addr[slot->slot_id]. No lock needed — the slot_id is freshly
 *   allocated and not yet visible to any reader.
 * Shrink: atomically writes buf_start=0 at g_exp_addr[slot_id]. Readers
 *   see buf_start==0 and skip the entry. The shrink invariant guarantees
 *   no reader's data pointer falls in the shrunk slot's range.
 * Lookup: linear scan all entries, atomic-load buf_start; skip if 0;
 *   atomic-load buf_end, compare. On hit, use embedded blk_size /
 *   sub_data_size to compute header address — no external lookup needed.
 *
 * Each field is independently atomic (uintptr_t / uint64_t are 64-bit
 * aligned, stores are atomic on aarch64). A reader may see a partially
 * updated entry during expand, but buf_start is written last (visibility
 * gate): if buf_start is non-zero, the rest of the entry is fully written.
 * During shrink, buf_start is cleared first: readers who see non-zero
 * buf_start still see valid buf_end.
 */
typedef struct exp_addr_entry {
    volatile uintptr_t buf_start;    /* slot->buffer; 0 = empty (shrunk) */
    volatile uintptr_t buf_end;      /* slot->header_buffer */
    volatile uint32_t blk_size;      /* block size for this slot's size_class */
    volatile uint32_t sub_data_size; /* sub_slot_data_buf_size (low 32 bits, see below) */
} exp_addr_entry_t;

static exp_addr_entry_t g_exp_addr[EXP_ADDR_ARR_CAPACITY];

/* On expand: atomically populate entry at slot_id. */
static void exp_addr_add(qbuf_expansion_pool_slot_t *slot, uint32_t sc)
{
    exp_addr_entry_t *e = &g_exp_addr[slot->slot_id];
    uint64_t sub_data = g_qbuf_pool.exp_pool_with_data[sc].sub_slot_data_buf_size;
    e->blk_size = g_qbuf_pool.block_sizes[sc];
    e->sub_data_size = (uint32_t)sub_data;
    e->buf_end = (uintptr_t)slot->header_buffer;
    /* Write buf_start last — non-zero buf_start is the visibility gate */
    __atomic_store_n(&e->buf_start, (uintptr_t)slot->buffer, __ATOMIC_RELEASE);
}

/* On shrink: atomically clear entry at slot_id. */
static void exp_addr_remove(uint32_t slot_id)
{
    exp_addr_entry_t *e = &g_exp_addr[slot_id];
    /* Clear buf_start first — readers seeing 0 will skip this entry */
    __atomic_store_n(&e->buf_start, 0, __ATOMIC_RELEASE);
}

/*
 * Lock-free linear scan: find the slot whose [buf_start, buf_end) contains addr.
 * Returns true on hit, with blk_size and sub_data_size via out params.
 */
static ALWAYS_INLINE bool exp_addr_lookup(uintptr_t addr, uint32_t *out_blk_size,
                                          uint32_t *out_sub_data_size)
{
    for (uint32_t i = 0; i < EXP_ADDR_ARR_CAPACITY; i++) {
        uintptr_t bs = __atomic_load_n(&g_exp_addr[i].buf_start, __ATOMIC_ACQUIRE);
        if (bs == 0) {
            continue;
        }
        uintptr_t be = __atomic_load_n(&g_exp_addr[i].buf_end, __ATOMIC_RELAXED);
        if (addr >= bs && addr < be) {
            *out_blk_size = g_exp_addr[i].blk_size;
            *out_sub_data_size = g_exp_addr[i].sub_data_size;
            return true;
        }
    }
    return false;
}

/* DFX final report on pool uninit */
#define QBUF_DFX_BUF_SIZE (32 * 1024)
#define QBUF_DFX_LINE_MAX 900
#define QBUF_DFX_CHUNK_EXTRA 64

static void qbuf_dfx_log_lines(const char *prefix, const char *buf, int len)
{
    UMQ_VLOG_INFO(VLOG_UMQ, "\n%s\n", prefix);
    int pos = 0;
    int seg_no = 0;
    char *chunk = (char *)malloc(QBUF_DFX_LINE_MAX + QBUF_DFX_CHUNK_EXTRA);
    if (chunk == NULL) {
        return;
    }
    while (pos < len) {
        int chunk_len = 1;
        chunk[0] = '\n';
        while (pos < len && chunk_len < QBUF_DFX_LINE_MAX) {
            int line_end = pos;
            while (line_end < len && buf[line_end] != '\n') {
                line_end++;
            }
            if (line_end < len) {
                line_end++;
            }
            int line_len = line_end - pos;
            if (chunk_len + line_len > QBUF_DFX_LINE_MAX && chunk_len > 1) {
                break;
            }
            (void)memcpy(chunk + chunk_len, buf + pos, (size_t)line_len);
            chunk_len += line_len;
            pos = line_end;
        }
        chunk[chunk_len] = '\0';
        seg_no++;
        UMQ_VLOG_INFO(VLOG_UMQ, "%s [%d]\n%s", prefix, seg_no, chunk + 1);
    }
    free(chunk);
}

static int qbuf_pool_stats_dump(char *pool_buf, uint32_t size)
{
    umq_qbuf_pool_stats_t *pool_stats = (umq_qbuf_pool_stats_t *)malloc(sizeof(umq_qbuf_pool_stats_t));
    if (pool_stats == NULL) {
        return -UMQ_ERR_ENOMEM;
    }
    memset(pool_stats, 0, sizeof(umq_qbuf_pool_stats_t));
    umq_qbuf_pool_info_get(pool_stats);
    umq_tiny_qbuf_pool_info_get(pool_stats);
    umq_huge_qbuf_pool_info_get(pool_stats);

    int ret = umq_qbuf_pool_stats_to_str(pool_stats, pool_buf, (int)size);
    free(pool_stats);
    return ret;
}

static void qbuf_dfx_print_once(void)
{
    if (!g_qbuf_pool.inited) {
        return;
    }

    char *pool_buf = (char *)malloc(QBUF_DFX_BUF_SIZE);
    if (pool_buf == NULL) {
        return;
    }

    int ret = qbuf_pool_stats_dump(pool_buf, QBUF_DFX_BUF_SIZE);
    if (ret > 0) {
        qbuf_dfx_log_lines("[UMQ DFX] qbuf pool final report", pool_buf, ret);
    }
    free(pool_buf);
}

void umq_qbuf_dfx_print_final(void)
{
    qbuf_dfx_print_once();
}

static __thread local_qbuf_pool_t g_thread_cache = {0};
static uint8_t g_umq_qbuf_size_pow_small = UMQ_QBUF_SIZE_POW_4K;

static urpc_list_t g_tls_register_head;
static pthread_spinlock_t g_tls_stats_lock;

// multi-level: with_data and without_data both use count-based caps (per-SC for with_data).
// g_total_local_cap_with_data_cnt[sc]: sum of all threads' capacity_with_data[sc] (with_data global cap tracker).
// g_total_local_cap_without_data: sum of all threads' capacity_without_data (without_data global cap tracker).
static volatile uint64_t g_total_local_cap_with_data_cnt[UMQ_QBUF_SIZE_CLASS_MAX] = {0};
static volatile uint64_t g_total_local_cap_without_data = 0;

static volatile uint64_t g_escape_buf_cnt[UMQ_QBUF_SIZE_CLASS_MAX] = {0};

/* Escape buf address registry: tracks every live escape buf's
 * [buf_data, buf_data + blk_size) range so escape_data_to_head() can locate
 * the owning umq_buf_t from any in-buf pointer (block start OR +k offset).
 * Per-SC 64-bucket hash table with per-SC mutex. */
#define ESCAPE_REGISTRY_HASH_BUCKETS 64

typedef struct escape_buf_node {
    umq_buf_t              *qbuf;
    char                   *buf_data;
    uint32_t                blk_size;
    struct escape_buf_node *next;
} escape_buf_node_t;

static escape_buf_node_t *g_escape_registry[UMQ_QBUF_SIZE_CLASS_MAX][ESCAPE_REGISTRY_HASH_BUCKETS];
static util_external_mutex_lock *g_escape_registry_lock[UMQ_QBUF_SIZE_CLASS_MAX];

static int  escape_registry_init(void);
static void escape_registry_uninit(void);

static inline bool any_escape_buf_exists(void)
{
    uint32_t sc_count = g_qbuf_pool.size_class_count;
    for (uint32_t i = 0; i < UMQ_QBUF_SIZE_CLASS_MAX && i < sc_count; i++) {
        if (__atomic_load_n(&g_escape_buf_cnt[i], __ATOMIC_RELAXED) != 0) {
            return true;
        }
    }
    return false;
}

#define QBUF_POOL_TLS_QBUF_POOL_DEPTH (QBUF_POOL_INITIAL_NODATA_BUF_CNT)

static inline uint32_t umq_qbuf_pool_tls_depth(void)
{
    return QBUF_POOL_TLS_QBUF_POOL_DEPTH;
}

// ===== QBUF DEBUG STATS =====
// Debug statistics for multi-sc qbuf pool observability.
// Default OFF (g_qbuf_debug_enabled=0, log level=INFO). Enable at runtime:
//   - umq_qbuf_set_debug(1)   -- sets debug flag + lowers log level to DEBUG
//   - env UMQ_QBUF_DEBUG=1    -- auto-enables at pool init
// When OFF: hot-path counter accumulation is skipped via qbuf_debug_on() guard;
//           UMQ_VLOG_DEBUG messages are dropped by log-level gate. Zero overhead.
// When ON:  counters are non-atomic (approximate, per-thread interleaving is ok
//           for trend analysis); summary printed every QBUF_DBG_SUMMARY_INTERVAL allocs.
typedef struct qbuf_debug_stats {
    // alloc path breakdown (with_data / without_data)
    uint64_t alloc_with_data_tls_hit;         // TLS per-sc cache hit
    uint64_t alloc_with_data_fetch_global;    // batch fetch from global pool
    uint64_t alloc_with_data_fetch_expansion; // batch fetch from expansion pool
    uint64_t alloc_with_data_escape;          // fallback: borrow from larger sc
    uint64_t alloc_with_data_fetch_fail;      // all sources exhausted

    uint64_t alloc_nodata_tls_hit;
    uint64_t alloc_nodata_fetch_global;
    uint64_t alloc_nodata_fetch_expansion;
    uint64_t alloc_nodata_fetch_fail;

    // pool expand/shrink (sync = caller thread; async = background thread)
    uint64_t expand_with_data_sync;
    uint64_t expand_with_data_async;
    uint64_t expand_without_data_sync;
    uint64_t expand_without_data_async;

    // global pool shrink (reclaim buffers to system)
    uint64_t shrink_with_data;
    uint64_t shrink_without_data;

    // free path
    uint64_t free_with_data;
    uint64_t free_without_data;

    // self-shrink (thread returns its own overage directly)
    uint64_t self_shrink_with_data;
    uint64_t self_shrink_without_data;

    // per-size-class alloc distribution (with_data only)
    uint64_t alloc_with_data_by_sc[UMQ_QBUF_SIZE_CLASS_MAX];
    uint64_t alloc_with_data_bytes_by_sc[UMQ_QBUF_SIZE_CLASS_MAX];
    // alloc/free timing (nanoseconds)
    uint64_t alloc_ns_total;
    uint64_t alloc_ns_max;
    uint64_t alloc_count;
    uint64_t free_ns_total;
    uint64_t free_ns_max;
    uint64_t free_count;
    // latency histogram buckets (7 buckets)
#define QBUF_LAT_BUCKETS 8
    // alloc latency: <100ns, 100ns-1us, 1-5us, 5-10us, 10-100us, 100us-1ms, 1-10ms, >10ms
    uint64_t alloc_lat[QBUF_LAT_BUCKETS];
    // free latency: same buckets (8 buckets)
    uint64_t free_lat[QBUF_LAT_BUCKETS];
    // per-lifecycle-path timing (alloc only)
#define QBUF_LC_PATHS 4  // TLS_hit, fetch_global, fetch_expansion, escape
    uint64_t alloc_lc_count[QBUF_LC_PATHS];      // call count per path
    uint64_t alloc_lc_ns_total[QBUF_LC_PATHS];   // cumulative ns per path
    uint64_t alloc_lc_ns_max[QBUF_LC_PATHS];     // max ns per path
    // per-size-class timing (alloc only, with_data)
    uint64_t alloc_sc_count[UMQ_QBUF_SIZE_CLASS_MAX];
    uint64_t free_sc_count[UMQ_QBUF_SIZE_CLASS_MAX];  // per-sc cumulative free count (with_data)
    uint64_t alloc_sc_ns_total[UMQ_QBUF_SIZE_CLASS_MAX];
    uint64_t alloc_sc_ns_max[UMQ_QBUF_SIZE_CLASS_MAX];
} qbuf_debug_stats_t;

static inline uint64_t qbuf_mono_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

// Map nanosecond latency to histogram bucket index.
// Buckets: [0,100ns) [100ns,1us) [1us,10us) [10us,100us) [100us,1ms) [1ms,10ms) [10ms,+inf)
#define QBUF_LAT_BUCKET_UNDER_100NS    0
#define QBUF_LAT_BUCKET_100NS_TO_1US   1
#define QBUF_LAT_BUCKET_1US_TO_5US     2
#define QBUF_LAT_BUCKET_5US_TO_10US    3
#define QBUF_LAT_BUCKET_10US_TO_100US  4
#define QBUF_LAT_BUCKET_100US_TO_1MS   5
#define QBUF_LAT_BUCKET_1MS_TO_10MS    6
#define QBUF_LAT_BUCKET_OVER_10MS      7
static inline int qbuf_lat_bucket(uint64_t ns)
{
    if (ns < 100ULL) {
        return QBUF_LAT_BUCKET_UNDER_100NS;
    }
    if (ns < 1000ULL) {
        return QBUF_LAT_BUCKET_100NS_TO_1US;
    }
    if (ns < 5000ULL) {
        return QBUF_LAT_BUCKET_1US_TO_5US;
    }
    if (ns < 10000ULL) {
        return QBUF_LAT_BUCKET_5US_TO_10US;
    }
    if (ns < 100000ULL) {
        return QBUF_LAT_BUCKET_10US_TO_100US;
    }
    if (ns < 1000000ULL) {
        return QBUF_LAT_BUCKET_100US_TO_1MS;
    }
    if (ns < 10000000ULL) {
        return QBUF_LAT_BUCKET_1MS_TO_10MS;
    }
    return QBUF_LAT_BUCKET_OVER_10MS;
}

static const char *qbuf_lat_labels[QBUF_LAT_BUCKETS] = {
    "<0.1us", "0.1-1us", "1-5us", "5-10us", "10-100us", "100us-1ms", "1-10ms", ">10ms"
};
static const char *qbuf_lc_labels[QBUF_LC_PATHS] = {
    "TLS_hit", "fetch_global", "fetch_expansion", "escape"
};

static qbuf_debug_stats_t g_dbg_stats = {0};
static __thread bool g_dfx_in_async_expand = false; // mark current thread is in async expand path
__thread bool g_dbg_expansion_happened = false; // per-thread expansion path flag
static volatile uint64_t g_dbg_alloc_count = 0;     // total allocs for summary interval
#define QBUF_DBG_SUMMARY_INTERVAL 10000             // print summary every N allocs

int g_qbuf_debug_enabled = 0;
// Check if debug mode is on. Guarded by qbuf_debug_on() to skip overhead when off.
// When UMQ_QBUF_DEBUG is defined, qbuf_debug_on() is provided by umq_qbuf_pool_base.h.
#ifndef UMQ_QBUF_DEBUG
static inline bool qbuf_debug_on(void) { return false; }
#endif

#ifdef UMQ_QBUF_DEBUG
__attribute__((noinline, cold)) static void qbuf_dbg_record_alloc_nodata(uint64_t _t0)
{
    int _lc = g_dbg_expansion_happened ? 2 : 1;
    uint64_t _dt = qbuf_mono_ns() - _t0;
    g_dbg_stats.alloc_ns_total += _dt;
    g_dbg_stats.alloc_count++;
    g_dbg_stats.alloc_lat[qbuf_lat_bucket(_dt)]++;
    g_dbg_stats.alloc_lc_count[_lc]++;
    g_dbg_stats.alloc_lc_ns_total[_lc] += _dt;
    if (_dt > g_dbg_stats.alloc_lc_ns_max[_lc]) {
        g_dbg_stats.alloc_lc_ns_max[_lc] = _dt;
    }
    if (_dt > g_dbg_stats.alloc_ns_max) {
        g_dbg_stats.alloc_ns_max = _dt;
    }
}

__attribute__((noinline, cold)) static void qbuf_dbg_record_alloc_data(uint64_t _t0, uint32_t sc)
{
    int _lc = g_dbg_expansion_happened ? 2 : 1;
    uint64_t _dt = qbuf_mono_ns() - _t0;
    g_dbg_stats.alloc_ns_total += _dt;
    g_dbg_stats.alloc_count++;
    g_dbg_stats.alloc_lat[qbuf_lat_bucket(_dt)]++;
    g_dbg_stats.alloc_lc_count[_lc]++;
    g_dbg_stats.alloc_lc_ns_total[_lc] += _dt;
    if (_dt > g_dbg_stats.alloc_lc_ns_max[_lc]) {
        g_dbg_stats.alloc_lc_ns_max[_lc] = _dt;
    }
    if (_dt > g_dbg_stats.alloc_ns_max) {
        g_dbg_stats.alloc_ns_max = _dt;
    }
    g_dbg_stats.alloc_sc_count[sc]++;
    g_dbg_stats.alloc_sc_ns_total[sc] += _dt;
    if (_dt > g_dbg_stats.alloc_sc_ns_max[sc]) {
        g_dbg_stats.alloc_sc_ns_max[sc] = _dt;
    }
}

__attribute__((noinline, cold)) static void qbuf_dbg_record_alloc_escape(uint64_t _t0)
{
    uint64_t _dt = qbuf_mono_ns() - _t0;
    g_dbg_stats.alloc_ns_total += _dt;
    g_dbg_stats.alloc_count++;
    g_dbg_stats.alloc_lat[qbuf_lat_bucket(_dt)]++;
    g_dbg_stats.alloc_lc_count[QBUF_DBG_LC_PATH_ESCAPE]++;
    g_dbg_stats.alloc_lc_ns_total[QBUF_DBG_LC_PATH_ESCAPE] += _dt;
    if (_dt > g_dbg_stats.alloc_lc_ns_max[QBUF_DBG_LC_PATH_ESCAPE]) {
        g_dbg_stats.alloc_lc_ns_max[QBUF_DBG_LC_PATH_ESCAPE] = _dt;
    }
    if (_dt > g_dbg_stats.alloc_ns_max) {
        g_dbg_stats.alloc_ns_max = _dt;
    }
}

__attribute__((noinline, cold)) static void qbuf_dbg_record_free(uint64_t _t0)
{
    uint64_t _dt = qbuf_mono_ns() - _t0;
    g_dbg_stats.free_ns_total += _dt;
    g_dbg_stats.free_count++;
    g_dbg_stats.free_lat[qbuf_lat_bucket(_dt)]++;
    if (_dt > g_dbg_stats.free_ns_max) {
        g_dbg_stats.free_ns_max = _dt;
    }
}
#endif

// Toggle debug mode: sets flag + adjusts UMQ log level accordingly.
// No recompilation needed; safe to call from any thread at any time.
void umq_qbuf_set_debug(int enable)
{
    __atomic_store_n(&g_qbuf_debug_enabled, enable ? 1 : 0, __ATOMIC_RELEASE);
    umq_get_log_config()->ctx.level = enable ? UTIL_VLOG_LEVEL_DEBUG : UTIL_VLOG_LEVEL_INFO;
    UMQ_VLOG_INFO(VLOG_UMQ, "qbuf debug %s (env UMQ_QBUF_DEBUG=1 to enable at startup)\n",
                  enable ? "ENABLED" : "DISABLED");
}

static void qbuf_dbg_print_summary(void)
{
    if (!qbuf_debug_on()) {
        return;
    }
    uint64_t wd_total = g_dbg_stats.alloc_with_data_tls_hit + g_dbg_stats.alloc_with_data_fetch_global +
                        g_dbg_stats.alloc_with_data_fetch_expansion + g_dbg_stats.alloc_with_data_escape +
                        g_dbg_stats.alloc_with_data_fetch_fail;
    uint64_t nd_total = g_dbg_stats.alloc_nodata_tls_hit + g_dbg_stats.alloc_nodata_fetch_global +
                        g_dbg_stats.alloc_nodata_fetch_expansion + g_dbg_stats.alloc_nodata_fetch_fail;

    UMQ_VLOG_SUMMARY(VLOG_UMQ, "=== ALLOC HIT SUMMARY (after %llu allocs) ===\n",
                   (unsigned long long)__atomic_load_n(&g_dbg_alloc_count, __ATOMIC_RELAXED));
    UMQ_VLOG_SUMMARY(VLOG_UMQ,
                   "with_data total=%llu: TLS_hit=%llu(%.1f%%) fetch_global=%llu(%.1f%%) "
                   "fetch_expansion=%llu(%.1f%%) escape=%llu(%.1f%%) fail=%llu(%.1f%%)\n",
                   (unsigned long long)wd_total, (unsigned long long)g_dbg_stats.alloc_with_data_tls_hit,
                   wd_total ? QBUF_POOL_PERCENT_SCALE * g_dbg_stats.alloc_with_data_tls_hit / wd_total : 0,
                   (unsigned long long)g_dbg_stats.alloc_with_data_fetch_global,
                   wd_total ? QBUF_POOL_PERCENT_SCALE * g_dbg_stats.alloc_with_data_fetch_global / wd_total : 0,
                   (unsigned long long)g_dbg_stats.alloc_with_data_fetch_expansion,
                   wd_total ? QBUF_POOL_PERCENT_SCALE * g_dbg_stats.alloc_with_data_fetch_expansion / wd_total : 0,
                   (unsigned long long)g_dbg_stats.alloc_with_data_escape,
                   wd_total ? QBUF_POOL_PERCENT_SCALE * g_dbg_stats.alloc_with_data_escape / wd_total : 0,
                   (unsigned long long)g_dbg_stats.alloc_with_data_fetch_fail,
                   wd_total ? QBUF_POOL_PERCENT_SCALE * g_dbg_stats.alloc_with_data_fetch_fail / wd_total : 0);

    UMQ_VLOG_SUMMARY(VLOG_UMQ,
                   "without_data total=%llu: TLS_hit=%llu(%.1f%%) fetch_global=%llu(%.1f%%) "
                   "fetch_expansion=%llu(%.1f%%) fail=%llu(%.1f%%)\n",
                   (unsigned long long)nd_total, (unsigned long long)g_dbg_stats.alloc_nodata_tls_hit,
                   nd_total ? QBUF_POOL_PERCENT_SCALE * g_dbg_stats.alloc_nodata_tls_hit / nd_total : 0,
                   (unsigned long long)g_dbg_stats.alloc_nodata_fetch_global,
                   nd_total ? QBUF_POOL_PERCENT_SCALE * g_dbg_stats.alloc_nodata_fetch_global / nd_total : 0,
                   (unsigned long long)g_dbg_stats.alloc_nodata_fetch_expansion,
                   nd_total ? QBUF_POOL_PERCENT_SCALE * g_dbg_stats.alloc_nodata_fetch_expansion / nd_total : 0,
                   (unsigned long long)g_dbg_stats.alloc_nodata_fetch_fail,
                   nd_total ? QBUF_POOL_PERCENT_SCALE * g_dbg_stats.alloc_nodata_fetch_fail / nd_total : 0);

    for (uint32_t i = 0; i < g_qbuf_pool.size_class_count; i++) {
        UMQ_VLOG_SUMMARY(VLOG_UMQ, "  sc=%u blk_size=%u: allocs=%llu bytes=%llu\n", i, g_qbuf_pool.block_sizes[i],
                       (unsigned long long)g_dbg_stats.alloc_with_data_by_sc[i],
                       (unsigned long long)g_dbg_stats.alloc_with_data_bytes_by_sc[i]);
    }

    UMQ_VLOG_SUMMARY(VLOG_UMQ, "expand: wd_sync=%llu wd_async=%llu nd_sync=%llu nd_async=%llu\n",
                   (unsigned long long)g_dbg_stats.expand_with_data_sync,
                   (unsigned long long)g_dbg_stats.expand_with_data_async,
                   (unsigned long long)g_dbg_stats.expand_without_data_sync,
                   (unsigned long long)g_dbg_stats.expand_without_data_async);
    UMQ_VLOG_SUMMARY(VLOG_UMQ, "shrink: wd=%llu nd=%llu self_shrink: wd=%llu nd=%llu\n",
                   (unsigned long long)g_dbg_stats.shrink_with_data,
                   (unsigned long long)g_dbg_stats.shrink_without_data,
                   (unsigned long long)g_dbg_stats.self_shrink_with_data,
                   (unsigned long long)g_dbg_stats.self_shrink_without_data);
    UMQ_VLOG_SUMMARY(VLOG_UMQ, "free: wd=%llu nd=%llu\n", (unsigned long long)g_dbg_stats.free_with_data,
                   (unsigned long long)g_dbg_stats.free_without_data);
    if (g_dbg_stats.alloc_count > 0) {
        (void)fprintf(stderr, "[UMQ TIMING] alloc timing: avg=%.1f us  max=%.1f us  count=%llu\n",
            (double)(g_dbg_stats.alloc_ns_total / g_dbg_stats.alloc_count) / QBUF_LAT_NS_PER_US,
            (double)g_dbg_stats.alloc_ns_max / QBUF_LAT_NS_PER_US,
            (unsigned long long)g_dbg_stats.alloc_count);
    }
    if (g_dbg_stats.free_count > 0) {
        (void)fprintf(stderr, "[UMQ TIMING] free timing: avg=%.1f us  max=%.1f us  count=%llu\n",
            (double)(g_dbg_stats.free_ns_total / g_dbg_stats.free_count) / QBUF_LAT_NS_PER_US,
            (double)g_dbg_stats.free_ns_max / QBUF_LAT_NS_PER_US,
            (unsigned long long)g_dbg_stats.free_count);
    }
    UMQ_VLOG_SUMMARY(VLOG_UMQ, "=== END SUMMARY ===\n");
    // latency histogram
    if (g_dbg_stats.alloc_count > 0) {
        (void)fprintf(stderr, "[UMQ TIMING] alloc latency histogram (count=%llu):\n",
            (unsigned long long)g_dbg_stats.alloc_count);
        for (int b = 0; b < QBUF_LAT_BUCKETS; b++) {
            (void)fprintf(stderr, "  %-12s: %8llu (%5.1f%%)\n", qbuf_lat_labels[b],
                (unsigned long long)g_dbg_stats.alloc_lat[b],
                QBUF_POOL_PERCENT_SCALE * g_dbg_stats.alloc_lat[b] / g_dbg_stats.alloc_count);
        }
    }
    if (g_dbg_stats.free_count > 0) {
        (void)fprintf(stderr, "[UMQ TIMING] free latency histogram (count=%llu):\n",
            (unsigned long long)g_dbg_stats.free_count);
        for (int b = 0; b < QBUF_LAT_BUCKETS; b++) {
            (void)fprintf(stderr, "  %-12s: %8llu (%5.1f%%)\n", qbuf_lat_labels[b],
                (unsigned long long)g_dbg_stats.free_lat[b],
                QBUF_POOL_PERCENT_SCALE * g_dbg_stats.free_lat[b] / g_dbg_stats.free_count);
        }
    }
    // ===== END QBUF DEBUG STATS =====
    // per lifecycle path
    (void)fprintf(stderr, "[UMQ TIMING] alloc by lifecycle path:\n");
    for (int p = 0; p < QBUF_LC_PATHS; p++) {
        uint64_t cnt = g_dbg_stats.alloc_lc_count[p];
        double avg = cnt > 0 ? (double)(g_dbg_stats.alloc_lc_ns_total[p] / cnt) / QBUF_LAT_NS_PER_US : 0.0;
        double mx = (double)g_dbg_stats.alloc_lc_ns_max[p] / QBUF_LAT_NS_PER_US;
        (void)fprintf(stderr, "  %-20s: count=%-8llu avg=%.1f us  max=%.1f us\n",
                qbuf_lc_labels[p], (unsigned long long)cnt, avg, mx);
    }
    {
        char *pool_buf = (char *)malloc(QBUF_DFX_BUF_SIZE);
        if (pool_buf == NULL) {
            return;
        }

        int ret = qbuf_pool_stats_dump(pool_buf, QBUF_DFX_BUF_SIZE);
        if (ret > 0) {
            (void)fprintf(stderr, "[UMQ TIMING] pool state:\n%s\n", pool_buf);
        }
        free(pool_buf);
    }
}
// ===== NON-POOL POINTER DIAGNOSTIC =====
// When umq_qbuf_data_to_head() is called with a pointer that does not belong to
// any normal/expansion/escape pool, log a one-shot diagnostic (pointer value,
// pool regions, call stack) to help identify the upstream caller. This catches
// use-after-free, external-memory-misroute (e.g. brpc IOBuf passing non-UB
// memory to ubsocket_iobuf_deallocate), and cross-pool misuse.
// Rate-limited to first N occurrences per process to avoid log flood.
#define QBUF_NON_POOL_PTR_LOG_LIMIT 32
static volatile uint32_t g_non_pool_ptr_log_count = 0;

void qbuf_log_non_pool_pointer(const char *caller, void *data)
{
    uint32_t n = __atomic_add_fetch(&g_non_pool_ptr_log_count, 1, __ATOMIC_RELAXED);
    if (n > QBUF_NON_POOL_PTR_LOG_LIMIT) {
        return; // rate-limited: stop printing after first N occurrences
    }

    UMQ_VLOG_ERR(VLOG_UMQ, "=== NON-POOL POINTER DETECTED (occurrence %u) ===\n", n);
    UMQ_VLOG_ERR(VLOG_UMQ,
        "Caller %s passed data, but it does not belong to any normal/tiny/expansion pool.\n",
        caller);
    UMQ_VLOG_ERR(VLOG_UMQ, "mode=%s size_class_count=%u total_block_num=%llu\n",
        g_qbuf_pool.mode == UMQ_BUF_SPLIT ? "SPLIT" : "COMBINE",
        g_qbuf_pool.size_class_count,
        (unsigned long long)g_qbuf_pool.total_block_num);
    for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
        UMQ_VLOG_ERR(VLOG_UMQ,
            "  sc=%u blk_size=%u\n",
            sc, g_qbuf_pool.block_sizes[sc]);
    }
    UMQ_VLOG_ERR(VLOG_UMQ,
        "  expansion_without_data_block_num=%llu escape_buf_cnt:\n",
        (unsigned long long)g_qbuf_pool.exp_pool_without_data.exp_total_block_num);
    for (uint32_t esc_sc = 0; esc_sc < g_qbuf_pool.size_class_count; esc_sc++) {
        uint64_t sc_cnt = __atomic_load_n(&g_escape_buf_cnt[esc_sc], __ATOMIC_RELAXED);
        if (sc_cnt > 0) {
            UMQ_VLOG_ERR(VLOG_UMQ, "  escape_buf_cnt_sc%u=%llu (blk_size=%u)\n", esc_sc,
                         (unsigned long long)sc_cnt, g_qbuf_pool.block_sizes[esc_sc]);
        }
    }

    /* Dump RX pool and tiny pool ranges */
    UMQ_VLOG_ERR(VLOG_UMQ, "  rx_pool tiny_pool_inited=%d\n",
        g_qbuf_pool.inited);

    /* Dump call stack. Build has -rdynamic (CMakeLists.txt:19) so
     * backtrace_symbols_fd will produce function names; otherwise use
     * `addr2line <binary> <addr>` to resolve. */
    void *frames[QBUF_BACKTRACE_FRAMES_MAX];
    int nframes = backtrace(frames, QBUF_BACKTRACE_FRAMES_MAX);
    if (nframes > 0) {
        UMQ_VLOG_ERR(VLOG_UMQ, "  call stack (%d frames):\n", nframes);
        backtrace_symbols_fd(frames, nframes, STDERR_FILENO);
    }
    UMQ_VLOG_ERR(VLOG_UMQ, "=== END NON-POOL POINTER DIAGNOSTIC ===\n");
}

// Global expansion pool id allocator (shared by all size_class, CAS-based, range [257, 1023))
static urpc_id_generator_t g_global_exp_id_gen;
// Lookup table: expansion slot id -> slot* (indexed by [id - QBUF_POOL_EXP_SLOT_ID_MIN])
static qbuf_expansion_pool_slot_t *g_exp_slot_table[QBUF_POOL_EXP_SLOT_TABLE_SIZE];

/*
 * Lock-free expansion slot address registry for data_to_head fast path.
 *
 * Each entry records a slot's immutable [buffer, header_buffer) address range.
 * The array is sorted by buf_start and published atomically so that
 * umq_qbuf_data_to_head_escape can do a lock-free binary search instead of
 * taking expansion_pool_lock.
 *
 * Writers (expand adds slot, shrink removes slot) rebuild the array while
 * holding expansion_pool_lock, then atomically swap the pointer+count.
 * Old arrays are intentionally leaked — expand/shrink are extremely rare
 * (process lifetime <100 events), and a grace-period-free reclaim would
 * require RCU or hazard pointers which is out of scope.
 *
 * Indexed by size_class [0..UMQ_QBUF_SIZE_CLASS_MAX], where
 * index UMQ_QBUF_SIZE_CLASS_MAX is the without_data pool.
 */

static void *g_buffer_addr = NULL;
static uint64_t g_total_len = 0;

static inline uint32_t umq_qbuf_pool_batch_cnt(void)
{
    return QBUF_POOL_BATCH_CNT;
}

static inline uint32_t umq_qbuf_pool_shrink_threshold(void)
{
    return QBUF_POOL_SHRINK_THRESHOLD;
}

// Adaptive batch count: per size_class fetch granularity.
// Adaptive batch count based on per-SC total block count.
// batch = per_sc_block_counts[sc] / QBUF_POOL_BATCH_CNT_DIVISOR(24),
// clamped to [QBUF_POOL_BATCH_CNT_MIN(4), QBUF_POOL_BATCH_CNT(64)].
// Rationale: a larger pool can afford a bigger batch to reduce global-pool lock
// contention, while a smaller pool must use a small batch to avoid draining the
// global pool in a single fetch. The MAX(64) cap bounds a single fetch to keep
// the TLS pool and global pool balanced — an uncapped batch on a large pool
// could drain the global pool in one shot.
static inline uint32_t get_batch_count(uint32_t sc)
{
    if (sc >= g_qbuf_pool.size_class_count) {
        return QBUF_POOL_BATCH_CNT_MIN;
    }

    uint64_t blk_cnt = g_qbuf_pool.per_sc_block_counts[sc];
    if (blk_cnt == 0) {
        return QBUF_POOL_BATCH_CNT_MIN;
    }

    uint32_t cnt = (uint32_t)(blk_cnt / QBUF_POOL_BATCH_CNT_DIVISOR);
    if (cnt < QBUF_POOL_BATCH_CNT_MIN) {
        cnt = QBUF_POOL_BATCH_CNT_MIN;
    } else if (cnt > QBUF_POOL_BATCH_CNT) {
        cnt = QBUF_POOL_BATCH_CNT;
    }

    return cnt;
}

// Find smallest i where block_sizes[i] >= need. If need exceeds the largest
// single block (block_sizes[count-1]), no single class fits — return
// UMQ_QBUF_SIZE_CLASS_MAX as a failure sentinel; the caller rejects the alloc
// instead of falling back to multi-block chaining. This bounds umq allocations
// to what a single pool block can hold.
static inline uint32_t select_size_class(uint32_t need)
{
    for (uint32_t i = 0; i < g_qbuf_pool.size_class_count; i++) {
        if (g_qbuf_pool.block_sizes[i] >= need) {
            return i;
        }
    }
    return UMQ_QBUF_SIZE_CLASS_MAX;
}

// Find which size_class's data_region contains buf_data; UMQ_QBUF_SIZE_CLASS_MAX if not found.
static inline uint32_t buf_data_to_size_class(void *buf_data)
{
    char *data = (char *)buf_data;
    uint32_t count = g_qbuf_pool.size_class_count;
    if (count == 0) {
        return UMQ_QBUF_SIZE_CLASS_MAX;
    }
    // Data regions are laid out in descending block_size order (larger SC at lower addresses),
    // so data_region_start[]/end[] are NOT monotonic in sc. Search every non-lazy region for one
    // that contains buf_data. count <= UMQ_QBUF_SIZE_CLASS_MAX(5), so O(count) is acceptable on
    // the data_to_head path (free/lookup, not core alloc fast path).
    for (uint32_t i = 0; i < count; i++) {
        if (g_qbuf_pool.data_region_end[i] == NULL) {
            continue;
        }
        if (data >= g_qbuf_pool.data_region_start[i] && data < g_qbuf_pool.data_region_end[i]) {
            return i;
        }
    }
    return UMQ_QBUF_SIZE_CLASS_MAX;
}

// Derive size_class index from a block's blk_size via linear scan.
// count <= UMQ_QBUF_SIZE_CLASS_MAX(5), so O(count) is acceptable on free/lookup path.
static inline uint32_t blk_size_to_sc(uint32_t blk_size)
{
    if (blk_size == 0) {
        return UMQ_QBUF_SIZE_CLASS_MAX;
    }
    for (uint32_t i = 0; i < g_qbuf_pool.size_class_count; i++) {
        if (g_qbuf_pool.block_sizes[i] == blk_size) {
            return i;
        }
    }
    return UMQ_QBUF_SIZE_CLASS_MAX;
}

static void free_expansion_pool_slot(qbuf_expansion_pool_slot_t *slot)
{
    if (slot->slot_id < QBUF_POOL_EXP_SLOT_TABLE_SIZE) {
        g_exp_slot_table[slot->slot_id] = NULL;
        exp_addr_remove(slot->slot_id);
    }
    urpc_id_generator_free(&g_global_exp_id_gen, slot->slot_id);
    /* The global id table is shared by all expansion pools. Returning an id
     * releases the "id exhausted" backoff of every pool: a with_data pool may
     * have failed only because a without_data pool held all ids, and its
     * stale last_expand_failed would strand it (async_expand_global_pool
     * short-circuits on the stale flag). Non-id failures (e.g. memory cap)
     * re-fail fast and re-set the flag on the next attempt, so no spin. */
    for (uint32_t i = 0; i < UMQ_QBUF_SIZE_CLASS_MAX; i++) {
        __atomic_store_n(&g_qbuf_pool.exp_pool_with_data[i].last_expand_failed, 0, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&g_qbuf_pool.exp_pool_without_data.last_expand_failed, 0, __ATOMIC_RELEASE);
    if (slot->buffer != NULL) {
        free(slot->buffer);
        slot->buffer = NULL;
    }
    free(slot);
}

static int alloc_expansion_pool_slot(qbuf_expansion_pool_slot_t **slot, uint32_t size_class)
{
    uint32_t id = 0;
    int ret = urpc_id_generator_alloc(&g_global_exp_id_gen, 0, &id);
    if (ret != UMQ_SUCCESS) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "failed to alloc global id, ret: %d\n", ret);
        return ret;
    }
    if (id >= QBUF_POOL_EXP_SLOT_TABLE_SIZE) {
        urpc_id_generator_free(&g_global_exp_id_gen, id);
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "global id %u exceeds table size %u\n", id, QBUF_POOL_EXP_SLOT_TABLE_SIZE);
        return -UMQ_ERR_ENOMEM;
    }
    qbuf_expansion_pool_slot_t *tmp_slot = (qbuf_expansion_pool_slot_t *)calloc(1, sizeof(qbuf_expansion_pool_slot_t));
    if (tmp_slot == NULL) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "failed to alloc qbuf_expansion_pool_slot_t\n");
        urpc_id_generator_free(&g_global_exp_id_gen, id);
        return -UMQ_ERR_ENOMEM;
    }

    tmp_slot->slot_id = id;
    tmp_slot->size_class = size_class;
    QBUF_LIST_INIT(&tmp_slot->free_block_list);

    *slot = tmp_slot;
    return UMQ_SUCCESS;
}

static ALWAYS_INLINE bool try_inc_atomic_exp_mem_size(uint64_t add_size)
{
    uint64_t before = __atomic_load_n(&g_qbuf_pool.exp_total_mem_pool_size, __ATOMIC_RELAXED);
    uint64_t sum;
    do {
        sum = before + add_size;
        if (sum > g_qbuf_pool.expansion_mem_size_max) {
            return false;
        }
    } while (!__atomic_compare_exchange_n(&g_qbuf_pool.exp_total_mem_pool_size, &before, sum, true, __ATOMIC_ACQ_REL,
                                          __ATOMIC_ACQUIRE));
    return true;
}

static void slot_uninit(bool with_data, qbuf_expansion_pool_slot_t *slot)
{
    if (with_data && g_qbuf_pool.seg_ops.unregister_seg_callback != NULL) {
        g_qbuf_pool.seg_ops.unregister_seg_callback(NULL, (uint16_t)(slot->slot_id + QBUF_POOL_EXP_SLOT_ID_MIN));
    }

    __atomic_fetch_sub(&g_qbuf_pool.exp_total_mem_pool_size, slot->total_buf_size, __ATOMIC_RELEASE);

    if (slot->buffer != NULL) {
        free(slot->buffer);
        slot->buffer = NULL;
        (void)malloc_trim(0);
    }
}

static ALWAYS_INLINE void sub_slot_with_data_slplt_init(char *buffer, qbuf_expansion_pool_slot_t *slot,
                                                        uint16_t mempool_id, uint64_t blk_size, uint64_t blk_count,
                                                        uint64_t sub_slot_data_buf_size)
{
    char *header_buffer = (char *)buffer + sub_slot_data_buf_size;
    for (uint64_t i = 0; i < blk_count; i++) {
        umq_buf_t *buf = (umq_buf_t *)(header_buffer + i * sizeof(umq_buf_t));
        buf->umqh = UMQ_INVALID_HANDLE;
        buf->buf_size = blk_size + (uint32_t)sizeof(umq_buf_t);
        buf->data_size = blk_size;
        buf->total_data_size = buf->data_size;
        buf->headroom_size = 0;
        buf->buf_data = buffer + i * blk_size;
        buf->mempool_without_data = 0;
        buf->mempool_id = mempool_id;
        buf->alloc_state = QBUF_ALLOC_STATE_FREE;
        (void)memset(buf->qbuf_ext, 0, sizeof(buf->qbuf_ext));
        QBUF_LIST_INSERT_HEAD(&slot->free_block_list, buf);
    }
}

static ALWAYS_INLINE void sub_slot_with_data_combine_init(char *buffer, qbuf_expansion_pool_slot_t *slot,
                                                          uint16_t mempool_id, uint64_t blk_size, uint64_t blk_count)
{
    for (uint64_t i = 0; i < blk_count; i++) {
        umq_buf_t *buf = (umq_buf_t *)(buffer + i * blk_size);
        buf->umqh = UMQ_INVALID_HANDLE;
        buf->buf_size = blk_size;
        buf->data_size = blk_size - (uint32_t)sizeof(umq_buf_t);
        buf->total_data_size = buf->data_size;
        buf->headroom_size = 0;
        buf->buf_data = (char *)buf + sizeof(umq_buf_t);
        buf->mempool_without_data = 0;
        buf->mempool_id = mempool_id;
        buf->alloc_state = QBUF_ALLOC_STATE_FREE;
        (void)memset(buf->qbuf_ext, 0, sizeof(buf->qbuf_ext));
        QBUF_LIST_INSERT_HEAD(&slot->free_block_list, buf);
    }
}

/*
 * Dynamic expansion size ramp-up for P99 latency optimization:
 * Uses the CURRENT number of slots in the pool (not a cumulative counter) so that
 * after shrink reclaims all slots, the next expansion restarts from the smallest size.
 *   0-1 slots -> 8MB   (cold start, reduces memalign/madvise/urma-register cost)
 *   2+ slots  -> configured expansion_size (default 32MB)
 * Each step is capped at expansion_size so custom configurations are respected.
 */
static ALWAYS_INLINE uint64_t get_dynamic_expansion_size(uint32_t slot_count)
{
    if (slot_count <= 1) {
        uint64_t ramp_size = QBUF_POOL_EXPANSION_SIZE_RAMP_0;
        return (ramp_size < g_qbuf_pool.expansion_size) ? ramp_size : g_qbuf_pool.expansion_size;
    }
    return g_qbuf_pool.expansion_size;
}

/*
 * Dynamic expand threshold for with_data pools (without_data keeps its
 * static threshold, see umq_qbuf_exp_pool_inner_init):
 *   threshold = min((global_capacity + exp_capacity) * threshold% / 100,
 *                   32MB expressed in blocks)
 * Recomputed at init and after every expand/shrink so the async prefill
 * trigger tracks the actual pool size; the 32MB cap bounds the free
 * reserve on large pools.
 * Caller must hold exp_pool->expansion_pool_lock.
 */
static void update_with_data_expand_threshold(uint32_t sc, qbuf_expansion_pool_t *exp_pool)
{
    uint64_t total_blocks = g_qbuf_pool.per_sc_block_counts[sc] + exp_pool->exp_total_capacity;
    uint64_t threshold = total_blocks * g_qbuf_pool.expansion_threshold / 100;
    uint64_t cap_blocks = QBUF_POOL_EXPANSION_THRESHOLD_MEM_CAP / g_qbuf_pool.block_sizes[sc];

    if (cap_blocks == 0) {
        cap_blocks = 1;
    }
    if (threshold > cap_blocks) {
        threshold = cap_blocks;
    }
    __atomic_store_n(&exp_pool->trigger_expand_block_num, threshold, __ATOMIC_RELAXED);
}

/*
 * With-data shrink admission: releasing the slot's S blocks must keep the
 * free ratio above QBUF_POOL_SHRINK_FREE_RATIO_PCT (fixed 80%, decoupled
 * from expansion_threshold to widen the expand/shrink dead zone), which
 * also keeps post-shrink free above the expand threshold (threshold is
 * capped at 50), so a shrink can never immediately re-trigger expansion
 * (no flapping).
 * g_free is read without global_mutex (lock order: global_mutex ->
 * expansion_pool_lock); the read is advisory and re-checked before the
 * shrink runs. Caller must hold exp_pool->expansion_pool_lock.
 * shrink_line_out, when non-NULL, receives the admission line in blocks
 * for the SHRINK/SHRINK_SKIP logs.
 */
static bool with_data_shrink_admitted(uint32_t sc, const qbuf_expansion_pool_t *exp_pool, uint64_t slot_blocks,
                                      uint64_t *shrink_line_out)
{
    uint64_t shrink_pct = QBUF_POOL_SHRINK_FREE_RATIO_PCT;
    uint64_t post_free = g_qbuf_pool.block_pool[sc].buf_cnt_with_data + exp_pool->exp_total_block_num - slot_blocks;
    uint64_t post_total = g_qbuf_pool.per_sc_block_counts[sc] + exp_pool->exp_total_capacity - slot_blocks;
    if (shrink_line_out != NULL) {
        *shrink_line_out = post_total * shrink_pct / 100;
    }
    return post_free * 100 > shrink_pct * post_total;
}

/*
 * Without-data shrink admission, the static-threshold counterpart of
 * with_data_shrink_admitted: releasing the slot's S blocks must keep the
 * post-shrink total free (global + expansion) at or above the expand
 * threshold, so a shrink can never immediately re-trigger expansion.
 * The old current-value check (e_free >= 2 * trigger_expand) did not bound
 * the post-shrink free, and the ND slot size (32768) exceeds the whole
 * shrink line (19660) at the default threshold — a shrink could land below
 * the expand line and bounce straight back into an expand (flapping).
 * g_free is read without global_mutex (lock order: global_mutex ->
 * expansion_pool_lock); the read is advisory and re-checked before the
 * shrink runs. Caller must hold exp_pool->expansion_pool_lock.
 * Written underflow-free as g_free + e_free >= trigger_expand + slot_blocks.
 * shrink_line_out, when non-NULL, receives the admission line expressed on
 * current e_free (trigger_expand + slot_blocks - g_free, clamped at 0) for
 * the SHRINK/SHRINK_SKIP logs.
 */
static bool without_data_shrink_admitted(const qbuf_expansion_pool_t *exp_pool, uint64_t slot_blocks,
                                         uint64_t *shrink_line_out)
{
    uint64_t g_free = g_qbuf_pool.block_pool[0].buf_cnt_without_data;
    uint64_t e_free = exp_pool->exp_total_block_num;
    uint64_t trigger_expand = exp_pool->trigger_expand_block_num;
    if (shrink_line_out != NULL) {
        uint64_t line = trigger_expand + slot_blocks;
        *shrink_line_out = (line > g_free) ? (line - g_free) : 0;
    }
    return g_free + e_free >= trigger_expand + slot_blocks;
}

static int slot_with_data_init(uint32_t sc, qbuf_expansion_pool_slot_t *slot)
{
    int ret = 0;
    char *sub_data_buf_head = NULL;
    uint64_t remain_blk_count = 0;
    qbuf_expansion_pool_t *exp_pool = &g_qbuf_pool.exp_pool_with_data[sc];
    uint64_t blk_size = g_qbuf_pool.block_sizes[sc];
    uint32_t cur_slot_count = __atomic_load_n(&exp_pool->slot_count, __ATOMIC_ACQUIRE);
    uint64_t dyn_exp_size = get_dynamic_expansion_size(cur_slot_count);
    uint64_t blk_count = dyn_exp_size / blk_size;
    if (blk_count == 0) {
        blk_count = 1;
    }
    uint64_t sub_slot_blk_count = exp_pool->sub_slot_blk_count;
    uint64_t sub_slot_count = (blk_count + sub_slot_blk_count - 1) / sub_slot_blk_count;
    uint64_t sub_slot_data_buf_size = exp_pool->sub_slot_data_buf_size;
    uint64_t total_size = QBUF_MEMALIGN_SIZE * sub_slot_count;
    if (!try_inc_atomic_exp_mem_size(total_size)) {
        if (!any_escape_buf_exists()) {
            UMQ_LIMIT_VLOG_ERR(
                VLOG_UMQ,
                "expand mem size max: %llu, now expand mem size: %llu, expand buf pool need: %llu, expand failed\n",
                g_qbuf_pool.expansion_mem_size_max, g_qbuf_pool.exp_total_mem_pool_size, total_size);
        }
        return -UMQ_ERR_ENOMEM;
    }
    uint16_t mempool_id = (uint16_t)(slot->slot_id + QBUF_POOL_EXP_SLOT_ID_MIN);

    uint64_t t_start;
    t_start = get_monotonic_ns();
    slot->buffer = NULL;
    ret = posix_memalign(&slot->buffer, QBUF_MEMALIGN_SIZE, total_size);
    if (ret != 0) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "posix_memalign for expansion pool memory failed, ret %d\n", ret);
        goto ROLLBACK_MEM_SIZE;
    }
    uint64_t t_end;
    t_end = get_monotonic_ns();
    slot->timing_memalign_us = (t_end - t_start) / NS_PER_US;
    madvise(slot->buffer, total_size, MADV_HUGEPAGE);
    uint64_t t_madvise_end = get_monotonic_ns();
    slot->timing_madvise_us = (t_madvise_end - t_end) / NS_PER_US;
    qbuf_touch_huge_pages(slot->buffer, total_size);
    uint64_t t_touch_end = get_monotonic_ns();
    slot->timing_touch_us = (t_touch_end - t_madvise_end) / NS_PER_US;
    slot->header_buffer = (void *)((char *)slot->buffer + total_size);
    slot->total_buf_size = total_size;
    slot->total_block_cnt = blk_count;
    slot->free_block_cnt = blk_count;

    remain_blk_count = blk_count;
    if (g_qbuf_pool.mode == UMQ_BUF_SPLIT) {
        for (uint64_t i = 0; i < sub_slot_count; i++) {
            sub_data_buf_head = (char *)slot->buffer + i * QBUF_MEMALIGN_SIZE;
            sub_slot_with_data_slplt_init(sub_data_buf_head, slot, mempool_id, blk_size,
                                          sub_slot_blk_count < remain_blk_count ? sub_slot_blk_count : remain_blk_count,
                                          sub_slot_data_buf_size);
            remain_blk_count -= sub_slot_blk_count < remain_blk_count ? sub_slot_blk_count : remain_blk_count;
        }
    } else {
        for (uint64_t i = 0; i < sub_slot_count; i++) {
            sub_data_buf_head = (char *)slot->buffer + i * QBUF_MEMALIGN_SIZE;
            sub_slot_with_data_combine_init(
                sub_data_buf_head, slot, mempool_id, blk_size,
                sub_slot_blk_count < remain_blk_count ? sub_slot_blk_count : remain_blk_count);
            remain_blk_count -= sub_slot_blk_count < remain_blk_count ? sub_slot_blk_count : remain_blk_count;
        }
    }

    if (g_qbuf_pool.seg_ops.register_seg_callback != NULL) {
        uint64_t t_reg_start = get_monotonic_ns();
        ret = g_qbuf_pool.seg_ops.register_seg_callback(NULL, mempool_id, slot->buffer, slot->total_buf_size);
        uint64_t t_reg_end = get_monotonic_ns();
        slot->timing_urma_reg_us = (t_reg_end - t_reg_start) / NS_PER_US;
        if (ret != UMQ_SUCCESS) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "failed to register expansion pool seg, ret: %d\n", ret);
            goto FREE_BUFFER;
        }
    }

    return UMQ_SUCCESS;

FREE_BUFFER:
    free(slot->buffer);
    slot->buffer = NULL;

ROLLBACK_MEM_SIZE:
    __atomic_fetch_sub(&g_qbuf_pool.exp_total_mem_pool_size, total_size, __ATOMIC_RELEASE);

    return -UMQ_ERR_ENOMEM;
}

static int slot_without_data_init(qbuf_expansion_pool_t *exp_pool, qbuf_expansion_pool_slot_t *slot)
{
    uint64_t blk_count = exp_pool->expansion_block_count;
    uint64_t total_size = blk_count * (uint32_t)sizeof(umq_buf_t);

    // To avoid exhausting mempool IDs, set a lower memory limit of 4MB for each expansion without data.
    total_size = (total_size < QBUF_POOL_LOW_MEMORY_LIMIT_OF_WITHOUT_DATA) ?
        QBUF_POOL_LOW_MEMORY_LIMIT_OF_WITHOUT_DATA : total_size;

    if (!try_inc_atomic_exp_mem_size(total_size)) {
        UMQ_LIMIT_VLOG_ERR(
            VLOG_UMQ,
            "expand mem size max: %llu, now expand mem size: %llu, expand buf pool need: %llu, expand failed\n",
            g_qbuf_pool.expansion_mem_size_max, g_qbuf_pool.exp_total_mem_pool_size, total_size);
        return -UMQ_ERR_ENOMEM;
    }

    slot->buffer = NULL;
    int ret = posix_memalign(&slot->buffer, umq_buf_size_small(), total_size);
    if (ret != 0) {
        __atomic_fetch_sub(&g_qbuf_pool.exp_total_mem_pool_size, total_size, __ATOMIC_RELEASE);
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "posix_memalign for expansion pool memory failed, ret %d\n", ret);
        return -UMQ_ERR_ENOMEM;
    }

    slot->header_buffer = (char *)slot->buffer;
    slot->total_buf_size = total_size;
    slot->total_block_cnt = blk_count;
    slot->free_block_cnt = blk_count;

    for (uint64_t i = 0; i < slot->total_block_cnt; i++) {
        umq_buf_t *buf = (umq_buf_t *)((char *)slot->header_buffer + i * sizeof(umq_buf_t));
        buf->umqh = UMQ_INVALID_HANDLE;
        buf->buf_size = (uint32_t)sizeof(umq_buf_t);
        buf->data_size = 0;
        buf->total_data_size = 0;
        buf->headroom_size = 0;
        buf->buf_data = NULL;
        buf->mempool_without_data = 1;
        buf->mempool_id = (uint16_t)(slot->slot_id + QBUF_POOL_EXP_SLOT_ID_MIN);
        buf->alloc_state = QBUF_ALLOC_STATE_FREE;
        (void)memset(buf->qbuf_ext, 0, sizeof(buf->qbuf_ext));
        QBUF_LIST_INSERT_HEAD(&slot->free_block_list, buf);
    }
    return UMQ_SUCCESS;
}

/* Roll back shrink_pending after the trigger (return_batch_to_expansion_pool
 * or the worker's chained re-check) set it but the task could not be queued.
 * Without this the slot is permanently excluded from shrink: every consumer
 * trusts "pending == task queued" and only the worker clears the flag while
 * processing a task. The slot cannot be freed concurrently here — only the
 * shrink worker frees slots and only for queued tasks, and this slot has
 * none; the inited check covers pool teardown. */
static void qbuf_exp_pool_clear_shrink_pending(qbuf_expansion_pool_t *exp_pool, uint32_t slot_id)
{
    (void)pthread_spin_lock(&exp_pool->expansion_pool_lock);
    if (exp_pool->inited) {
        qbuf_expansion_pool_slot_t *slot;
        URPC_LIST_FOR_EACH(slot, node, &exp_pool->slot_list)
        {
            if (slot->slot_id == slot_id) {
                slot->shrink_pending = false;
                break;
            }
        }
    }
    (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);
}

static void async_shrink_push_param(bool with_data, uint32_t sc, qbuf_expansion_pool_t *exp_pool, uint32_t slot_id)
{
    async_shrink_pool_param_t *param = (async_shrink_pool_param_t *)calloc(1, sizeof(async_shrink_pool_param_t));
    if (param == NULL) {
        UMQ_LIMIT_VLOG_WARN(VLOG_UMQ, "malloc async shrink param failed\n");
        /* Task lost — undo the trigger's pending flag so this slot is not
         * permanently excluded from shrink. */
        qbuf_exp_pool_clear_shrink_pending(exp_pool, slot_id);
        return;
    }
    param->slot_id = slot_id;
    param->with_data = with_data;
    param->sc = sc;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    param->push_time_ns = (uint64_t)ts.tv_sec * NS_PER_SEC + (uint64_t)ts.tv_nsec;
    (void)pthread_mutex_lock(&exp_pool->shrink_task_list.mutex);
    urpc_list_push_back(&exp_pool->shrink_task_list.head, &param->node);
    (void)pthread_cond_signal(&exp_pool->shrink_task_list.cond);
    (void)pthread_mutex_unlock(&exp_pool->shrink_task_list.mutex);
}

static async_shrink_pool_param_t *async_shrink_pop_param(qbuf_expansion_pool_t *exp_pool)
{
    async_shrink_pool_param_t *param = NULL;
    (void)pthread_mutex_lock(&exp_pool->shrink_task_list.mutex);
    URPC_LIST_FIRST_NODE(param, node, &exp_pool->shrink_task_list.head);
    if (param != NULL) {
        urpc_list_remove(&param->node);
    }
    (void)pthread_mutex_unlock(&exp_pool->shrink_task_list.mutex);
    return param;
}

/* Per-pool thread names for the resident shrink/expand workers:
 * "<role>_wd<sc>" for with_data[sc], "<role>_nd" for the without_data pool
 * (role = umq_shrink / umq_expand; mirrors the WD/ND tags of EXPAND_ASYNC_LAUNCH
 * logs), so a slow or stuck pool thread is attributable to its pool in top/gdb.
 * The pool is identified by pointer comparison — no identity field is stored in
 * the pool. size_class_count is set before umq_qbuf_expansion_pool_init, so it
 * is already valid when any pool thread starts. */
static void qbuf_exp_pool_thread_name(const qbuf_expansion_pool_t *exp_pool, const char *role, char *name,
                                      size_t name_len)
{
    for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
        if (exp_pool == &g_qbuf_pool.exp_pool_with_data[sc]) {
            (void)snprintf(name, name_len, "%s_wd%u", role, sc);
            return;
        }
    }
    if (exp_pool == &g_qbuf_pool.exp_pool_without_data) {
        (void)snprintf(name, name_len, "%s_nd", role);
        return;
    }
    /* Unreachable: threads are only created by umq_qbuf_exp_pool_inner_init. */
    (void)snprintf(name, name_len, "%s_unknown", role);
}

static void *async_shrink_global_pool_callback(void *arg)
{
    qbuf_expansion_pool_t *exp_pool = (qbuf_expansion_pool_t *)arg;
    if (exp_pool == NULL) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "expansion pool invalid\n");
        return NULL;
    }

    char thread_name[QBUF_POOL_THREAD_NAME_MAX] = {0};
    qbuf_exp_pool_thread_name(exp_pool, "umq_shrink", thread_name, sizeof(thread_name));
    if (pthread_setname_np(pthread_self(), thread_name) != 0) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "set thread name %s failed, errno %d\n", thread_name, errno);
    }

    char shrink_start_time[QBUF_WALL_TIME_BUF_SIZE] = {0};
    char shrink_end_time[QBUF_WALL_TIME_BUF_SIZE] = {0};

    while (true) {
        /* Wait for shrink tasks or stop signal. */
        (void)pthread_mutex_lock(&exp_pool->shrink_task_list.mutex);
        while (urpc_list_is_empty(&exp_pool->shrink_task_list.head) && !exp_pool->shrink_task_list.stop) {
            (void)pthread_cond_wait(&exp_pool->shrink_task_list.cond, &exp_pool->shrink_task_list.mutex);
        }
        if (exp_pool->shrink_task_list.stop) {
            (void)pthread_mutex_unlock(&exp_pool->shrink_task_list.mutex);
            break;
        }
        /* List is non-empty — drain all pending tasks. */
        (void)pthread_mutex_unlock(&exp_pool->shrink_task_list.mutex);

        /* Drain all pending tasks */
        async_shrink_pool_param_t *shrink_param = NULL;
        while ((shrink_param = async_shrink_pop_param(exp_pool)) != NULL) {
            /* Decay delay: keep the slot's memory reserved for a
             * configurable window so a near-term re-alloc can reuse
             * it without going through free+mmap again.
             * Skip the wait if the pool is being torn down (inited==false
             * or stop==true). Sleep in fixed slices so the stop flag is
             * noticed within one slice — a single usleep of the whole
             * window would block pthread_join in uninit for up to
             * shrink_decay_ms. */
            if (g_qbuf_pool.shrink_decay_ms > 0
                && exp_pool->inited
                && !exp_pool->shrink_task_list.stop) {
                const uint64_t slice_ns = (uint64_t)QBUF_POOL_SHRINK_DECAY_SLICE_MS * NS_PER_MS;
                struct timespec now_ts;
                clock_gettime(CLOCK_MONOTONIC, &now_ts);
                uint64_t now_ns = (uint64_t)now_ts.tv_sec * NS_PER_SEC + (uint64_t)now_ts.tv_nsec;
                uint64_t deadline_ns = shrink_param->push_time_ns
                                     + (uint64_t)g_qbuf_pool.shrink_decay_ms * NS_PER_MS;
                while (now_ns < deadline_ns && !exp_pool->shrink_task_list.stop) {
                    uint64_t remain_ns = deadline_ns - now_ns;
                    (void)usleep((useconds_t)((remain_ns > slice_ns ? slice_ns : remain_ns) / NS_PER_US));
                    clock_gettime(CLOCK_MONOTONIC, &now_ts);
                    now_ns = (uint64_t)now_ts.tv_sec * NS_PER_SEC + (uint64_t)now_ts.tv_nsec;
                }
            }

            (void)pthread_spin_lock(&exp_pool->expansion_pool_lock);
            if (!exp_pool->inited) {
                (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);
                free(shrink_param);
                continue;
            }
            if (shrink_param->slot_id >= QBUF_POOL_EXP_SLOT_TABLE_SIZE) {
                (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);
                free(shrink_param);
                continue;
            }
            qbuf_expansion_pool_slot_t *slot = NULL;
            URPC_LIST_FOR_EACH(slot, node, &exp_pool->slot_list)
            {
                if (slot->slot_id == shrink_param->slot_id) {
                    break;
                }
            }
            if (&slot->node == &exp_pool->slot_list) {
                (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);
                UMQ_LIMIT_VLOG_WARN(VLOG_UMQ, "exp slot not exist, slot id %u\n", shrink_param->slot_id);
                free(shrink_param);
                continue;
            }

            if (slot->free_block_cnt != slot->total_block_cnt) {
                slot->shrink_pending = false;
                (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);
                free(shrink_param);
                continue;
            }
            /* Exec-time snapshots under expansion_pool_lock: push-time state
             * may be stale after the decay window or after other tasks were
             * processed. */
            uint64_t blk_count = slot->total_block_cnt;
            uint64_t e_free_before = exp_pool->exp_total_block_num;
            uint64_t e_cap_before = exp_pool->exp_total_capacity;
            uint64_t g_free_before = shrink_param->with_data ?
                g_qbuf_pool.block_pool[shrink_param->sc].buf_cnt_with_data :
                g_qbuf_pool.block_pool[0].buf_cnt_without_data;
            uint64_t g_cap = shrink_param->with_data ? g_qbuf_pool.per_sc_block_counts[shrink_param->sc] :
                                                       (uint64_t)QBUF_POOL_INITIAL_NODATA_BUF_CNT;
            uint64_t trigger_expand_before = exp_pool->trigger_expand_block_num;
            uint64_t shrink_line;
            /* Re-check the admission with exec-time values: push-time state
             * may be stale after the decay window (with_data: post-shrink
             * ratio; without_data: post-shrink reserve). */
            bool shrink_admitted = shrink_param->with_data ?
                                       with_data_shrink_admitted(shrink_param->sc, exp_pool, blk_count, &shrink_line) :
                                       without_data_shrink_admitted(exp_pool, blk_count, &shrink_line);
            if (!shrink_admitted) {
                slot->shrink_pending = false;
                (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);
                free(shrink_param);
                continue;
            }
            urpc_list_remove(&slot->node);
            g_exp_slot_table[shrink_param->slot_id] = NULL;

            exp_pool->expansion_count -= 1;
            exp_pool->slot_count -= 1;
            exp_pool->exp_total_block_num -= blk_count;
            exp_pool->exp_total_capacity -= blk_count;
            if (shrink_param->with_data) {
                update_with_data_expand_threshold(shrink_param->sc, exp_pool);
            }
            uint64_t e_free_after = exp_pool->exp_total_block_num;
            uint64_t e_cap_after = exp_pool->exp_total_capacity;
            uint64_t trigger_expand_after = exp_pool->trigger_expand_block_num;
            uint32_t slots_after = exp_pool->expansion_count;
            /* Clear the slot's address entry for lock-free data_to_head lookup. */
            exp_addr_remove(shrink_param->slot_id);
            (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);

            bool shrink_wd = shrink_param->with_data;
            fmt_wall_time(shrink_start_time, sizeof(shrink_start_time));
            uint64_t shrink_start_ns = get_monotonic_ns();
            uint64_t t_unreg_start = get_monotonic_ns();
            slot_uninit(shrink_wd, slot);
            uint64_t t_unreg_end = get_monotonic_ns();
            free_expansion_pool_slot(slot);
            uint64_t t_free_end = get_monotonic_ns();
            exp_pool->total_shrink_count++;
            // re-arm: clear last_expand_failed so future allocs can expand again
            __atomic_store_n(&exp_pool->last_expand_failed, 0, __ATOMIC_RELEASE);
            fmt_wall_time(shrink_end_time, sizeof(shrink_end_time));
            uint64_t shrink_end_ns = get_monotonic_ns();
            uint64_t shrink_elapsed_us = (shrink_end_ns - shrink_start_ns) / NS_PER_US;
            uint64_t unreg_us = (t_unreg_end - t_unreg_start) / NS_PER_US;
            uint64_t free_us = (t_free_end - t_unreg_end) / NS_PER_US;
            uint64_t cleanup_us = shrink_elapsed_us - unreg_us - free_us;
            uint32_t shrink_sc = shrink_param->sc;
            uint64_t shrink_tls_pool = (shrink_param->with_data) ?
                __atomic_load_n(&g_total_local_cap_with_data_cnt[shrink_sc], __ATOMIC_RELAXED) :
                __atomic_load_n(&g_total_local_cap_without_data, __ATOMIC_RELAXED);
            uint64_t shrink_sc_alloc = shrink_wd ?
                __atomic_load_n(&g_qbuf_pool.alloc_count[shrink_sc], __ATOMIC_RELAXED) :
                __atomic_load_n(&g_qbuf_pool.nodata_alloc_count, __ATOMIC_RELAXED);
            uint64_t shrink_sc_free = shrink_wd ?
                __atomic_load_n(&g_qbuf_pool.free_count[shrink_sc], __ATOMIC_RELAXED) :
                __atomic_load_n(&g_qbuf_pool.nodata_free_count, __ATOMIC_RELAXED);
            uint64_t shrink_sc_outstanding = (shrink_sc_alloc > shrink_sc_free) ?
                (shrink_sc_alloc - shrink_sc_free) : 0;
            uint64_t shrink_sc_outstanding_max = shrink_wd ?
                __atomic_load_n(&g_qbuf_pool.outstanding_max[shrink_sc], __ATOMIC_RELAXED) :
                __atomic_load_n(&g_qbuf_pool.nodata_outstanding_max, __ATOMIC_RELAXED);
            /* ND pool block = sizeof(umq_buf_t) (128B, no data area); WD pool
             * block = block_sizes[sc] + header. outstanding is in blocks, so
             * the MB conversion must use the correct per-block bytes. */
            uint64_t shrink_per_block_bytes = shrink_wd ?
                (uint64_t)g_qbuf_pool.block_sizes[shrink_sc] + (uint32_t)sizeof(umq_buf_t) :
                (uint64_t)sizeof(umq_buf_t);
            double shrink_outstanding_mb = (double)(shrink_sc_outstanding * shrink_per_block_bytes) / QBUF_BYTES_PER_MB;
            double shrink_outstanding_max_mb =
                (double)(shrink_sc_outstanding_max * shrink_per_block_bytes) / QBUF_BYTES_PER_MB;
            UMQ_VLOG_INFO(VLOG_UMQ,
                "%s_SHRINK sc=%u slot_id=%u blk_count=%llu "
                "shrink_line=%llu "
                "expand_threshold=%llu->%llu "
                "tls_pool_blk=%llu "
                "free=%llu->%llu(g_free=%llu e_free=%llu->%llu) "
                "total=%llu->%llu(g_cap=%llu e_cap=%llu->%llu) "
                "slots_after=%u "
                "outstanding=%llu(%.1fMB) outstanding_max=%llu(%.1fMB) "
                "start=%s end=%s elapsed=%llu us "
                "(urma_unreg=%llu us free=%llu us cleanup=%llu us)\n",
                shrink_wd ? "WD" : "ND", shrink_sc, shrink_param->slot_id,
                (unsigned long long)blk_count,
                (unsigned long long)shrink_line,
                (unsigned long long)trigger_expand_before,
                (unsigned long long)trigger_expand_after,
                (unsigned long long)shrink_tls_pool,
                (unsigned long long)(g_free_before + e_free_before),
                (unsigned long long)(g_free_before + e_free_after),
                (unsigned long long)g_free_before,
                (unsigned long long)e_free_before,
                (unsigned long long)e_free_after,
                (unsigned long long)(g_cap + e_cap_before),
                (unsigned long long)(g_cap + e_cap_after),
                (unsigned long long)g_cap,
                (unsigned long long)e_cap_before,
                (unsigned long long)e_cap_after,
                slots_after,
                (unsigned long long)shrink_sc_outstanding,
                shrink_outstanding_mb,
                (unsigned long long)shrink_sc_outstanding_max,
                shrink_outstanding_max_mb,
                shrink_start_time, shrink_end_time,
                (unsigned long long)shrink_elapsed_us,
                (unsigned long long)unreg_us,
                (unsigned long long)free_us,
                (unsigned long long)cleanup_us);
            free(shrink_param);
            if (shrink_wd) {
                if (qbuf_debug_on())
                    g_dbg_stats.shrink_with_data++;
            } else {
                if (qbuf_debug_on())
                    g_dbg_stats.shrink_without_data++;
            }

            /* Chained re-check (with_data only): a slot that became fully
             * free after the ratio check failed gets no later return event
             * (returns only touch slots with outstanding buffers) and would
             * strand. Re-scan and enqueue one eligible slot; processing it
             * re-runs this scan, and each shrink lowers the free ratio, so
             * the chain drains all candidates and self-terminates. */
            if (shrink_wd) {
                uint32_t chain_slot_id = 0;
                bool chain_found = false;
                (void)pthread_spin_lock(&exp_pool->expansion_pool_lock);
                if (exp_pool->inited) {
                    qbuf_expansion_pool_slot_t *chain_slot;
                    URPC_LIST_FOR_EACH(chain_slot, node, &exp_pool->slot_list)
                    {
                        if (chain_slot->free_block_cnt != chain_slot->total_block_cnt
                            || chain_slot->shrink_pending) {
                            continue;
                        }
                        if (with_data_shrink_admitted(shrink_sc, exp_pool, chain_slot->total_block_cnt, NULL)) {
                            chain_slot->shrink_pending = true;
                            chain_slot_id = chain_slot->slot_id;
                            chain_found = true;
                            break;
                        }
                    }
                }
                (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);
                if (chain_found) {
                    async_shrink_push_param(true, shrink_sc, exp_pool, chain_slot_id);
                }
            }
        }
    }

    UMQ_VLOG_DEBUG(VLOG_UMQ, "%s_SHRINK_ASYNC thread exiting, total_shrink=%llu\n",
                   exp_pool == &g_qbuf_pool.exp_pool_without_data ? "ND" : "WD",
                   (unsigned long long)exp_pool->total_shrink_count);
    return NULL;
}

/* Ensure this pool's resident shrink thread exists, retrying creation on
 * failure. An init-time pthread_create failure used to disable shrinking for
 * the pool's whole lifetime (pushed tasks accumulated in shrink_task_list and
 * never ran); retrying at trigger time restores the semantics that a
 * transient failure only drops the triggers that arrive while it persists.
 * The created flag is written under shrink_task_list.mutex, matching
 * umq_qbuf_exp_pool_inner_uninit's stop+join protocol; the fast path is a
 * single acquire load. */
static bool qbuf_exp_pool_shrink_thread_ensure(qbuf_expansion_pool_t *exp_pool)
{
    if (__atomic_load_n(&exp_pool->shrink_thread_created, __ATOMIC_ACQUIRE)) {
        return true;
    }
    (void)pthread_mutex_lock(&exp_pool->shrink_task_list.mutex);
    if (!exp_pool->shrink_thread_created && !exp_pool->shrink_task_list.stop) {
        int rc = pthread_create(&exp_pool->shrink_thread, NULL, async_shrink_global_pool_callback, (void *)exp_pool);
        if (rc == 0) {
            __atomic_store_n(&exp_pool->shrink_thread_created, true, __ATOMIC_RELEASE);
        } else {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "retry create shrink thread failed, rc: %d\n", rc);
        }
    }
    bool created = exp_pool->shrink_thread_created;
    (void)pthread_mutex_unlock(&exp_pool->shrink_task_list.mutex);
    return created;
}

static void async_shrink_global_pool(bool with_data, uint32_t sc, uint32_t slot_id)
{
    if (g_qbuf_pool.disable_scale_cap) {
        return;
    }

    qbuf_expansion_pool_t *exp_pool = with_data ? &g_qbuf_pool.exp_pool_with_data[sc] :
                                                  &g_qbuf_pool.exp_pool_without_data;
    /* The trigger already set slot->shrink_pending. If no worker can run the
     * task (init-time pthread_create failure still persisting), roll the flag
     * back — otherwise the slot is permanently excluded from shrink. */
    if (!qbuf_exp_pool_shrink_thread_ensure(exp_pool)) {
        qbuf_exp_pool_clear_shrink_pending(exp_pool, slot_id);
        return;
    }
    async_shrink_push_param(with_data, sc, exp_pool, slot_id);
}

static ALWAYS_INLINE void return_batch_to_expansion_pool(uint16_t mempool_id, umq_buf_t *batch_head,
                                                         umq_buf_t *batch_tail, uint32_t batch_cnt, bool with_data,
                                                         uint32_t sc)
{
    uint32_t slot_id = mempool_id - QBUF_POOL_EXP_SLOT_ID_MIN;
    if (slot_id >= QBUF_POOL_EXP_SLOT_TABLE_SIZE) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "slot id %u invalid, table size %u\n", slot_id, QBUF_POOL_EXP_SLOT_TABLE_SIZE);
        return;
    }

    qbuf_expansion_pool_t *exp_pool = with_data ? &g_qbuf_pool.exp_pool_with_data[sc] :
                                                  &g_qbuf_pool.exp_pool_without_data;

    (void)pthread_spin_lock(&exp_pool->expansion_pool_lock);
    /* Route via per-pool slot_list (under expansion_pool_lock) instead of
     * the global g_exp_slot_table. The global table is protected by no
     * single lock — each pool uses its own expansion_pool_lock, so a
     * concurrent shrink from another pool can free the slot structure
     * while we dereference g_exp_slot_table[slot_id] (use-after-free on
     * the slot pointer itself). slot_list is per-pool and only mutated
     * under this pool's expansion_pool_lock, so traversal is safe.
     *
     * Side benefit: slot_id recycling (same-pool or cross-pool) can no
     * longer route stale buffers to the wrong slot — we only find slots
     * that are currently live in THIS pool's list. A stale buffer whose
     * slot was shrunk simply won't find a matching slot_id here and is
     * dropped (its backing memory was freed with the old slot). */
    qbuf_expansion_pool_slot_t *slot = NULL;
    URPC_LIST_FOR_EACH(slot, node, &exp_pool->slot_list)
    {
        if (slot->slot_id == slot_id) {
            break;
        }
    }
    /* URPC_LIST_FOR_EACH exits with ITER pointing at the list sentinel
     * (not NULL) when no match is found — check the node address to
     * distinguish "found" from "exhausted". */
    if (&slot->node == &exp_pool->slot_list) {
        (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "expansion slot not found in pool, id %u\n", slot_id);
        return;
    }

    QBUF_LIST_NEXT(batch_tail) = QBUF_LIST_FIRST(&slot->free_block_list);
    QBUF_LIST_FIRST(&slot->free_block_list) = batch_head;
    slot->free_block_cnt += batch_cnt;
    exp_pool->exp_total_block_num += batch_cnt;
    // Approximate: only return-path transitions are tracked; alloc-path
    // (full->partial, partial->empty) is intentionally uninstrumented.
    uint64_t old_free = slot->free_block_cnt - batch_cnt;
    uint64_t new_free = slot->free_block_cnt;
    bool was_partial = (old_free > 0 && old_free < slot->total_block_cnt);
    bool is_partial = (new_free > 0 && new_free < slot->total_block_cnt);
    if (!was_partial && is_partial) {
        __atomic_fetch_add(&exp_pool->partial_slot_count, 1, __ATOMIC_RELAXED);
    } else if (was_partial && !is_partial) {
        __atomic_fetch_sub(&exp_pool->partial_slot_count, 1, __ATOMIC_RELAXED);
    }

   /* Check shrink trigger inside the lock — reading slot->free_block_cnt
     * after unlock is a use-after-free if a prior shrink thread freed the
     * slot between our unlock and the read. The async shrink callback
     * re-checks under the lock, so pushing the param here is safe even
     * if the slot changes state before the callback runs. */
    bool slot_full_free = (slot->free_block_cnt == slot->total_block_cnt);
    uint64_t exp_free_snapshot = exp_pool->exp_total_block_num;
    uint64_t shrink_line; /* shrink admission line in blocks, reported by the SHRINK_SKIP log */
    bool shrink_cond;
    if (with_data) {
        shrink_cond = with_data_shrink_admitted(sc, exp_pool, slot->total_block_cnt, &shrink_line);
    } else {
        shrink_cond = without_data_shrink_admitted(exp_pool, slot->total_block_cnt, &shrink_line);
    }
    bool need_shrink = slot_full_free && !slot->shrink_pending && shrink_cond;
    if (need_shrink) {
        slot->shrink_pending = true;
    }
    (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);
    if (slot_full_free && !need_shrink && !slot->shrink_pending) {
        UMQ_VLOG_DEBUG(VLOG_UMQ, "%s_SHRINK_SKIP sc=%u slot_id=%u exp_free=%llu shrink_line=%llu "
                       "(slot full but shrink condition not met)\n",
                       with_data ? "WD" : "ND", sc, slot_id,
                       (unsigned long long)exp_free_snapshot,
                       (unsigned long long)shrink_line);
    }
    if (need_shrink) {
        async_shrink_global_pool(with_data, sc, slot_id);
    }
}

uint64_t return_list_to_pools(umq_buf_t *local_head, umq_buf_list_t *global_head, uint64_t *global_buf_cnt,
                              bool with_data, uint32_t sc)
{
    if (local_head == NULL) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "return_list_to_pools: local_head is NULL, with_data=%d sc=%u\n",
                           with_data, sc);
        return 0;
    }
    umq_buf_t *batch_head = local_head;
    umq_buf_t *batch_tail = local_head;
    uint32_t batch_cnt = 1;
    uint64_t return_buf_cnt = 1;
    uint32_t batch_mempool_id = local_head->mempool_id;
    umq_buf_t *cur = QBUF_LIST_NEXT(local_head);

    while (cur != NULL) {
        umq_buf_t *next = QBUF_LIST_NEXT(cur);
        if (batch_mempool_id == cur->mempool_id) {
            batch_tail = cur;
            batch_cnt++;
        } else {
            QBUF_LIST_NEXT(batch_tail) = NULL;
            if (batch_mempool_id != UMQ_QBUF_DEFAULT_MEMPOOL_ID && batch_mempool_id != UMQ_TINY_QBUF_MEMPOOL_ID) {
                UMQ_VLOG_DEBUG(VLOG_UMQ, "RETURN: %s sc=%u mpool=%u cnt=%u -> exp_slot\n",
                    with_data ? "data" : "nodata", sc, batch_mempool_id, batch_cnt);
                return_batch_to_expansion_pool(batch_mempool_id, batch_head, batch_tail, batch_cnt, with_data, sc);
            } else {
                UMQ_VLOG_DEBUG(VLOG_UMQ, "RETURN: %s sc=%u mpool=%u cnt=%u -> global_default\n",
                    with_data ? "data" : "nodata", sc, batch_mempool_id, batch_cnt);
                QBUF_LIST_NEXT(batch_tail) = QBUF_LIST_FIRST(global_head);
                QBUF_LIST_FIRST(global_head) = batch_head;
                *global_buf_cnt += batch_cnt;
            }
            batch_head = cur;
            batch_tail = cur;
            batch_cnt = 1;
            batch_mempool_id = cur->mempool_id;
        }
        return_buf_cnt++;
        cur = next;
    }

    if (batch_head != NULL) {
        QBUF_LIST_NEXT(batch_tail) = NULL;
        if (batch_mempool_id != UMQ_QBUF_DEFAULT_MEMPOOL_ID && batch_mempool_id != UMQ_TINY_QBUF_MEMPOOL_ID) {
            UMQ_VLOG_DEBUG(VLOG_UMQ, "RETURN: %s sc=%u mpool=%u cnt=%u -> exp_slot\n",
                with_data ? "data" : "nodata", sc, batch_mempool_id, batch_cnt);
            return_batch_to_expansion_pool(batch_mempool_id, batch_head, batch_tail, batch_cnt, with_data, sc);
        } else {
            UMQ_VLOG_DEBUG(VLOG_UMQ, "RETURN: %s sc=%u mpool=%u cnt=%u -> global_default\n",
                with_data ? "data" : "nodata", sc, batch_mempool_id, batch_cnt);
            QBUF_LIST_NEXT(batch_tail) = QBUF_LIST_FIRST(global_head);
            QBUF_LIST_FIRST(global_head) = batch_head;
            *global_buf_cnt += batch_cnt;
        }
    }

    return return_buf_cnt;
}

void *umq_io_buf_malloc(umq_buf_mode_t buf_mode, uint64_t size)
{
    if (g_buffer_addr != NULL) {
        return g_buffer_addr;
    }

    uint64_t min_size = umq_buf_size_small();
    if (buf_mode == UMQ_BUF_SPLIT) {
        min_size = (UMQ_EMPTY_HEADER_COEFFICIENT + 1) * (uint32_t)sizeof(umq_buf_t) + umq_buf_size_small();
    }

    if (size > 0) {
        if (size < min_size) {
            UMQ_VLOG_ERR(VLOG_UMQ, "memory size %lu invalid, expect at least %lu\n", size, min_size);
            return NULL;
        }
        g_total_len = size;
    } else {
        g_total_len = UMQ_BUF_DEFAULT_TOTAL_SIZE;
    }

    g_buffer_addr = NULL;
    int ret = posix_memalign(&g_buffer_addr, QBUF_MEMALIGN_SIZE, g_total_len);
    if (ret != 0) {
        UMQ_VLOG_ERR(VLOG_UMQ, "posix_memalign for qbuf pool failed, ret %d\n", ret);
        g_total_len = 0;
        return NULL;
    }
    madvise(g_buffer_addr, g_total_len, MADV_HUGEPAGE);
    qbuf_touch_huge_pages(g_buffer_addr, g_total_len);
    UMQ_VLOG_INFO(VLOG_UMQ, "malloc umq io buf %lu bytes, qbuf block size %u bytes\n", g_total_len,
                  umq_buf_size_small());

    return g_buffer_addr;
}

void umq_io_buf_free(void)
{
    if (g_buffer_addr != NULL) {
        free(g_buffer_addr);
        g_buffer_addr = NULL;
    }
    g_total_len = 0;
}

void *umq_io_buf_addr(void)
{
    return g_buffer_addr;
}

void umq_io_buf_set_buffer(void *addr, uint64_t size)
{
    g_buffer_addr = addr;
    g_total_len = size;
}

uint64_t umq_io_buf_size(void)
{
    return g_total_len;
}

int umq_buf_size_pow_small_set(umq_buf_block_size_t block_size)
{
    if (block_size < BLOCK_SIZE_4K || block_size >= BLOCK_SIZE_MAX) {
        UMQ_VLOG_ERR(VLOG_UMQ, "block size %u is invalid\n", block_size);
        return -UMQ_ERR_EINVAL;
    }

    if (block_size == BLOCK_SIZE_4K) {
        g_umq_qbuf_size_pow_small = UMQ_QBUF_SIZE_POW_4K;
    } else if (block_size == BLOCK_SIZE_8K) {
        g_umq_qbuf_size_pow_small = UMQ_QBUF_SIZE_POW_8K;
    } else if (block_size == BLOCK_SIZE_16K) {
        g_umq_qbuf_size_pow_small = UMQ_QBUF_SIZE_POW_16K;
    } else if (block_size == BLOCK_SIZE_32K) {
        g_umq_qbuf_size_pow_small = UMQ_QBUF_SIZE_POW_32K;
    } else if (block_size == BLOCK_SIZE_64K) {
        g_umq_qbuf_size_pow_small = UMQ_QBUF_SIZE_POW_64K;
    } else if (block_size == BLOCK_SIZE_128K) {
        g_umq_qbuf_size_pow_small = UMQ_QBUF_SIZE_POW_128K;
    } else if (block_size == BLOCK_SIZE_256K) {
        g_umq_qbuf_size_pow_small = UMQ_QBUF_SIZE_POW_256K;
    } else if (block_size == BLOCK_SIZE_512K) {
        g_umq_qbuf_size_pow_small = UMQ_QBUF_SIZE_POW_512K;
    } else if (block_size == BLOCK_SIZE_1M) {
        g_umq_qbuf_size_pow_small = UMQ_QBUF_SIZE_POW_1M;
    } else {
        g_umq_qbuf_size_pow_small = UMQ_QBUF_SIZE_POW_64K;
    }

    return UMQ_SUCCESS;
}

uint8_t umq_buf_size_pow_small(void)
{
    return g_umq_qbuf_size_pow_small;
}

uint64_t umq_buf_to_id(char *buf, bool shm, bool with_data)
{
    if (shm) {
        return 0;
    }

    if (umq_qbuf_mode_get() != UMQ_BUF_COMBINE) {
        return with_data ? buf_to_id_with_data_split((char *)g_qbuf_pool.header_buffer, buf) :
                           buf_to_id_without_data_split((char *)g_qbuf_pool.ext_header_buffer, buf);
    }

    return buf_to_id_combine((char *)g_qbuf_pool.data_buffer, buf, g_qbuf_pool.block_sizes[0]);
}

uint64_t umq_buf_to_id_with_header(umq_buf_list_t *header, char *buf, bool shm, bool *with_data)
{
    if (shm) {
        return 0;
    }

    *with_data = true;

    if (umq_qbuf_mode_get() == UMQ_BUF_SPLIT && QBUF_LIST_FIRST(header)->mempool_without_data == 1) {
        *with_data = false;
    }

    return umq_buf_to_id(buf, shm, *with_data);
}

static void release_thread_cache(uint64_t id);

static ALWAYS_INLINE local_block_pool_t *get_thread_cache(void)
{
    /* During TLS destruction the list may hold dangling nodes; never re-init
     * (which would push_back into the poisoned list) once we are exiting. */
    if (!g_thread_cache.inited && !g_tls_dtors_running) {
        for (uint32_t i = 0; i < UMQ_QBUF_SIZE_CLASS_MAX; i++) {
            QBUF_LIST_INIT(&g_thread_cache.block_pool.head_with_data[i]);
            g_thread_cache.block_pool.buf_cnt_with_data[i] = 0;
            g_thread_cache.block_pool.capacity_with_data[i] = 0;
        }
        g_thread_cache.block_pool.capacity_without_data = 0;
        QBUF_LIST_INIT(&g_thread_cache.block_pool.head_without_data);
        g_thread_cache.block_pool.buf_cnt_without_data = 0;
        (void)memset(&g_thread_cache.stats, 0, sizeof(g_thread_cache.stats));
        /* Use kernel TID (gettid via syscall, compatible with all glibc versions)
         * instead of pthread_self() (pthread_t address = ~15-digit number with
         * no mapping to ps/top). Kernel TID is a small integer matching what
         * `ps -L` / `top -H` report, so testers can correlate DFX TID rows
         * with OS-level per-thread diagnostics. */
        g_thread_cache.stats.tid = (uint64_t)syscall(SYS_gettid);
        g_thread_cache.inited = true;
        urpc_thread_closure_register(THREAD_CLOSURE_QBUF, 0, release_thread_cache);
        (void)pthread_spin_lock(&g_tls_stats_lock);
        urpc_list_push_back(&g_tls_register_head, &g_thread_cache.tls_node);
        (void)pthread_spin_unlock(&g_tls_stats_lock);
    }

    return &g_thread_cache.block_pool;
}

// release all thread cache to global pool. should be called when thread exits
static ALWAYS_INLINE void release_thread_cache(uint64_t id)
{
    (void)id;
    if (!g_thread_cache.inited) {
        return;
    }

    /* During process exit, glibc runs __call_tls_dtors() which destroys each
     * thread's urpc_thread_closure, in turn calling us. By this point other
     * threads' TLS nodes in g_tls_register_head may already be dangling (their
     * storage freed) but still linked into the list. Any urpc_list_remove()
     * dereferences adjacent nodes -> SEGV. Skip all cross-thread list ops and
     * global-pool returns; the per-thread buf memory points into the global
     * pool (not thread-malloc'd), so leaking it is acceptable at exit. */
    if (g_tls_dtors_running) {
        g_thread_cache.inited = false;
        return;
    }

    if (!g_qbuf_pool.inited) {
        if (urpc_list_is_in_list(&g_thread_cache.tls_node)) {
            urpc_list_remove(&g_thread_cache.tls_node);
        }
        g_thread_cache.inited = false;
        return;
    }

    (void)pthread_spin_lock(&g_tls_stats_lock);
    if (urpc_list_is_in_list(&g_thread_cache.tls_node)) {
        urpc_list_remove(&g_thread_cache.tls_node);
    }
    /* Set inited=false AFTER we're done with the list, but BEFORE touching
     * block_pool below. Do NOT call get_thread_cache() here: it would see
     * inited==false and re-register us into g_tls_register_head (which may
     * hold dangling nodes from threads killed by exit()). Access block_pool
     * directly via &g_thread_cache.block_pool. */
    g_thread_cache.inited = false;
    (void)pthread_spin_unlock(&g_tls_stats_lock);

    local_block_pool_t *local_pool = &g_thread_cache.block_pool;
    uint64_t return_buf_cnt;
    uint64_t total_tls_cap[UMQ_QBUF_SIZE_CLASS_MAX] = {0};

    for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
        total_tls_cap[sc] = local_pool->capacity_with_data[sc];
        if (local_pool->head_with_data[sc].first == NULL) {
            continue;
        }
        (void)pthread_spin_lock(&g_qbuf_pool.block_pool[sc].global_mutex);
        return_buf_cnt = return_list_to_pools(QBUF_LIST_FIRST(&local_pool->head_with_data[sc]),
                                              &g_qbuf_pool.block_pool[sc].head_with_data,
                                              &g_qbuf_pool.block_pool[sc].buf_cnt_with_data, true, sc);
        local_pool->buf_cnt_with_data[sc] -= return_buf_cnt;
        g_thread_cache.stats.tls_return_buf_cnt_with_data += return_buf_cnt;
        g_thread_cache.stats.sc_tls_return_buf_cnt[sc] += return_buf_cnt;
        (void)pthread_spin_unlock(&g_qbuf_pool.block_pool[sc].global_mutex);
    }

    if (local_pool->head_without_data.first != NULL) {
        (void)pthread_spin_lock(&g_qbuf_pool.block_pool[0].global_mutex);
        return_buf_cnt = return_list_to_pools(QBUF_LIST_FIRST(&local_pool->head_without_data),
                                              &g_qbuf_pool.block_pool[0].head_without_data,
                                              &g_qbuf_pool.block_pool[0].buf_cnt_without_data, false, 0);
        (void)__atomic_fetch_sub(&local_pool->buf_cnt_without_data, return_buf_cnt, __ATOMIC_RELAXED);
        g_thread_cache.stats.tls_return_buf_cnt_without_data += return_buf_cnt;
        (void)pthread_spin_unlock(&g_qbuf_pool.block_pool[0].global_mutex);
    }

    for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
        if (total_tls_cap[sc] > 0) {
            __atomic_fetch_sub(&g_total_local_cap_with_data_cnt[sc], total_tls_cap[sc], __ATOMIC_RELAXED);
        }
    }
    __atomic_fetch_sub(&g_total_local_cap_without_data, local_pool->capacity_without_data, __ATOMIC_RELAXED);
}

static bool umq_qbuf_exp_pool_inner_uninit(qbuf_expansion_pool_t *exp_pool, bool with_data)
{
    /* Mark as not inited first so the shrink thread skips processing
     * any remaining tasks after its current decay sleep. */
    (void)pthread_spin_lock(&exp_pool->expansion_pool_lock);
    exp_pool->inited = false;
    (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);

    /* Signal the dedicated shrink thread to stop and wait for it to exit.
     * pthread_join guarantees the thread is fully dead before we proceed
     * to clean up slots and destroy locks — no lock-leak timeout needed.
     * stop and the created flag are both written under the task-list mutex
     * (qbuf_exp_pool_shrink_thread_ensure may retry creation concurrently),
     * so the join decision is read under the same mutex: either the lazy
     * create serialized first (flag read true → joined below) or stop is
     * seen first (no new thread can be created any more). */
    (void)pthread_mutex_lock(&exp_pool->shrink_task_list.mutex);
    exp_pool->shrink_task_list.stop = true;
    bool join_shrink = exp_pool->shrink_thread_created;
    (void)pthread_cond_signal(&exp_pool->shrink_task_list.cond);
    (void)pthread_mutex_unlock(&exp_pool->shrink_task_list.mutex);
    if (join_shrink) {
        (void)pthread_join(exp_pool->shrink_thread, NULL);
        exp_pool->shrink_thread_created = false;
    }

    /* Same hard stop+join for this pool's dedicated expand thread: it may be
     * mid-expand_global_pool_impl touching slots/locks. join guarantees it is
     * dead before the slot teardown below. Same mutex protocol as shrink —
     * pairs with qbuf_exp_pool_expand_thread_ensure. */
    (void)pthread_mutex_lock(&exp_pool->expand_task_list.mutex);
    exp_pool->expand_task_list.stop = true;
    bool join_expand = exp_pool->expand_thread_created;
    (void)pthread_cond_signal(&exp_pool->expand_task_list.cond);
    (void)pthread_mutex_unlock(&exp_pool->expand_task_list.mutex);
    if (join_expand) {
        (void)pthread_join(exp_pool->expand_thread, NULL);
        exp_pool->expand_thread_created = false;
    }

    /* Both dedicated threads (shrink + expand) are stopped and joined above —
     * no thread can touch slots any more. */
    (void)pthread_spin_lock(&exp_pool->expansion_pool_lock);
    qbuf_expansion_pool_slot_t *slot;
    qbuf_expansion_pool_slot_t *next_slot;
    URPC_LIST_FOR_EACH_SAFE(slot, next_slot, node, &exp_pool->slot_list)
    {
        urpc_list_remove(&slot->node);
        if (with_data && g_qbuf_pool.seg_ops.unregister_seg_callback != NULL && slot->buffer != NULL) {
            uint16_t mempool_id = (uint16_t)(slot->slot_id + QBUF_POOL_EXP_SLOT_ID_MIN);
            g_qbuf_pool.seg_ops.unregister_seg_callback(NULL, mempool_id);
        }
        urpc_id_generator_free(&g_global_exp_id_gen, slot->slot_id);
        if (slot->buffer != NULL) {
            free(slot->buffer);
        }
        if (slot->slot_id < QBUF_POOL_EXP_SLOT_TABLE_SIZE) {
            g_exp_slot_table[slot->slot_id] = NULL;
            exp_addr_remove(slot->slot_id);
        }
        free(slot);
    }
    urpc_list_init(&exp_pool->slot_list);
    exp_pool->slot_count = 0;
    exp_pool->expansion_count = 0;
    exp_pool->partial_slot_count = 0;
    (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);

    /* Drain remaining shrink tasks */
    (void)pthread_mutex_lock(&exp_pool->shrink_task_list.mutex);
    async_shrink_pool_param_t *cur_node, *next_node;
    URPC_LIST_FOR_EACH_SAFE(cur_node, next_node, node, &exp_pool->shrink_task_list.head)
    {
        urpc_list_remove(&cur_node->node);
        free(cur_node);
    }
    (void)pthread_mutex_unlock(&exp_pool->shrink_task_list.mutex);

    /* Drain remaining expand tasks — queued but never executed; the
     * is_expanding flag they hold is reset at the end of this function. */
    (void)pthread_mutex_lock(&exp_pool->expand_task_list.mutex);
    async_expand_pool_param_t *expand_node, *expand_next;
    URPC_LIST_FOR_EACH_SAFE(expand_node, expand_next, node, &exp_pool->expand_task_list.head)
    {
        urpc_list_remove(&expand_node->node);
        free(expand_node);
    }
    (void)pthread_mutex_unlock(&exp_pool->expand_task_list.mutex);

    (void)pthread_spin_destroy(&exp_pool->expansion_pool_lock);
    (void)pthread_mutex_destroy(&exp_pool->shrink_task_list.mutex);
    (void)pthread_cond_destroy(&exp_pool->shrink_task_list.cond);
    (void)pthread_mutex_destroy(&exp_pool->expand_task_list.mutex);
    (void)pthread_cond_destroy(&exp_pool->expand_task_list.cond);

    __atomic_store_n(&exp_pool->is_expanding, 0, __ATOMIC_RELEASE);
    return true;
}

static int umq_qbuf_exp_pool_inner_init(qbuf_expansion_pool_t *exp_pool, const qbuf_pool_cfg_t *cfg, bool with_data,
                                        uint32_t sc)
{
    exp_pool->expansion_count = 0;
    exp_pool->partial_slot_count = 0;
    exp_pool->slot_count = 0;
    exp_pool->last_expand_failed = 0;
    if (with_data) {
        uint32_t blk_size = g_qbuf_pool.block_sizes[sc];
        exp_pool->expansion_block_count = g_qbuf_pool.expansion_size / blk_size;
        if (exp_pool->expansion_block_count == 0) {
            exp_pool->expansion_block_count = QBUF_POOL_MIN_EXP_BLK_CNT;
        }
        if (g_qbuf_pool.mode == UMQ_BUF_SPLIT) {
            exp_pool->sub_slot_blk_count = QBUF_MEMALIGN_SIZE / (blk_size + (uint32_t)sizeof(umq_buf_t));
        } else {
            exp_pool->sub_slot_blk_count = QBUF_MEMALIGN_SIZE / blk_size;
        }
        exp_pool->sub_slot_count =
            (exp_pool->expansion_block_count + exp_pool->sub_slot_blk_count - 1) / exp_pool->sub_slot_blk_count;
        exp_pool->sub_slot_data_buf_size = exp_pool->sub_slot_blk_count * blk_size;
    } else {
        exp_pool->expansion_block_count =
            (uint32_t)(QBUF_POOL_LOW_MEMORY_LIMIT_OF_WITHOUT_DATA / sizeof(umq_buf_t));
        /* Static expand threshold (shrink admission is post-shrink based,
         * see without_data_shrink_admitted — no separate shrink line). */
        exp_pool->trigger_expand_block_num =
            (uint64_t)QBUF_POOL_INITIAL_NODATA_BUF_CNT * g_qbuf_pool.expansion_threshold / 100;
    }
    urpc_list_init(&exp_pool->slot_list);
    urpc_list_init(&exp_pool->shrink_task_list.head);
    exp_pool->shrink_task_list.stop = false;
    urpc_list_init(&exp_pool->expand_task_list.head);
    exp_pool->expand_task_list.stop = false;
    (void)pthread_spin_init(&exp_pool->expansion_pool_lock, PTHREAD_PROCESS_PRIVATE);
    (void)pthread_mutex_init(&exp_pool->shrink_task_list.mutex, NULL);
    (void)pthread_cond_init(&exp_pool->shrink_task_list.cond, NULL);
    (void)pthread_mutex_init(&exp_pool->expand_task_list.mutex, NULL);
    (void)pthread_cond_init(&exp_pool->expand_task_list.cond, NULL);
    exp_pool->inited = true;
    exp_pool->shrink_thread_created = false;
    exp_pool->expand_thread_created = false;

    /* Create dedicated shrink thread for this expansion pool. The thread
     * persists for the pool's lifetime, waiting on a condvar when idle. */
    if (pthread_create(&exp_pool->shrink_thread, NULL, async_shrink_global_pool_callback, (void *)exp_pool) != 0) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "create shrink thread failed, errno: %d\n", errno);
    } else {
        exp_pool->shrink_thread_created = true;
    }

    /* Create dedicated expand thread for this pool (mirrors shrink). Failure
     * is tolerated and NOT permanent: the producers retry creation lazily via
     * qbuf_exp_pool_expand_thread_ensure / qbuf_exp_pool_shrink_thread_ensure
     * on each trigger, so a transient failure only drops the triggers that
     * arrive while it persists. Log the return code — pthread_create does not
     * set errno. */
    int expand_rc = pthread_create(&exp_pool->expand_thread, NULL, async_expand_global_pool_callback, (void *)exp_pool);
    if (expand_rc != 0) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "create expand thread failed, rc: %d\n", expand_rc);
    } else {
        exp_pool->expand_thread_created = true;
    }
    return UMQ_SUCCESS;
}

/* When disable_scale_cap is true, the expansion pool never allocates slots, but
 * its slot_list and locks must still be initialized so that traversals (e.g.
 * umq_qbuf_data_to_head_escape) encounter a valid empty list instead of
 * zero-filled memory (slot_list.next==NULL → URPC_LIST_FOR_EACH dereferences
 * NULL → SEGV). This does only the list/lock init, skipping block-count
 * computation that would divide by g_qbuf_pool.block_sizes[sc] — those fields
 * stay zero and are never read because no slots are ever allocated. */
static void umq_qbuf_exp_pool_minimal_init(qbuf_expansion_pool_t *exp_pool)
{
    urpc_list_init(&exp_pool->slot_list);
    urpc_list_init(&exp_pool->shrink_task_list.head);
    exp_pool->shrink_task_list.stop = false;
    urpc_list_init(&exp_pool->expand_task_list.head);
    exp_pool->expand_task_list.stop = false;
    (void)pthread_spin_init(&exp_pool->expansion_pool_lock, PTHREAD_PROCESS_PRIVATE);
    (void)pthread_mutex_init(&exp_pool->shrink_task_list.mutex, NULL);
    (void)pthread_cond_init(&exp_pool->shrink_task_list.cond, NULL);
    (void)pthread_mutex_init(&exp_pool->expand_task_list.mutex, NULL);
    (void)pthread_cond_init(&exp_pool->expand_task_list.cond, NULL);
    exp_pool->shrink_thread_created = false;
    exp_pool->expand_thread_created = false;
    exp_pool->inited = false;
}

/* Counterpart to umq_qbuf_exp_pool_minimal_init: destroy only the locks.
 * No slots exist, so no slot cleanup or async-wait is needed. */
static void umq_qbuf_exp_pool_minimal_uninit(qbuf_expansion_pool_t *exp_pool)
{
    (void)pthread_spin_destroy(&exp_pool->expansion_pool_lock);
    (void)pthread_mutex_destroy(&exp_pool->shrink_task_list.mutex);
    (void)pthread_cond_destroy(&exp_pool->shrink_task_list.cond);
    (void)pthread_mutex_destroy(&exp_pool->expand_task_list.mutex);
    (void)pthread_cond_destroy(&exp_pool->expand_task_list.cond);
}

/* Push an expand task to the pool's dedicated worker. Returns false (task
 * NOT queued, caller keeps ownership) when the worker is stopping/stopped —
 * the caller must then clear is_expanding so sync-wait callers do not block
 * on a task that will never run. */
static bool async_expand_push_param(qbuf_expansion_pool_t *exp_pool, async_expand_pool_param_t *param)
{
    bool pushed = false;
    (void)pthread_mutex_lock(&exp_pool->expand_task_list.mutex);
    if (!exp_pool->expand_task_list.stop) {
        urpc_list_push_back(&exp_pool->expand_task_list.head, &param->node);
        (void)pthread_cond_signal(&exp_pool->expand_task_list.cond);
        pushed = true;
    }
    (void)pthread_mutex_unlock(&exp_pool->expand_task_list.mutex);
    return pushed;
}

/* Pop one expand task. Returns NULL when the queue is empty OR the pool is
 * stopping — checking stop under the same lock makes the worker's drain loop
 * exit promptly on teardown (queued leftovers are freed by
 * umq_qbuf_exp_pool_inner_uninit) instead of executing every pending
 * expansion before pthread_join can return. */
static async_expand_pool_param_t *async_expand_pop_param(qbuf_expansion_pool_t *exp_pool)
{
    async_expand_pool_param_t *param = NULL;
    (void)pthread_mutex_lock(&exp_pool->expand_task_list.mutex);
    if (!exp_pool->expand_task_list.stop) {
        URPC_LIST_FIRST_NODE(param, node, &exp_pool->expand_task_list.head);
        if (param != NULL) {
            urpc_list_remove(&param->node);
        }
    }
    (void)pthread_mutex_unlock(&exp_pool->expand_task_list.mutex);
    return param;
}

static int umq_qbuf_expansion_pool_init(const qbuf_pool_cfg_t *cfg)
{
    if (cfg->disable_scale_cap) {
        for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
            umq_qbuf_exp_pool_minimal_init(&g_qbuf_pool.exp_pool_with_data[sc]);
        }
        umq_qbuf_exp_pool_minimal_init(&g_qbuf_pool.exp_pool_without_data);
        return UMQ_SUCCESS;
    }
    for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
        int ret = umq_qbuf_exp_pool_inner_init(&g_qbuf_pool.exp_pool_with_data[sc], cfg, true, sc);
        if (ret != UMQ_SUCCESS) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "init expansion pool with data sc %u failed, ret %d\n", sc, ret);
            for (uint32_t j = 0; j < sc; j++) {
                umq_qbuf_exp_pool_inner_uninit(&g_qbuf_pool.exp_pool_with_data[j], true);
            }
            return ret;
        }
    }
    int ret = umq_qbuf_exp_pool_inner_init(&g_qbuf_pool.exp_pool_without_data, cfg, false, 0);
    if (ret != UMQ_SUCCESS) {
        for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
            umq_qbuf_exp_pool_inner_uninit(&g_qbuf_pool.exp_pool_with_data[sc], true);
        }
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "init expansion pool without data failed, ret %d\n", ret);
        return ret;
    }
    /* Each pool's dedicated expand thread was created inside its own
     * umq_qbuf_exp_pool_inner_init, after that pool's slots/locks were ready.
     * Tasks cannot arrive earlier: producers run only from the alloc path,
     * which starts after umq_qbuf_pool_init completes. */
    return UMQ_SUCCESS;
}

static bool umq_qbuf_expansion_pool_uninit(void)
{
    if (g_qbuf_pool.disable_scale_cap) {
        for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
            umq_qbuf_exp_pool_minimal_uninit(&g_qbuf_pool.exp_pool_with_data[sc]);
        }
        umq_qbuf_exp_pool_minimal_uninit(&g_qbuf_pool.exp_pool_without_data);
        return true;
    }
    /* Each pool's dedicated shrink+expand threads are stopped and joined
     * inside umq_qbuf_exp_pool_inner_uninit before its own slots are freed —
     * per-pool teardown is self-contained, no global stop point needed. */
    bool all_ok = true;
    for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
        if (!umq_qbuf_exp_pool_inner_uninit(&g_qbuf_pool.exp_pool_with_data[sc], true)) {
            all_ok = false;
        }
    }
    if (!umq_qbuf_exp_pool_inner_uninit(&g_qbuf_pool.exp_pool_without_data, false)) {
        all_ok = false;
    }
    return all_ok;
}

static bool tls_qbuf_pool_depth_in_range(uint64_t tls_depth)
{
    return tls_depth >= QBUF_POOL_TLS_QBUF_DEPTH_MIN
        && tls_depth <= QBUF_POOL_TLS_QBUF_DEPTH_MAX;
}

static int init_size_class_config(const qbuf_pool_cfg_t *cfg, uint64_t max_umq_buf_pool_size)
{
    uint32_t base = umq_buf_size_small();
    uint32_t count = (cfg->size_class_count == 0) ? QBUF_POOL_DEFAULT_SIZE_CLASS_COUNT : cfg->size_class_count;

    if (count < 1 || count > UMQ_QBUF_SIZE_CLASS_MAX) {
        UMQ_VLOG_ERR(VLOG_UMQ, "size_class_count %u out of range [1, %u]\n", count, UMQ_QBUF_SIZE_CLASS_MAX);
        return -UMQ_ERR_EINVAL;
    }
    if (base < QBUF_POOL_BLOCK_SIZE_ALIGN || base > QBUF_POOL_MAX_BLOCK_SIZE ||
        base % QBUF_POOL_BLOCK_SIZE_ALIGN != 0) {
        UMQ_VLOG_ERR(VLOG_UMQ, "base block_size %u is not 4K * 2^n\n", base);
        return -UMQ_ERR_EINVAL;
    }

    if (cfg->explicit_block_sizes[0] == 0) {
        UMQ_VLOG_ERR(VLOG_UMQ, "explicit_block_sizes[] is not filled (size_class_count=%u)\n", count);
        return -UMQ_ERR_EINVAL;
    }
    if (cfg->explicit_block_sizes[0] != base) {
        UMQ_VLOG_ERR(VLOG_UMQ, "explicit_block_sizes[0]=%u must equal base block_size %u\n",
                     cfg->explicit_block_sizes[0], base);
        return -UMQ_ERR_EINVAL;
    }
    for (uint32_t i = 0; i < count; i++) {
        uint32_t bs = cfg->explicit_block_sizes[i];
        if (bs == 0 || bs > QBUF_POOL_MAX_BLOCK_SIZE || bs % QBUF_POOL_BLOCK_SIZE_ALIGN != 0) {
            UMQ_VLOG_ERR(VLOG_UMQ, "explicit_block_sizes[%u]=%u invalid (must be 4K*2^n, <= %u)\n",
                         i, bs, QBUF_POOL_MAX_BLOCK_SIZE);
            return -UMQ_ERR_EINVAL;
        }
        if (i > 0 && bs <= g_qbuf_pool.block_sizes[i - 1]) {
            UMQ_VLOG_ERR(VLOG_UMQ, "explicit_block_sizes not ascending: [%u]=%u <= [%u]=%u\n",
                         i, bs, i - 1, g_qbuf_pool.block_sizes[i - 1]);
            return -UMQ_ERR_EINVAL;
        }
        /* posix_memalign uses block_size[sc] as alignment (umq_qbuf_alloc_escape),
         * which requires apower of 2 -- reject non-2^n sizes here*/
        if ((bs & (bs - 1)) != 0) {
            UMQ_VLOG_ERR(VLOG_UMQ, "explicit_block_sizes[%u]=%u not power of 2\n", i, bs);
            return -UMQ_ERR_EINVAL;
        }
        if (i > 0 && bs % g_qbuf_pool.block_sizes[i - 1] != 0) {
            UMQ_VLOG_ERR(VLOG_UMQ, "explicit_block_sizes[%u]=%u not multiple of [%u]=%u (alignment)\n",
                         i, bs, i - 1, g_qbuf_pool.block_sizes[i - 1]);
            return -UMQ_ERR_EINVAL;
        }
        g_qbuf_pool.block_sizes[i] = bs;
    }

    uint64_t exp_size = (cfg->expansion_size == 0) ? QBUF_POOL_DEFAULT_EXPANSION_SIZE : cfg->expansion_size;
    if (exp_size < QBUF_POOL_MIN_EXPANSION_SIZE || exp_size > QBUF_POOL_MAX_EXPANSION_SIZE ||
        exp_size % QBUF_POOL_MIN_EXPANSION_SIZE != 0) {
        UMQ_VLOG_WARN(VLOG_UMQ, "expansion_size %llu invalid (must be in [%llu, %llu] and multiple of %llu), "
                      "will use default\n",
                      (unsigned long long)exp_size,
                      (unsigned long long)QBUF_POOL_MIN_EXPANSION_SIZE,
                      (unsigned long long)QBUF_POOL_MAX_EXPANSION_SIZE,
                      (unsigned long long)QBUF_POOL_MIN_EXPANSION_SIZE);
        exp_size = QBUF_POOL_DEFAULT_EXPANSION_SIZE;
    }
    if (!cfg->disable_scale_cap && (uint64_t)g_qbuf_pool.block_sizes[count - 1] > exp_size) {
        UMQ_VLOG_ERR(VLOG_UMQ, "max block_size %u exceeds expansion_size %llu\n", g_qbuf_pool.block_sizes[count - 1],
                     (unsigned long long)exp_size);
        return -UMQ_ERR_EINVAL;
    }
    g_qbuf_pool.size_class_count = count;
    g_qbuf_pool.mode = cfg->mode;
    g_qbuf_pool.total_size = cfg->total_size;
    g_qbuf_pool.headroom_size = cfg->headroom_size;
    g_qbuf_pool.data_size = base;
    g_qbuf_pool.disable_scale_cap = cfg->disable_scale_cap;
    if (max_umq_buf_pool_size < g_total_len) {
        UMQ_VLOG_ERR(VLOG_UMQ,
                     "max_umq_buf_pool_size %llu < g_total_len %llu, "
                     "expansion_mem_size_max would underflow\n",
                     (unsigned long long)max_umq_buf_pool_size, (unsigned long long)g_total_len);
        return -UMQ_ERR_EINVAL;
    }
    g_qbuf_pool.expansion_mem_size_max = max_umq_buf_pool_size - g_total_len;
    g_qbuf_pool.seg_ops = cfg->seg_ops;
    if (cfg->tls_qbuf_pool_depth != 0 && tls_qbuf_pool_depth_in_range(cfg->tls_qbuf_pool_depth)) {
        g_qbuf_pool.tls_qbuf_pool_depth = cfg->tls_qbuf_pool_depth;
    } else {
        if (cfg->tls_qbuf_pool_depth != 0) {
            UMQ_VLOG_WARN(VLOG_UMQ, "tls_qbuf_pool_depth %llu out of range [%u, %u], will use default\n",
                (unsigned long long)cfg->tls_qbuf_pool_depth,
                QBUF_POOL_TLS_QBUF_DEPTH_MIN, QBUF_POOL_TLS_QBUF_DEPTH_MAX);
        }
        g_qbuf_pool.tls_qbuf_pool_depth = cfg->disable_scale_cap ? QBUF_POOL_TLS_MAX : umq_qbuf_pool_tls_depth();
    }

    if (cfg->tls_expand_qbuf_pool_depth != 0 && tls_qbuf_pool_depth_in_range(cfg->tls_expand_qbuf_pool_depth)) {
        g_qbuf_pool.tls_expand_qbuf_pool_depth = cfg->tls_expand_qbuf_pool_depth;
    } else {
        g_qbuf_pool.tls_expand_qbuf_pool_depth = g_qbuf_pool.tls_qbuf_pool_depth / QBUF_POOL_TLS_EXPAND_DEPTH_DIVISOR;
        if (cfg->tls_expand_qbuf_pool_depth != 0) {
            UMQ_VLOG_WARN(VLOG_UMQ, "tls_expand_qbuf_pool_depth %llu out of range [%u, %u], will use default\n",
                (unsigned long long)cfg->tls_expand_qbuf_pool_depth,
                QBUF_POOL_TLS_QBUF_DEPTH_MIN, QBUF_POOL_TLS_QBUF_DEPTH_MAX);
        }
    }

    g_qbuf_pool.expansion_size = exp_size;
    g_qbuf_pool.expansion_threshold = (cfg->expansion_threshold == 0 ||
        cfg->expansion_threshold > QBUF_POOL_EXPANSION_THRESHOLD_MAX) ?
        QBUF_POOL_DEFAULT_EXPANSION_THRESHOLD : cfg->expansion_threshold;
    g_qbuf_pool.disable_malloc_escape = cfg->disable_malloc_escape;
    if (cfg->shrink_decay_ms > QBUF_POOL_SHRINK_DECAY_MS_MAX) {
        UMQ_VLOG_WARN(VLOG_UMQ, "shrink_decay_ms %u out of range [0, %u], will use default %u\n",
            cfg->shrink_decay_ms, QBUF_POOL_SHRINK_DECAY_MS_MAX, QBUF_POOL_SHRINK_DECAY_MS_DEFAULT);
        g_qbuf_pool.shrink_decay_ms = QBUF_POOL_SHRINK_DECAY_MS_DEFAULT;
    } else {
        g_qbuf_pool.shrink_decay_ms = cfg->shrink_decay_ms;
    }

    for (uint32_t i = 0; i < count; i++) {
        g_qbuf_pool.per_sc_block_counts[i] = cfg->per_sc_block_counts[i];
        g_qbuf_pool.per_sc_tls_qbuf_pool_depth[i] = cfg->per_sc_tls_qbuf_pool_depth[i];
    }

    for (uint32_t _sc = 0; _sc < count; _sc++) {
        UMQ_VLOG_INFO(VLOG_UMQ, "  sc=%u: blk_size=%u initial_blocks=%llu tls_depth=%llu\n", _sc,
                      g_qbuf_pool.block_sizes[_sc],
                      (unsigned long long)g_qbuf_pool.per_sc_block_counts[_sc],
                      (unsigned long long)g_qbuf_pool.per_sc_tls_qbuf_pool_depth[_sc]);
    }

    return 0;
}

static void init_split_mode_layout(const qbuf_pool_cfg_t *cfg, uint32_t count)
{
    // Layout B: centralized data, headers, ext. Data regions are laid out in DESCENDING
    // block_size order. init_size_class_config() enforces that each larger block_size is an
    // exact multiple of every smaller one, so placing larger SCs first keeps prev_end aligned
    // to each subsequent (smaller) block_size, eliminating per-SC alignment padding.
    // The sc index space is left untouched; only the write order changes.
    uint64_t blk_nums[UMQ_QBUF_SIZE_CLASS_MAX];
    uint64_t total_blk_num = 0;
    uint64_t total_header_size = 0;
    char *data_ptr = (char *)cfg->buf_addr;

    // Build descending (largest block_size first) write order over non-lazy SCs only.
    uint32_t order[UMQ_QBUF_SIZE_CLASS_MAX];
    uint32_t order_cnt = 0;
    for (int32_t si = (int32_t)count - 1; si >= 0; si--) {
        uint32_t sc = (uint32_t)si;
        if (g_qbuf_pool.per_sc_block_counts[sc] == 0) {
            continue;
        }
        order[order_cnt++] = sc;
    }

    for (uint32_t sc = 0; sc < count; sc++) {
        blk_nums[sc] = 0;
        if (g_qbuf_pool.per_sc_block_counts[sc] == 0) {
            g_qbuf_pool.data_region_start[sc] = NULL;
            g_qbuf_pool.data_region_end[sc] = NULL;
        }
    }
    for (uint32_t k = 0; k < order_cnt; k++) {
        uint32_t sc = order[k];
        uint32_t blk_size = g_qbuf_pool.block_sizes[sc];
        uint64_t blk_num = g_qbuf_pool.per_sc_block_counts[sc];
        blk_nums[sc] = blk_num;
        total_blk_num += blk_num;
        total_header_size += blk_num * sizeof(umq_buf_t);
        data_ptr = (char *)(((uintptr_t)data_ptr + blk_size - 1) & ~((uintptr_t)blk_size - 1));
        g_qbuf_pool.data_region_start[sc] = data_ptr;
        data_ptr += blk_num * blk_size;
        g_qbuf_pool.data_region_end[sc] = data_ptr;
    }

    g_qbuf_pool.data_buffer = cfg->buf_addr;
    g_qbuf_pool.header_buffer = data_ptr;
    g_qbuf_pool.ext_header_buffer = data_ptr + total_header_size;
    g_qbuf_pool.total_block_num = total_blk_num;

    // Header region is laid out in the same descending order as data regions. header_region_start[sc]
    // still indexes by sc; the physical placement just follows `order[]`.
    char *header_cur = (char *)g_qbuf_pool.header_buffer;
    (void)memset(g_qbuf_pool.header_region_start, 0, sizeof(g_qbuf_pool.header_region_start));
    for (uint32_t k = 0; k < order_cnt; k++) {
        uint32_t sc = order[k];
        uint32_t blk_size = g_qbuf_pool.block_sizes[sc];
        uint64_t blk_num = blk_nums[sc];
        g_qbuf_pool.header_region_start[sc] = header_cur;
        for (uint64_t i = 0; i < blk_num; i++) {
            umq_buf_t *buf = (umq_buf_t *)(header_cur + i * sizeof(umq_buf_t));
            buf->umqh = UMQ_INVALID_HANDLE;
            buf->buf_size = blk_size + (uint32_t)sizeof(umq_buf_t);
            buf->data_size = blk_size;
            buf->total_data_size = buf->data_size;
            buf->headroom_size = 0;
            buf->buf_data = g_qbuf_pool.data_region_start[sc] + i * blk_size;
            buf->mempool_without_data = 0;
            buf->mempool_id = 0;
            buf->alloc_state = QBUF_ALLOC_STATE_FREE;
            (void)memset(buf->qbuf_ext, 0, sizeof(buf->qbuf_ext));
            QBUF_LIST_INSERT_HEAD(&g_qbuf_pool.block_pool[sc].head_with_data, buf);
        }
        g_qbuf_pool.block_pool[sc].buf_cnt_with_data = blk_num;
        g_qbuf_pool.block_pool[sc].buf_cnt_without_data = 0;
        update_with_data_expand_threshold(sc, &g_qbuf_pool.exp_pool_with_data[sc]);
        header_cur += blk_num * sizeof(umq_buf_t);
        UMQ_VLOG_INFO(VLOG_UMQ, "qbuf pool SPLIT: sc=%u blk_size=%u num=%lu\n", sc, blk_size,
                      (unsigned long)blk_num);
    }
    // Lazy SCs: zero block pool counts (no data region allocated). Dynamic
    // threshold starts at 0 (G=0, E=0) and turns positive on first expansion.
    for (uint32_t sc = 0; sc < count; sc++) {
        if (g_qbuf_pool.per_sc_block_counts[sc] != 0) {
            continue;
        }
        g_qbuf_pool.block_pool[sc].buf_cnt_with_data = 0;
        g_qbuf_pool.block_pool[sc].buf_cnt_without_data = 0;
        update_with_data_expand_threshold(sc, &g_qbuf_pool.exp_pool_with_data[sc]);
    }

    {
        uint64_t head_without_data_count = (uint64_t)QBUF_POOL_INITIAL_NODATA_BUF_CNT;
        for (uint64_t i = 0; i < head_without_data_count; i++) {
            umq_buf_t *head_buf = id_to_buf_without_data_split((char *)g_qbuf_pool.ext_header_buffer, i);
            head_buf->umqh = UMQ_INVALID_HANDLE;
            head_buf->buf_size = (uint32_t)sizeof(umq_buf_t);
            head_buf->data_size = 0;
            head_buf->total_data_size = 0;
            head_buf->headroom_size = 0;
            head_buf->buf_data = NULL;
            head_buf->mempool_without_data = 1;
            head_buf->mempool_id = 0;
            head_buf->alloc_state = QBUF_ALLOC_STATE_FREE;
            (void)memset(head_buf->qbuf_ext, 0, sizeof(head_buf->qbuf_ext));
            QBUF_LIST_INSERT_HEAD(&g_qbuf_pool.block_pool[0].head_without_data, head_buf);
        }
        g_qbuf_pool.block_pool[0].buf_cnt_without_data = head_without_data_count;
    }
}

static void init_combine_mode_layout(const qbuf_pool_cfg_t *cfg, uint32_t count)
{
    // Data regions are laid out in DESCENDING block_size order (same rationale as SPLIT:
    // each larger block_size is an exact multiple of every smaller one, so descending order
    // keeps every prev_end aligned to the next SC's block_size, eliminating alignment
    // padding). The sc index space is untouched; only the write order changes.
    uint64_t blk_nums[UMQ_QBUF_SIZE_CLASS_MAX];
    uint64_t total_blk_num = 0;
    char *data_ptr = (char *)cfg->buf_addr;

    uint32_t order[UMQ_QBUF_SIZE_CLASS_MAX];
    uint32_t order_cnt = 0;
    for (int32_t si = (int32_t)count - 1; si >= 0; si--) {
        uint32_t sc = (uint32_t)si;
        if (g_qbuf_pool.per_sc_block_counts[sc] == 0) {
            continue;
        }
        order[order_cnt++] = sc;
    }

    for (uint32_t sc = 0; sc < count; sc++) {
        blk_nums[sc] = 0;
        if (g_qbuf_pool.per_sc_block_counts[sc] == 0) {
            g_qbuf_pool.data_region_start[sc] = NULL;
            g_qbuf_pool.data_region_end[sc] = NULL;
        }
    }
    for (uint32_t k = 0; k < order_cnt; k++) {
        uint32_t sc = order[k];
        uint32_t blk_size = g_qbuf_pool.block_sizes[sc];
        uint64_t blk_num = g_qbuf_pool.per_sc_block_counts[sc];
        blk_nums[sc] = blk_num;
        total_blk_num += blk_num;
        data_ptr = (char *)(((uintptr_t)data_ptr + blk_size - 1) & ~((uintptr_t)blk_size - 1));
        g_qbuf_pool.data_region_start[sc] = data_ptr;
        data_ptr += blk_num * blk_size;
        g_qbuf_pool.data_region_end[sc] = data_ptr;
    }

    g_qbuf_pool.data_buffer = cfg->buf_addr;
    g_qbuf_pool.header_buffer = NULL;
    g_qbuf_pool.ext_header_buffer = NULL;
    g_qbuf_pool.total_block_num = total_blk_num;

    for (uint32_t sc = 0; sc < count; sc++) {
        uint32_t blk_size = g_qbuf_pool.block_sizes[sc];
        uint64_t blk_num = blk_nums[sc];
        if (g_qbuf_pool.per_sc_block_counts[sc] == 0) {
            g_qbuf_pool.block_pool[sc].buf_cnt_with_data = 0;
            g_qbuf_pool.block_pool[sc].buf_cnt_without_data = 0;
            update_with_data_expand_threshold(sc, &g_qbuf_pool.exp_pool_with_data[sc]);
            continue;
        }
        for (uint64_t i = 0; i < blk_num; i++) {
            umq_buf_t *buf = (umq_buf_t *)(g_qbuf_pool.data_region_start[sc] + i * blk_size);
            buf->umqh = UMQ_INVALID_HANDLE;
            buf->buf_size = blk_size;
            buf->data_size = blk_size - (uint32_t)sizeof(umq_buf_t);
            buf->total_data_size = buf->data_size;
            buf->headroom_size = 0;
            buf->buf_data = (char *)buf + sizeof(umq_buf_t);
            buf->mempool_without_data = 0;
            buf->mempool_id = 0;
            buf->alloc_state = QBUF_ALLOC_STATE_FREE;
            (void)memset(buf->qbuf_ext, 0, sizeof(buf->qbuf_ext));
            QBUF_LIST_INSERT_HEAD(&g_qbuf_pool.block_pool[sc].head_with_data, buf);
        }
        g_qbuf_pool.block_pool[sc].buf_cnt_with_data = blk_num;
        g_qbuf_pool.block_pool[sc].buf_cnt_without_data = 0;
        update_with_data_expand_threshold(sc, &g_qbuf_pool.exp_pool_with_data[sc]);
    }
}

int umq_qbuf_pool_init(qbuf_pool_cfg_t *cfg)
{
    if (g_qbuf_pool.inited) {
        UMQ_VLOG_WARN(VLOG_UMQ, "qbuf pool has already been inited\n");
        return -UMQ_ERR_EEXIST;
    }

    uint64_t max_umq_buf_pool_size = cfg->umq_buf_pool_max_size == 0 ? QBUF_POOL_DEFAULT_EXPANSION_MEM_SIZE :
                                                                       cfg->umq_buf_pool_max_size;
    int sc_ret = init_size_class_config(cfg, max_umq_buf_pool_size);
    if (sc_ret != 0) {
        return sc_ret;
    }
    uint32_t count = g_qbuf_pool.size_class_count;

    // init global id gen and slot table
    if (!cfg->disable_scale_cap) {
        int id_ret =
            urpc_id_generator_init(&g_global_exp_id_gen, URPC_ID_GENERATOR_TYPE_BITMAP, QBUF_POOL_EXP_SLOT_TABLE_SIZE);
        if (id_ret != UMQ_SUCCESS) {
            UMQ_VLOG_ERR(VLOG_UMQ, "failed to init global_id_gen, ret: %d\n", id_ret);
            return -UMQ_ERR_ENOMEM;
        }
    }
    memset(g_exp_slot_table, 0, sizeof(g_exp_slot_table));
    memset(g_exp_addr, 0, sizeof(g_exp_addr));

    // init block_pool[] array
    for (uint32_t sc = 0; sc < count; sc++) {
        int bp_ret = umq_qbuf_block_pool_init(&g_qbuf_pool.block_pool[sc]);
        if (bp_ret != UMQ_SUCCESS) {
            UMQ_VLOG_ERR(VLOG_UMQ, "block pool init sc %u failed\n", sc);
            for (uint32_t j = 0; j < sc; j++) {
                umq_qbuf_block_pool_uninit(&g_qbuf_pool.block_pool[j]);
            }
            if (!cfg->disable_scale_cap) {
                urpc_id_generator_uninit(&g_global_exp_id_gen);
            }
            return UMQ_FAIL;
        }
    }

    int ret = umq_qbuf_expansion_pool_init(cfg);
    if (ret != UMQ_SUCCESS) {
        goto BLOCK_POOL_UNINIT;
    }

    if (cfg->mode == UMQ_BUF_SPLIT) {
        init_split_mode_layout(cfg, count);
    } else if (cfg->mode == UMQ_BUF_COMBINE) {
        init_combine_mode_layout(cfg, count);
    } else {
        UMQ_VLOG_ERR(VLOG_UMQ, "buf mode: %u is invalid\n", cfg->mode);
        ret = -UMQ_ERR_EINVAL;
        goto EXPANSION_POOL_UNINIT;
    }

    (void)pthread_spin_init(&g_tls_stats_lock, PTHREAD_PROCESS_PRIVATE);
    urpc_list_init(&g_tls_register_head);
    g_qbuf_pool.inited = true;
    for (uint32_t i = 0; i < UMQ_QBUF_SIZE_CLASS_MAX; i++) {
        g_escape_buf_cnt[i] = 0;
    }
    if (escape_registry_init() != 0) {
        UMQ_VLOG_ERR(VLOG_UMQ, "escape_registry_init failed\n");
        g_qbuf_pool.inited = false;
        /* Unwind via the label instead of returning early: the per-pool
         * shrink/expand threads were already created by
         * umq_qbuf_expansion_pool_init and must be stopped+joined here.
         * An early return would orphan them, and a retried init would
         * re-create threads and re-init mutexes the orphans block on. */
        (void)pthread_spin_destroy(&g_tls_stats_lock);
        ret = -UMQ_ERR_ENOMEM;
        goto EXPANSION_POOL_UNINIT;
    }
#ifdef UMQ_QBUF_DEBUG
    if (getenv("UMQ_QBUF_DEBUG") != NULL)
        umq_qbuf_set_debug(1);
#endif
    UMQ_VLOG_INFO(VLOG_UMQ, "=== QBUF POOL INIT ===\n");
    UMQ_VLOG_INFO(VLOG_UMQ, "mode=%s size_class_count=%u\n",
                  g_qbuf_pool.mode == UMQ_BUF_SPLIT ? "SPLIT" : "COMBINE", g_qbuf_pool.size_class_count);
    for (uint32_t _sc = 0; _sc < g_qbuf_pool.size_class_count; _sc++) {
        UMQ_VLOG_INFO(VLOG_UMQ, "  sc=%u: blk_size=%u global_with_data=%llu tls_depth=%llu trigger_expand=%llu\n", _sc,
                      g_qbuf_pool.block_sizes[_sc], (unsigned long long)g_qbuf_pool.block_pool[_sc].buf_cnt_with_data,
                      (unsigned long long)g_qbuf_pool.per_sc_tls_qbuf_pool_depth[_sc],
                      (unsigned long long)__atomic_load_n(
                          &g_qbuf_pool.exp_pool_with_data[_sc].trigger_expand_block_num, __ATOMIC_RELAXED));
    }
    UMQ_VLOG_INFO(VLOG_UMQ, "  global_without_data=%llu\n",
                  (unsigned long long)g_qbuf_pool.block_pool[0].buf_cnt_without_data);
    UMQ_VLOG_INFO(VLOG_UMQ, "  total_size=%llu expansion_mem_max=%llu\n",
                  (unsigned long long)g_qbuf_pool.total_size,
                  (unsigned long long)g_qbuf_pool.expansion_mem_size_max);
    UMQ_VLOG_INFO(VLOG_UMQ, "  exp_size=%llu exp_threshold=%u shrink_threshold=%u shrink_decay_ms=%u\n",
                  (unsigned long long)g_qbuf_pool.expansion_size, g_qbuf_pool.expansion_threshold,
                  (uint32_t)QBUF_POOL_SHRINK_FREE_RATIO_PCT, g_qbuf_pool.shrink_decay_ms);
    UMQ_VLOG_INFO(VLOG_UMQ, "  nd_tls_qbuf_depth=%llu nd_tls_expand_qbuf_depth=%llu\n",
                  (unsigned long long)g_qbuf_pool.tls_qbuf_pool_depth,
                  (unsigned long long)g_qbuf_pool.tls_expand_qbuf_pool_depth);
    UMQ_VLOG_INFO(VLOG_UMQ, "=== END QBUF POOL INIT ===\n");
    return UMQ_SUCCESS;

EXPANSION_POOL_UNINIT:
    (void)umq_qbuf_expansion_pool_uninit();

BLOCK_POOL_UNINIT:
    for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
        umq_qbuf_block_pool_uninit(&g_qbuf_pool.block_pool[sc]);
    }
    if (!cfg->disable_scale_cap) {
        urpc_id_generator_uninit(&g_global_exp_id_gen);
    }

    return ret;
}

void umq_qbuf_pool_uninit(void)
{
    if (!g_qbuf_pool.inited) {
        return;
    }

    UMQ_VLOG_SUMMARY(VLOG_UMQ, "=== POOL UNINIT ===\n");
    qbuf_dbg_print_summary();
    UMQ_VLOG_SUMMARY(VLOG_UMQ, "=== END POOL UNINIT ===\n");

    /* Clear dangling TLS nodes left by worker threads that already exited
     * (g_tls_dtors_running fast path skipped urpc_list_remove). These nodes
     * point to freed TLS storage and would cause SEGV if traversed by
     * release_thread_cache(0) below. Re-init the list to empty since all
     * worker threads are already joined at this point. */
    (void)pthread_spin_lock(&g_tls_stats_lock);
    urpc_list_init(&g_tls_register_head);
    (void)pthread_spin_unlock(&g_tls_stats_lock);

    release_thread_cache(0);

    (void)pthread_spin_destroy(&g_tls_stats_lock);

    bool exp_pool_ok = umq_qbuf_expansion_pool_uninit();

    for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
        umq_qbuf_block_pool_uninit(&g_qbuf_pool.block_pool[sc]);
    }
    if (!g_qbuf_pool.disable_scale_cap) {
        urpc_id_generator_uninit(&g_global_exp_id_gen);
    }
    g_qbuf_pool.inited = false;
    if (exp_pool_ok) {
        memset(&g_qbuf_pool, 0, sizeof(qbuf_pool_t));
    } else {
        /* Skip memset if teardown reported failure. Both async threads
         * (shrink, expand worker) are join-based, so no thread can still be
         * accessing g_qbuf_pool here; skipping only preserves the fields
         * for post-mortem diagnosis. */
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ,
            "skip memset of g_qbuf_pool: expansion pool async op still running\n");
    }

    for (uint32_t sc = 0; sc < UMQ_QBUF_SIZE_CLASS_MAX; sc++) {
        __atomic_store_n(&g_total_local_cap_with_data_cnt[sc], 0, __ATOMIC_RELAXED);
    }
    __atomic_store_n(&g_total_local_cap_without_data, 0, __ATOMIC_RELAXED);

    escape_registry_uninit();
}

static ALWAYS_INLINE int umq_qbuf_local_pool_fetch_and_expand(uint32_t needed, local_block_pool_t *local_pool,
                                                              bool with_data, uint32_t sc, uint64_t deadline_ns)
{
    int ret;
    uint32_t batch_cnt = with_data ? get_batch_count(sc) : umq_qbuf_pool_batch_cnt();

    if (g_qbuf_pool.disable_scale_cap) {
        g_dbg_expansion_happened = false; // reset expansion flag before alloc (sticky: once true, never reset to false)
        uint32_t fetch_count = 0;
        while (fetch_count < needed) {
            ret = fetch_from_global(&g_qbuf_pool.block_pool[sc], local_pool, with_data, sc, batch_cnt, deadline_ns);
            if (ret <= 0) {
                if (ret == -UMQ_ERR_ETIMEOUT) {
                    /* 等待异步扩容超时属高并发下的预期性背压，报 WARN；真正故障保持 ERR */
                    UMQ_LIMIT_VLOG_WARN(VLOG_UMQ,
                        "fetch from global timeout, ret: %d, with_data: %d,\n"
                        "fetch count: %u, sc: %u, batch_cnt: %u, deadline_ns: %llu\n",
                        ret, with_data, needed, sc, batch_cnt, (unsigned long long)deadline_ns);
                } else {
                    UMQ_LIMIT_VLOG_ERR(VLOG_UMQ,
                        "fetch from global failed, ret: %d, reason: %s, with_data: %d,\n"
                        "fetch count: %u, sc: %u, batch_cnt: %u, deadline_ns: %llu\n",
                        ret, strerror(-ret), with_data, needed, sc, batch_cnt, (unsigned long long)deadline_ns);
                }
                return ret;
            }
            fetch_count += (uint32_t)ret;
        }
        return UMQ_SUCCESS;
    }

    umq_buf_list_t *local_head;
    uint64_t *local_buf_cnt;
    uint64_t *stats_fetch_buf_cnt;
    if (with_data) {
        local_buf_cnt = &local_pool->buf_cnt_with_data[sc];
        local_head = &local_pool->head_with_data[sc];
        stats_fetch_buf_cnt = &g_thread_cache.stats.tls_fetch_buf_cnt_with_data;
    } else {
        local_buf_cnt = &local_pool->buf_cnt_without_data;
        local_head = &local_pool->head_without_data;
        stats_fetch_buf_cnt = &g_thread_cache.stats.tls_fetch_buf_cnt_without_data;
    }

    umq_buf_t *local_head_before = QBUF_LIST_FIRST(local_head);
    uint64_t local_cnt_before = *local_buf_cnt;

    uint32_t need_batch = (needed + batch_cnt - 1) / batch_cnt * batch_cnt;

    uint32_t fetch_count = 0;
    while (fetch_count < need_batch) {
        UMQ_VLOG_DEBUG(VLOG_UMQ, "FETCH: %s sc=%u need_batch=%u fetched=%u global=%llu exp_total=%llu mpool=%u\n",
                       with_data ? "data" : "nodata", sc, need_batch, fetch_count,
                       (unsigned long long)(with_data ? g_qbuf_pool.block_pool[sc].buf_cnt_with_data
                                                     : g_qbuf_pool.block_pool[0].buf_cnt_without_data),
                       (unsigned long long)(with_data ? g_qbuf_pool.exp_pool_with_data[sc].exp_total_block_num
                                                     : g_qbuf_pool.exp_pool_without_data.exp_total_block_num),
                       QBUF_LIST_FIRST(local_head) ? QBUF_LIST_FIRST(local_head)->mempool_id
                                                   : QBUF_POOL_MEMPOOL_ID_INVALID);
        ret = fetch_from_global(&g_qbuf_pool.block_pool[sc], local_pool, with_data, sc, batch_cnt, deadline_ns);
        UMQ_VLOG_DEBUG(VLOG_UMQ, "FETCH result: ret=%d mpool=%u\n", ret,
                       (ret > 0 && QBUF_LIST_FIRST(local_head)) ? QBUF_LIST_FIRST(local_head)->mempool_id
                                                                : QBUF_POOL_MEMPOOL_ID_INVALID);
        if (ret > 0 && !with_data) {
            if (qbuf_debug_on())
                g_dbg_stats.alloc_nodata_fetch_global += (uint64_t)ret;
        } else if (ret > 0 && with_data) {
            if (qbuf_debug_on())
                g_dbg_stats.alloc_with_data_fetch_global += (uint64_t)ret;
        }
        if (ret <= 0) {
            if (!any_escape_buf_exists()) {
                if (ret == -UMQ_ERR_ETIMEOUT) {
                    /* 等待异步扩容超时属高并发下的预期性背压，报 WARN；真正故障保持 ERR */
                    UMQ_LIMIT_VLOG_WARN(VLOG_UMQ,
                        "fetch from global timeout, ret: %d, with_data: %d,\n"
                        "fetch count: %u, sc: %u, batch_cnt: %u, deadline_ns: %llu\n",
                        ret, with_data, need_batch, sc, batch_cnt, (unsigned long long)deadline_ns);
                } else {
                    UMQ_LIMIT_VLOG_ERR(VLOG_UMQ,
                        "fetch from global failed, ret: %d, reason: %s, with_data: %d,\n"
                        "fetch count: %u, sc: %u, batch_cnt: %u, deadline_ns: %llu\n",
                        ret, strerror(-ret), with_data, need_batch, sc, batch_cnt, (unsigned long long)deadline_ns);
                }
                if (with_data) {
                    if (qbuf_debug_on())
                        g_dbg_stats.alloc_with_data_fetch_fail += (need_batch - fetch_count);
                }
                if (!with_data) {
                    if (qbuf_debug_on())
                        g_dbg_stats.alloc_nodata_fetch_fail += (need_batch - fetch_count);
                }
            }
            goto ROLLBACK;
        }
        fetch_count += (uint32_t)ret;
    }

    // High-water mark cap update: cap = max(cap, actual_holding), clamped by two-level budget
    if (with_data) {
        uint64_t actual_cnt = local_pool->buf_cnt_with_data[sc];
        uint64_t cur_cap = local_pool->capacity_with_data[sc];
        if (actual_cnt > cur_cap) {
            uint64_t delta = actual_cnt - cur_cap;
            // Clamp by per-thread budget: with_data per-thread cap = global cap / 2.
            // tls_expand_qbuf_pool_depth is reserved for without_data only.
            uint64_t per_thread_cap = g_qbuf_pool.per_sc_tls_qbuf_pool_depth[sc] / 2;
            if (cur_cap + delta > per_thread_cap) {
                delta = (cur_cap >= per_thread_cap) ? 0 : (per_thread_cap - cur_cap);
            }
            // Clamp by global budget
            uint64_t g_total = __atomic_load_n(&g_total_local_cap_with_data_cnt[sc], __ATOMIC_RELAXED);
            if (g_total + delta > g_qbuf_pool.per_sc_tls_qbuf_pool_depth[sc]) {
                delta = (g_total >= g_qbuf_pool.per_sc_tls_qbuf_pool_depth[sc])
                        ? 0
                        : (g_qbuf_pool.per_sc_tls_qbuf_pool_depth[sc] - g_total);
            }
            if (delta > 0) {
                local_pool->capacity_with_data[sc] += delta;
                __atomic_fetch_add(&g_total_local_cap_with_data_cnt[sc], delta, __ATOMIC_RELAXED);
            }
        }
    } else {
        uint64_t actual_cnt = __atomic_load_n(&local_pool->buf_cnt_without_data, __ATOMIC_RELAXED);
        uint64_t cur_cap = __atomic_load_n(&local_pool->capacity_without_data, __ATOMIC_RELAXED);
        if (actual_cnt > cur_cap) {
            uint64_t delta = actual_cnt - cur_cap;
            if (cur_cap + delta > g_qbuf_pool.tls_expand_qbuf_pool_depth) {
                delta = (cur_cap >= g_qbuf_pool.tls_expand_qbuf_pool_depth) ?
                            0 :
                            (g_qbuf_pool.tls_expand_qbuf_pool_depth - cur_cap);
            }
            uint64_t g_total = __atomic_load_n(&g_total_local_cap_without_data, __ATOMIC_RELAXED);
            if (g_total + delta > g_qbuf_pool.tls_qbuf_pool_depth) {
                delta = (g_total >= g_qbuf_pool.tls_qbuf_pool_depth) ? 0 : (g_qbuf_pool.tls_qbuf_pool_depth - g_total);
            }
            if (delta > 0) {
                (void)__atomic_fetch_add(&local_pool->capacity_without_data, (uint32_t)delta, __ATOMIC_RELAXED);
                __atomic_fetch_add(&g_total_local_cap_without_data, delta, __ATOMIC_RELAXED);
            }
        }
    }

    *stats_fetch_buf_cnt += fetch_count;
    if (with_data) {
        g_thread_cache.stats.sc_tls_fetch_buf_cnt[sc] += fetch_count;
    }
    return UMQ_SUCCESS;

ROLLBACK:
    UMQ_VLOG_DEBUG(VLOG_UMQ, "FETCH_ROLLBACK: %s sc=%u fetched=%u need=%u mpool=%u\n",
                   with_data ? "data" : "nodata", sc, fetch_count, need_batch,
                   local_head_before ? local_head_before->mempool_id : QBUF_POOL_MEMPOOL_ID_INVALID);
    thread_local_pool_rollback(local_head_before, local_cnt_before, local_pool, &g_qbuf_pool.block_pool[sc], with_data,
                               sc);
    return ret;
}

static ALWAYS_INLINE void thread_cache_self_shrink(bool with_data, uint32_t sc)
{
    if (g_qbuf_pool.disable_scale_cap) {
        return;
    }

    if (with_data) {
        uint64_t remaining = g_thread_cache.block_pool.buf_cnt_with_data[sc];
        uint64_t shrink = remaining / QBUF_POOL_SELF_SHRINK_RATIO;
        if (shrink < umq_qbuf_pool_shrink_threshold() || g_thread_cache.block_pool.capacity_with_data[sc] == 0) {
            return;
        }
        uint64_t cur_cap = __atomic_load_n(&g_thread_cache.block_pool.capacity_with_data[sc], __ATOMIC_RELAXED);
        if (shrink > cur_cap) {
            shrink = cur_cap;
        }
        (void)__atomic_fetch_sub(&g_thread_cache.block_pool.capacity_with_data[sc], shrink, __ATOMIC_RELAXED);
        __atomic_fetch_sub(&g_total_local_cap_with_data_cnt[sc], shrink, __ATOMIC_RELAXED);

        uint64_t new_cap = __atomic_load_n(&g_thread_cache.block_pool.capacity_with_data[sc], __ATOMIC_RELAXED);
        if (new_cap < remaining) {
            return_to_global(&g_qbuf_pool.block_pool[sc], &g_thread_cache.block_pool, &g_thread_cache.stats, true, sc,
                             (uint32_t)new_cap);
            g_thread_cache.stats.tls_return_cnt_with_data++;
            g_thread_cache.stats.sc_tls_return_cnt[sc]++;
            if (qbuf_debug_on())
                g_dbg_stats.self_shrink_with_data++;
        }
    } else {
        // without_data self-shrink (old mechanism: capacity_without_data + g_total_local_cap_without_data)
        uint64_t remaining = g_thread_cache.block_pool.buf_cnt_without_data;
        uint64_t shrink = remaining / QBUF_POOL_SELF_SHRINK_RATIO;
        if (shrink < umq_qbuf_pool_shrink_threshold() || remaining == 0) {
            return;
        }
        if (g_thread_cache.block_pool.capacity_without_data == 0 && remaining > 0) {
            uint32_t batch = umq_qbuf_pool_batch_cnt();
            if (remaining > batch) {
                return_to_global(&g_qbuf_pool.block_pool[0], &g_thread_cache.block_pool, &g_thread_cache.stats, false,
                                 0, (uint32_t)(remaining - batch));
            }
            g_thread_cache.stats.tls_return_cnt_without_data++;
            if (qbuf_debug_on())
                g_dbg_stats.self_shrink_without_data++;
            return;
        }
        uint64_t cur_cap = __atomic_load_n(&g_thread_cache.block_pool.capacity_without_data, __ATOMIC_RELAXED);
        if (cur_cap == 0) {
            return;
        }
        if (shrink > cur_cap) {
            shrink = cur_cap;
        }
        (void)__atomic_fetch_sub(&g_thread_cache.block_pool.capacity_without_data, shrink, __ATOMIC_RELAXED);
        __atomic_fetch_sub(&g_total_local_cap_without_data, shrink, __ATOMIC_RELAXED);
        uint64_t new_cap = __atomic_load_n(&g_thread_cache.block_pool.capacity_without_data, __ATOMIC_RELAXED);
        if (new_cap < remaining) {
            return_to_global(&g_qbuf_pool.block_pool[0], &g_thread_cache.block_pool, &g_thread_cache.stats, false, 0,
                             (uint32_t)new_cap);
            g_thread_cache.stats.tls_return_cnt_without_data++;
            if (qbuf_debug_on())
                g_dbg_stats.self_shrink_without_data++;
        }
    }
}

static int expand_global_pool_impl(bool with_data, uint32_t sc, bool already_locked, uint64_t g_buf_cnt)
{
    qbuf_expansion_pool_t *exp_pool = with_data ? &g_qbuf_pool.exp_pool_with_data[sc] :
                                                  &g_qbuf_pool.exp_pool_without_data;
    qbuf_expansion_pool_slot_t *slot = NULL;
    uint32_t alloc_sc = with_data ? sc : UMQ_QBUF_SIZE_CLASS_MAX;
    char expand_start_time[QBUF_WALL_TIME_BUF_SIZE] = {0};
    char expand_end_time[QBUF_WALL_TIME_BUF_SIZE] = {0};
    fmt_wall_time(expand_start_time, sizeof(expand_start_time));
    uint64_t expand_start_ns = get_monotonic_ns();

    if (!already_locked) {
        uint32_t sync_expand_expected = 0;
        if (!__atomic_compare_exchange_n(&exp_pool->is_expanding, &sync_expand_expected, 1, true,
                                         __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            return -UMQ_ERR_EBUSY;
        }
    }

    if (!exp_pool->inited) {
        UMQ_VLOG_ERR(VLOG_UMQ, "expansion pool has not been inited\n");
        if (!already_locked) {
            __atomic_store_n(&exp_pool->is_expanding, 0, __ATOMIC_RELEASE);
        }
        return -UMQ_ERR_ENOMEM;
    }

    int ret = alloc_expansion_pool_slot(&slot, alloc_sc);
    if (ret != UMQ_SUCCESS) {
        if (!already_locked) {
            __atomic_store_n(&exp_pool->is_expanding, 0, __ATOMIC_RELEASE);
        }
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "expansion pool count %u reached max %u\n", exp_pool->expansion_count,
                           QBUF_POOL_EXP_SLOT_TABLE_SIZE);
        return -UMQ_ERR_ENOMEM;
    }

    ret = with_data ? slot_with_data_init(sc, slot) : slot_without_data_init(exp_pool, slot);
    if (ret != UMQ_SUCCESS) {
        if (!already_locked) {
            __atomic_store_n(&exp_pool->is_expanding, 0, __ATOMIC_RELEASE);
        }
        if (!any_escape_buf_exists()) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "init %s slot failed\n", with_data ? "with data" : "without_data\n");
        }
        goto FREE_SLOT;
    }

    (void)pthread_spin_lock(&exp_pool->expansion_pool_lock);
    if (!exp_pool->inited) {
        (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "expansion pool not init\n");
        goto UNINIT_SLOT;
    }
    /* g_cap is static after init: per-SC with-data capacity, or the fixed
     * without-data header count. */
    uint64_t g_cap = with_data ? g_qbuf_pool.per_sc_block_counts[sc] : (uint64_t)QBUF_POOL_INITIAL_NODATA_BUF_CNT;
    uint64_t exp_pool_blk_before = exp_pool->exp_total_block_num;
    uint64_t exp_pool_total_before = exp_pool->exp_total_capacity;
    uint64_t trigger_expand_before = exp_pool->trigger_expand_block_num;
    urpc_list_push_back(&exp_pool->slot_list, &slot->node);
    g_exp_slot_table[slot->slot_id] = slot;
    exp_pool->slot_count++;
    exp_pool->expansion_count += 1;
    exp_pool->exp_total_block_num += slot->total_block_cnt;
    exp_pool->exp_total_capacity += slot->total_block_cnt;
    if (with_data) {
        update_with_data_expand_threshold(sc, exp_pool);
    }
    uint64_t exp_pool_blk_after = exp_pool->exp_total_block_num;
    uint64_t exp_pool_total_after = exp_pool->exp_total_capacity;
    uint64_t trigger_expand_after = exp_pool->trigger_expand_block_num;
    uint32_t slots_after = exp_pool->expansion_count;
    exp_pool->total_expansion_count++;
    if (g_dfx_in_async_expand) {
        exp_pool->async_expansion_count++;
    } else {
        exp_pool->sync_expansion_count++;
    }
    /* Publish the slot's address range for lock-free data_to_head lookup.
     * Only with_data slots need publishing — without_data slots have
     * header_buffer == buffer (empty [buf_start, buf_end) interval) and
     * exp_addr_add would index with_data tables with a without_data sc. */
    if (with_data) {
        exp_addr_add(slot, sc);
    }
    (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);
    fmt_wall_time(expand_end_time, sizeof(expand_end_time));
    uint64_t expand_end_ns = get_monotonic_ns();
    uint64_t expand_elapsed_us = (expand_end_ns - expand_start_ns) / NS_PER_US;
    uint64_t sc_alloc = with_data ? __atomic_load_n(&g_qbuf_pool.alloc_count[sc], __ATOMIC_RELAXED)
                                  : __atomic_load_n(&g_qbuf_pool.nodata_alloc_count, __ATOMIC_RELAXED);
    uint64_t sc_free = with_data ? __atomic_load_n(&g_qbuf_pool.free_count[sc], __ATOMIC_RELAXED)
                                 : __atomic_load_n(&g_qbuf_pool.nodata_free_count, __ATOMIC_RELAXED);
    uint64_t sc_outstanding = (sc_alloc > sc_free) ? (sc_alloc - sc_free) : 0;
    uint64_t sc_outstanding_max = with_data ? __atomic_load_n(&g_qbuf_pool.outstanding_max[sc], __ATOMIC_RELAXED)
                                           : __atomic_load_n(&g_qbuf_pool.nodata_outstanding_max, __ATOMIC_RELAXED);
    /* ND pool block = sizeof(umq_buf_t) (128B, no data area); WD pool
     * block = block_sizes[sc] + header. outstanding is in blocks, so
     * the MB conversion must use the correct per-block bytes. */
    uint64_t expand_per_block_bytes = with_data ?
        (uint64_t)g_qbuf_pool.block_sizes[sc] + (uint32_t)sizeof(umq_buf_t) :
        (uint64_t)sizeof(umq_buf_t);
    double sc_outstanding_mb = (double)(sc_outstanding * expand_per_block_bytes) / QBUF_BYTES_PER_MB;
    double sc_outstanding_max_mb = (double)(sc_outstanding_max * expand_per_block_bytes) / QBUF_BYTES_PER_MB;
    UMQ_VLOG_INFO(VLOG_UMQ,
        "%s_EXPAND_%s sc=%u slot_id=%u mpool=%u blk_count=%llu total_size=%.1fMB "
        "expand_threshold=%llu->%llu "
        "tls_pool_blk=%llu "
        "free=%llu->%llu(g_free=%llu e_free=%llu->%llu) "
        "total=%llu->%llu(g_cap=%llu e_cap=%llu->%llu) "
        "slots_after=%u "
        "outstanding=%llu(%.1fMB) outstanding_max=%llu(%.1fMB) total_exp_mem=%.1f/%.1fMB "
        "start=%s end=%s elapsed=%llu us "
        "(memalign=%llu us madvise=%llu us touch=%llu us urma_reg=%llu us)\n",
        with_data ? "WD" : "ND", g_dfx_in_async_expand ? "ASYNC" : "SYNC", sc, slot->slot_id,
        (uint16_t)(slot->slot_id + QBUF_POOL_EXP_SLOT_ID_MIN),
        (unsigned long long)slot->total_block_cnt,
        (double)slot->total_buf_size / QBUF_BYTES_PER_MB,
        (unsigned long long)trigger_expand_before,
        (unsigned long long)trigger_expand_after,
        (unsigned long long)(with_data
            ? __atomic_load_n(&g_total_local_cap_with_data_cnt[sc], __ATOMIC_RELAXED)
            : __atomic_load_n(&g_total_local_cap_without_data, __ATOMIC_RELAXED)),
        (unsigned long long)(g_buf_cnt + exp_pool_blk_before),
        (unsigned long long)(g_buf_cnt + exp_pool_blk_after),
        (unsigned long long)g_buf_cnt,
        (unsigned long long)exp_pool_blk_before,
        (unsigned long long)exp_pool_blk_after,
        (unsigned long long)(g_cap + exp_pool_total_before),
        (unsigned long long)(g_cap + exp_pool_total_after),
        (unsigned long long)g_cap,
        (unsigned long long)exp_pool_total_before,
        (unsigned long long)exp_pool_total_after,
        slots_after,
        (unsigned long long)sc_outstanding,
        sc_outstanding_mb,
        (unsigned long long)sc_outstanding_max,
        sc_outstanding_max_mb,
        (double)__atomic_load_n(&g_qbuf_pool.exp_total_mem_pool_size, __ATOMIC_RELAXED) / QBUF_BYTES_PER_MB,
        (double)g_qbuf_pool.expansion_mem_size_max / QBUF_BYTES_PER_MB,
        expand_start_time, expand_end_time,
        (unsigned long long)expand_elapsed_us,
        (unsigned long long)slot->timing_memalign_us,
        (unsigned long long)slot->timing_madvise_us,
        (unsigned long long)slot->timing_touch_us,
        (unsigned long long)slot->timing_urma_reg_us);
    if (qbuf_debug_on()) {
        if (g_dfx_in_async_expand) {
            if (with_data)
                g_dbg_stats.expand_with_data_async++;
            else
                g_dbg_stats.expand_without_data_async++;
        } else {
            if (with_data)
                g_dbg_stats.expand_with_data_sync++;
            else
                g_dbg_stats.expand_without_data_sync++;
        }
    }
    if (!already_locked) {
        __atomic_store_n(&exp_pool->is_expanding, 0, __ATOMIC_RELEASE);
    }
    return UMQ_SUCCESS;

UNINIT_SLOT:
    if (!already_locked) {
        __atomic_store_n(&exp_pool->is_expanding, 0, __ATOMIC_RELEASE);
    }
    if (slot->slot_id < QBUF_POOL_EXP_SLOT_TABLE_SIZE) {
        g_exp_slot_table[slot->slot_id] = NULL;
    }
    slot_uninit(with_data, slot);

FREE_SLOT:
    free_expansion_pool_slot(slot);
    return -UMQ_ERR_ENOMEM;
}

/* Per-pool resident expand worker loop (mirrors async_shrink_global_pool_callback).
 * Each expansion pool owns one dedicated thread, so simultaneous expansions of
 * different pools (with_data[sc] / without_data) run fully in parallel: a slow
 * expansion in one pool can no longer add its duration to the sync_wait alloc
 * latency of the others. Waits on the pool's condvar for tasks pushed by
 * async_expand_global_pool; per-pool is_expanding single-flight bounds the
 * queue to at most one pending task. On teardown the stop flag is observed
 * both in the wait loop and inside async_expand_pop_param, so the worker
 * exits promptly; leftovers are freed by umq_qbuf_exp_pool_inner_uninit. */
static void *async_expand_global_pool_callback(void *arg)
{
    qbuf_expansion_pool_t *exp_pool = (qbuf_expansion_pool_t *)arg;
    if (exp_pool == NULL) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "expansion pool invalid\n");
        return NULL;
    }

    char thread_name[QBUF_POOL_THREAD_NAME_MAX] = {0};
    qbuf_exp_pool_thread_name(exp_pool, "umq_expand", thread_name, sizeof(thread_name));
    if (pthread_setname_np(pthread_self(), thread_name) != 0) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "set thread name %s failed, errno %d\n", thread_name, errno);
    }

    while (true) {
        /* Wait for expand tasks or stop signal. */
        (void)pthread_mutex_lock(&exp_pool->expand_task_list.mutex);
        while (urpc_list_is_empty(&exp_pool->expand_task_list.head) && !exp_pool->expand_task_list.stop) {
            (void)pthread_cond_wait(&exp_pool->expand_task_list.cond, &exp_pool->expand_task_list.mutex);
        }
        if (exp_pool->expand_task_list.stop) {
            (void)pthread_mutex_unlock(&exp_pool->expand_task_list.mutex);
            break;
        }
        (void)pthread_mutex_unlock(&exp_pool->expand_task_list.mutex);

        async_expand_pool_param_t *param = NULL;
        while ((param = async_expand_pop_param(exp_pool)) != NULL) {
            g_dfx_in_async_expand = !param->sync_wait;
            int expand_ret = expand_global_pool_impl(param->with_data, param->sc, true, param->g_buf_cnt);
            __atomic_store_n(&exp_pool->last_expand_failed, expand_ret != UMQ_SUCCESS ? 1 : 0, __ATOMIC_RELEASE);
            /* Clearing is_expanding releases sync-wait callers blocked in
             * umq_qbuf_wait_expansion_done — store-release after the result
             * store above keeps the protocol identical to the old
             * one-shot-thread version. */
            __atomic_store_n(&exp_pool->is_expanding, 0, __ATOMIC_RELEASE);
            g_dfx_in_async_expand = false;
            free(param);
        }
    }
    return NULL;
}

/* Ensure this pool's resident expand thread exists, retrying creation on
 * failure. An init-time pthread_create failure used to disable expansion for
 * the pool's whole lifetime; retrying at trigger time restores the old
 * pthread_create-per-expansion semantics where a transient failure only
 * dropped the expansions attempted while it persisted. The created flag is
 * written under expand_task_list.mutex, matching
 * umq_qbuf_exp_pool_inner_uninit's stop+join protocol; the fast path is a
 * single acquire load. */
static bool qbuf_exp_pool_expand_thread_ensure(qbuf_expansion_pool_t *exp_pool)
{
    if (__atomic_load_n(&exp_pool->expand_thread_created, __ATOMIC_ACQUIRE)) {
        return true;
    }
    (void)pthread_mutex_lock(&exp_pool->expand_task_list.mutex);
    if (!exp_pool->expand_thread_created && !exp_pool->expand_task_list.stop) {
        int rc = pthread_create(&exp_pool->expand_thread, NULL, async_expand_global_pool_callback, (void *)exp_pool);
        if (rc == 0) {
            __atomic_store_n(&exp_pool->expand_thread_created, true, __ATOMIC_RELEASE);
        } else {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "retry create expand thread failed, rc: %d\n", rc);
        }
    }
    bool created = exp_pool->expand_thread_created;
    (void)pthread_mutex_unlock(&exp_pool->expand_task_list.mutex);
    return created;
}

void async_expand_global_pool(bool with_data, uint32_t sc, uint64_t g_buf_cnt, bool sync_wait)
{
    if (g_qbuf_pool.disable_scale_cap) {
        return;
    }

    /* Hard stop at capacity: once expansion memory reaches the configured
     * cap, never queue another expand task. The last_expand_failed gate
     * below is not sufficient on its own — when free blocks recover past the
     * trigger it gets cleared, letting the high-frequency fetch path queue
     * futile expansions even though no slot can be added. Guarding on the
     * hard cap stops that loop permanently. */
    if (__atomic_load_n(&g_qbuf_pool.exp_total_mem_pool_size, __ATOMIC_RELAXED) >=
        g_qbuf_pool.expansion_mem_size_max) {
        return;
    }

    qbuf_expansion_pool_t *exp_pool = with_data ? &g_qbuf_pool.exp_pool_with_data[sc] :
                                                  &g_qbuf_pool.exp_pool_without_data;
    uint64_t trigger_expand = __atomic_load_n(&exp_pool->trigger_expand_block_num, __ATOMIC_RELAXED);
    uint64_t exp_free = exp_pool->exp_total_block_num;
    if (g_buf_cnt + exp_free >= trigger_expand) {
        // free blocks already above threshold — last expand failure is stale, clear it
        __atomic_store_n(&exp_pool->last_expand_failed, 0, __ATOMIC_RELEASE);
        return;
    }

    // skip queueing if last expand failed (e.g. at capacity limit)
    if (__atomic_load_n(&exp_pool->last_expand_failed, __ATOMIC_ACQUIRE) != 0) {
        return;
    }

    /* Ensure the pool's resident expand thread exists, retrying an init-time
     * pthread_create failure. Placed after the water-level/failure gates so
     * the producer's hot path (called on every global-pool refill) only pays
     * the create retry when an expansion is genuinely needed; checked before
     * the CAS so is_expanding is never set pointlessly while creation keeps
     * failing. */
    if (!qbuf_exp_pool_expand_thread_ensure(exp_pool)) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "async expand skipped: pool expand thread not running\n");
        return;
    }

    uint32_t async_expand_expected = 0;
    if (!__atomic_compare_exchange_n(&exp_pool->is_expanding, &async_expand_expected, 1, true, __ATOMIC_ACQ_REL,
                                     __ATOMIC_ACQUIRE)) {
        return;
    }

    async_expand_pool_param_t *arg = (async_expand_pool_param_t *)calloc(1, sizeof(async_expand_pool_param_t));
    if (arg == NULL) {
        __atomic_store_n(&exp_pool->is_expanding, 0, __ATOMIC_RELEASE);
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "malloc async_expand_pool_param failed\n");
        return;
    }
    arg->with_data = with_data;
    arg->sc = sc;
    arg->g_buf_cnt = g_buf_cnt;
    arg->sync_wait = sync_wait;
    /* Per-pool is_expanding single-flight (CAS above) bounds this pool's
     * queue to at most one outstanding task. Rejection here means teardown
     * raced us — restore the pre-CAS state and fail the alloc. */
    if (!async_expand_push_param(exp_pool, arg)) {
        free(arg);
        __atomic_store_n(&exp_pool->is_expanding, 0, __ATOMIC_RELEASE);
        return;
    }
    UMQ_VLOG_DEBUG(VLOG_UMQ, "%s_EXPAND_ASYNC_LAUNCH sc=%u free=%llu(g_free=%llu+e_free=%llu) expand_threshold=%llu\n",
                   with_data ? "WD" : "ND", sc, (unsigned long long)(g_buf_cnt + exp_free),
                   (unsigned long long)g_buf_cnt, (unsigned long long)exp_free, (unsigned long long)trigger_expand);
}

uint32_t fetch_from_expansion_pools(bool with_data, uint32_t sc, uint32_t need, umq_buf_list_t *local_head,
                                    uint64_t *local_buf_cnt)
{
    uint32_t count = 0;
    uint32_t request = need;
    qbuf_expansion_pool_t *exp_pool = with_data ? &g_qbuf_pool.exp_pool_with_data[sc] :
                                                  &g_qbuf_pool.exp_pool_without_data;
    UMQ_VLOG_DEBUG(VLOG_UMQ, "FETCH_EXPANSION: %s sc=%u need=%u mpool_first=%u\n",
            with_data ? "data" : "nodata", sc, need,
            (urpc_list_is_empty(&exp_pool->slot_list) ? QBUF_POOL_MEMPOOL_ID_INVALID :
                ((qbuf_expansion_pool_slot_t *)(exp_pool->slot_list.next))->slot_id + QBUF_POOL_EXP_SLOT_ID_MIN));
    (void)pthread_spin_lock(&exp_pool->expansion_pool_lock);
    qbuf_expansion_pool_slot_t *slot;
    URPC_LIST_FOR_EACH(slot, node, &exp_pool->slot_list)
    {
        if (request == 0) {
            break;
        }
        umq_buf_list_t *exp_free_list = &slot->free_block_list;
        uint64_t take_cnt = (request < slot->free_block_cnt) ? request : slot->free_block_cnt;
        if (take_cnt > 0) {
            uint32_t got = allocate_batch(exp_free_list, (uint32_t)take_cnt, local_head);
            if (got > 0) {
                *local_buf_cnt += got;
                slot->free_block_cnt -= got;
                count += got;
                request -= got;
                exp_pool->exp_total_block_num -= got;
                /* Maintain partial_slot_count on the alloc path (previously
                 * missing, causing uint32_t underflow when free path's
                 * fetch_sub had no matching fetch_add). Two transitions:
                 *   full->partial   (old_free == total, new in (0, total))  → +1
                 *   partial->empty  (old in (0, total), new_free == 0)     → -1
                 * Symmetric with return_batch_to_expansion_pool (free path). */
                uint64_t old_free = slot->free_block_cnt + got;
                uint64_t new_free = slot->free_block_cnt;
                bool was_partial = (old_free > 0 && old_free < slot->total_block_cnt);
                bool is_partial = (new_free > 0 && new_free < slot->total_block_cnt);
                if (!was_partial && is_partial) {
                    __atomic_fetch_add(&exp_pool->partial_slot_count, 1, __ATOMIC_RELAXED);
                } else if (was_partial && !is_partial) {
                    __atomic_fetch_sub(&exp_pool->partial_slot_count, 1, __ATOMIC_RELAXED);
                }
            }
            if (got < take_cnt) {
                /* free_block_cnt disagreed with the real free list length
                 * (list shorter than the count). allocate_batch drained the
                 * real list; realign the bookkeeping so future fetches do not
                 * keep over-counting this slot and eventually crash. */
                UMQ_LIMIT_VLOG_ERR(VLOG_UMQ,
                    "expansion slot free_block_cnt mismatch: claimed=%lu moved=%u, realigning to 0\n",
                    (unsigned long)take_cnt, got);
                slot->free_block_cnt = 0;
            }
        }
    }
    (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);
    if (count > 0) {
        if (with_data) {
            if (qbuf_debug_on())
                g_dbg_stats.alloc_with_data_fetch_expansion += count;
        } else {
            if (qbuf_debug_on())
                g_dbg_stats.alloc_nodata_fetch_expansion += count;
        }
    }
    UMQ_VLOG_DEBUG(VLOG_UMQ, "FETCH_EXPANSION result: %s sc=%u got=%u/%u mpool=%u\n",
                   with_data ? "data" : "nodata", sc, count, need,
                   (count > 0 && QBUF_LIST_FIRST(local_head)) ? QBUF_LIST_FIRST(local_head)->mempool_id
                                                              : QBUF_POOL_MEMPOOL_ID_INVALID);
    return count;
}

uint32_t umq_qbuf_expansion_slot_dist(umq_expansion_slot_info_t *infos, uint32_t cap)
{
    if (infos == NULL || cap == 0) {
        return 0;
    }
    if (!g_qbuf_pool.inited || g_qbuf_pool.disable_scale_cap) {
        return 0;
    }

    uint32_t n = 0;
     /* with_data: traverse exp_pool_with_data[sc].slot_list bu size class */
    for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
        qbuf_expansion_pool_t *exp_pool = &g_qbuf_pool.exp_pool_with_data[sc];
        (void)pthread_spin_lock(&exp_pool->expansion_pool_lock);
        qbuf_expansion_pool_slot_t *slot;
        URPC_LIST_FOR_EACH(slot, node, &exp_pool->slot_list)
        {
            if (n >= cap) {
                (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);
                return n;
            }
            infos[n].mempool_id = (uint16_t)(slot->slot_id + QBUF_POOL_EXP_SLOT_ID_MIN);
            infos[n].size_class = (uint16_t)sc;
            infos[n].slot_id = slot->slot_id;
            infos[n].total_block_cnt = slot->total_block_cnt;
            infos[n].free_block_cnt = slot->free_block_cnt;
            infos[n].in_use_cnt = slot->total_block_cnt > slot->free_block_cnt ?
                                  slot->total_block_cnt - slot->free_block_cnt : 0;
            n++;
        }
        (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);
    }

    /* without_data: traverse exp_pool_without_data.slot_list */
    qbuf_expansion_pool_t *exp_pool = &g_qbuf_pool.exp_pool_without_data;
    (void)pthread_spin_lock(&exp_pool->expansion_pool_lock);
    qbuf_expansion_pool_slot_t *slot;
    URPC_LIST_FOR_EACH(slot, node, &exp_pool->slot_list)
    {
        if (n >= cap) {
            (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);
            return n;
        }
        infos[n].mempool_id = (uint16_t)(slot->slot_id + QBUF_POOL_EXP_SLOT_ID_MIN);
        infos[n].size_class = UMQ_QBUF_SIZE_CLASS_MAX;
        infos[n].slot_id = slot->slot_id;
        infos[n].total_block_cnt = slot->total_block_cnt;
        infos[n].free_block_cnt = slot->free_block_cnt;
        infos[n].in_use_cnt = slot->total_block_cnt > slot->free_block_cnt ?
                              slot->total_block_cnt - slot->free_block_cnt : 0;
        n++;
    }
    (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);
    return n;
}

/* Golden ratio fractional multiplier for 64-bit hashing (2^64 / φ rounded).
 * Standard multiplicative hash constant. */
#define ESCAPE_HASH_GOLDEN_RATIO 0x9E3779B97F4A7C15ULL

/* Bit-mix hash on the 4K-page number — spreads across buckets regardless
 * of buf_data's alignment class (4K/64K/...). */
static inline uint32_t escape_buf_hash(const void *buf_data)
{
    uintptr_t v = (uintptr_t)buf_data >> 12;
    v ^= v >> 21;
    v *= ESCAPE_HASH_GOLDEN_RATIO;
    v ^= v >> 33;
    return (uint32_t)(v & (ESCAPE_REGISTRY_HASH_BUCKETS - 1));
}

static int escape_registry_init(void)
{
    for (uint32_t sc = 0; sc < UMQ_QBUF_SIZE_CLASS_MAX; sc++) {
        for (uint32_t b = 0; b < ESCAPE_REGISTRY_HASH_BUCKETS; b++) {
            g_escape_registry[sc][b] = NULL;
        }
        g_escape_registry_lock[sc] = util_mutex_lock_create(UTIL_MUTEX_ATTR_EXCLUSIVE);
        if (g_escape_registry_lock[sc] == NULL) {
            for (uint32_t j = 0; j < sc; j++) {
                (void)util_mutex_lock_destroy(g_escape_registry_lock[j]);
            }
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "escape_registry_init: mutex_create sc=%u failed\n", sc);
            return -1;
        }
    }
    return 0;
}

static void escape_registry_uninit(void)
{
    for (uint32_t sc = 0; sc < UMQ_QBUF_SIZE_CLASS_MAX; sc++) {
        (void)util_mutex_lock(g_escape_registry_lock[sc]);
        for (uint32_t b = 0; b < ESCAPE_REGISTRY_HASH_BUCKETS; b++) {
            escape_buf_node_t *n = g_escape_registry[sc][b];
            while (n != NULL) {
                escape_buf_node_t *next = n->next;
                free(n);
                n = next;
            }
            g_escape_registry[sc][b] = NULL;
        }
        (void)util_mutex_unlock(g_escape_registry_lock[sc]);
        (void)util_mutex_lock_destroy(g_escape_registry_lock[sc]);
    }
}

static int escape_registry_insert(umq_buf_t *qbuf, char *buf_data, uint32_t blk_size, uint32_t sc)
{
    escape_buf_node_t *node = (escape_buf_node_t *)malloc(sizeof(escape_buf_node_t));
    if (node == NULL) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "escape_registry_insert: node malloc failed\n");
        return -UMQ_ERR_ENOMEM;
    }
    node->qbuf = qbuf;
    node->buf_data = buf_data;
    node->blk_size = blk_size;
    uint32_t bucket = escape_buf_hash(buf_data);
    (void)util_mutex_lock(g_escape_registry_lock[sc]);
    node->next = g_escape_registry[sc][bucket];
    g_escape_registry[sc][bucket] = node;
    (void)util_mutex_unlock(g_escape_registry_lock[sc]);
    return UMQ_SUCCESS;
}

/* Caller must NOT have freed qbuf->buf_data yet (used for hash bucket). */
static void escape_registry_remove(umq_buf_t *qbuf, uint32_t sc)
{
    if (sc >= UMQ_QBUF_SIZE_CLASS_MAX) {
        return;
    }
    uint32_t bucket = escape_buf_hash(qbuf->buf_data);
    (void)util_mutex_lock(g_escape_registry_lock[sc]);
    escape_buf_node_t **pp = &g_escape_registry[sc][bucket];
    while (*pp != NULL) {
        if ((*pp)->qbuf == qbuf) {
            escape_buf_node_t *victim = *pp;
            *pp = victim->next;
            (void)util_mutex_unlock(g_escape_registry_lock[sc]);
            free(victim);
            return;
        }
        pp = &(*pp)->next;
    }
    (void)util_mutex_unlock(g_escape_registry_lock[sc]);
    UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "escape_registry_remove: qbuf not found in sc=%u\n", sc);
}

/* Find the umq_buf_t head owning `data` (any in-buf offset). Safe with
 * non-pool pointers — never dereferences a candidate address, only compares
 * against stored [buf_data, buf_data + blk_size) ranges. */
static umq_buf_t *escape_registry_lookup(void *data)
{
    if (!any_escape_buf_exists()) {
        return NULL;
    }
    for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
        uint32_t blk_size = g_qbuf_pool.block_sizes[sc];
        if (blk_size == 0) {
            continue;
        }
        uintptr_t candidate_data = (uintptr_t)data & ~((uintptr_t)blk_size - 1);
        uint32_t bucket = escape_buf_hash((const void *)candidate_data);
        (void)util_mutex_lock(g_escape_registry_lock[sc]);
        escape_buf_node_t *n = g_escape_registry[sc][bucket];
        while (n != NULL) {
            if (n->buf_data == (char *)candidate_data &&
                (char *)data >= n->buf_data && (char *)data < n->buf_data + n->blk_size) {
                umq_buf_t *result = n->qbuf;
                (void)util_mutex_unlock(g_escape_registry_lock[sc]);
                return result;
            }
            n = n->next;
        }
        (void)util_mutex_unlock(g_escape_registry_lock[sc]);
    }
    return NULL;
}

static ALWAYS_INLINE int umq_qbuf_alloc_escape(umq_buf_list_t *list, uint32_t sc)
{
    uint32_t blk_size = g_qbuf_pool.block_sizes[sc];
    char *buf_data = NULL;
    int ret = posix_memalign((void **)&buf_data, blk_size, blk_size + sizeof(umq_buf_t));
    if (ret != 0) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "posix_memalign for buf data failed, ret %d\n", ret);
        return -UMQ_ERR_ENOMEM;
    }

    umq_buf_t *qbuf = (umq_buf_t *)(uintptr_t)(buf_data + blk_size);
    QBUF_LIST_NEXT(qbuf) = NULL;
    qbuf->umqh = UMQ_INVALID_HANDLE;
    qbuf->buf_data = buf_data;
    qbuf->data_size = blk_size;
    qbuf->mempool_id = QBUF_POOL_MEMPOOL_ID_MAX;
    qbuf->buf_size = blk_size + (uint32_t)sizeof(umq_buf_t);
    qbuf->headroom_size = 0;
    qbuf->total_data_size = blk_size;
    qbuf->first_fragment = true;
    qbuf->mempool_without_data = 0;
    /* escape buf 不经 pool free-list，但 UBSocket 侧双释放守卫按 alloc_state
     * 判存活：memalign 内存该位是垃圾值，可能恰好为 0(FREE) 导致合法释放被
     * 误跳过。escape buf 创建即视为持有、free 即终局（不复用），恒为
     * ALLOCATED 语义正确。 */
    qbuf->alloc_state = QBUF_ALLOC_STATE_ALLOCATED;

    QBUF_LIST_FIRST(list) = qbuf;
    (void)__atomic_add_fetch(&g_escape_buf_cnt[sc], 1, __ATOMIC_RELAXED);
    int reg_ret = escape_registry_insert(qbuf, buf_data, blk_size, sc);
    if (reg_ret != UMQ_SUCCESS) {
        QBUF_LIST_FIRST(list) = NULL;
        (void)__atomic_sub_fetch(&g_escape_buf_cnt[sc], 1, __ATOMIC_RELAXED);
        free(buf_data);
        return reg_ret;
    }
    if (qbuf_debug_on()) {
        g_dbg_stats.alloc_with_data_escape++;
    }
    UMQ_VLOG_DEBUG(VLOG_UMQ, "ALLOC_ESCAPE: sc=%u blk_size=%u sc_escape=%llu mpool=1023\n", sc, blk_size,
                   (unsigned long long)__atomic_load_n(&g_escape_buf_cnt[sc], __ATOMIC_RELAXED));
    return UMQ_SUCCESS;
}

int umq_qbuf_escape_alloc(uint32_t request_size, uint32_t num, umq_alloc_option_t *option, umq_buf_list_t *list)
{
    if (!g_qbuf_pool.inited) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "qbuf pool has not been inited\n");
        return -UMQ_ERR_ENOMEM;
    }
    if (g_qbuf_pool.disable_malloc_escape || request_size == 0 || num != 1 || list == NULL) {
        return -UMQ_ERR_EINVAL;
    }
    uint32_t headroom_size = (option != NULL && (option->flag & UMQ_ALLOC_FLAG_HEAD_ROOM_SIZE) != 0) ?
                                 option->headroom_size :
                                 g_qbuf_pool.headroom_size;
    if (request_size + headroom_size > g_qbuf_pool.block_sizes[0]) {
        return -UMQ_ERR_EINVAL;
    }
    uint32_t need = request_size + headroom_size;
    uint32_t sc = select_size_class(need);
    return umq_qbuf_alloc_escape(list, sc);
}

int umq_normal_qbuf_alloc(uint32_t request_size, uint32_t num, umq_alloc_option_t *option, umq_buf_list_t *list)
{
    uint64_t _t0 = 0;
     // lifecycle path indicator: 0=TLS hit 1=global pool fetch 2=expansion/mmap 3=escape heap alloc
    if (!g_qbuf_pool.inited) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "qbuf pool has not been inited\n");
        return -UMQ_ERR_ENOMEM;
    }

    /* num == 0: reject up front. Without this, actual_buf_count == 0 makes the
     * alloc loops' ++cnt == expected bounds never fire, handing out the whole
     * TLS cache instead of zero bufs (see umq_qbuf_alloc_data_with_split). */
    if (num == 0) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "alloc num 0 is invalid\n");
        return -UMQ_ERR_EINVAL;
    }

    if (((uint64_t)request_size * (uint64_t)num) > QBUF_POOL_MEM_SIZE_MAX) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ,
                           "requested size %u multiplied by the requested num %u exceeds the memory pool size %llu\n",
                           request_size, num, QBUF_POOL_MEM_SIZE_MAX);
        return -UMQ_ERR_EINVAL;
    }

    // parse timeout option
    uint64_t deadline_ns = 0;
    if (option != NULL && (option->flag & UMQ_ALLOC_FLAG_TIMEOUT) != 0) {
        if (option->timeout_ms > UMQ_ALLOC_TIMEOUT_MS_MAX) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "timeout_ms %u exceeds max value %u\n",
                               option->timeout_ms, UMQ_ALLOC_TIMEOUT_MS_MAX);
            return -UMQ_ERR_EINVAL;
        }
        if (option->timeout_ms > 0) {
            struct timespec _ts;
            clock_gettime(CLOCK_MONOTONIC, &_ts);
            deadline_ns = (uint64_t)_ts.tv_sec * NS_PER_SEC + (uint64_t)_ts.tv_nsec +
                          (uint64_t)option->timeout_ms * NS_PER_MS;
        }
    }

    local_block_pool_t *local_pool = get_thread_cache();
    if (qbuf_debug_on()) _t0 = qbuf_mono_ns();
    bool flag = (option != NULL && (option->flag & UMQ_ALLOC_FLAG_HEAD_ROOM_SIZE) != 0);
    qbuf_alloc_param_t param;
    param.shm = false;
    param.headroom_size = flag ? option->headroom_size : g_qbuf_pool.headroom_size;

    if (request_size == 0) {
        if (flag && param.headroom_size > 0) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "headroom_size not supported when request_size is 0\n");
            return -UMQ_ERR_EINVAL;
        }

        if (g_qbuf_pool.mode != UMQ_BUF_SPLIT) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "cannot alloc memory size 0 in combine mode\n");
            return -UMQ_ERR_ENOMEM;
        }

        UMQ_VLOG_DEBUG(VLOG_UMQ, "ALLOC nodata: need=%u tls=%llu %s mpool=%u\n", num,
                       (unsigned long long)local_pool->buf_cnt_without_data,
                       local_pool->buf_cnt_without_data >= num ? "TLS_HIT" : "TLS_MISS",
                       QBUF_LIST_FIRST(&local_pool->head_without_data)
                           ? QBUF_LIST_FIRST(&local_pool->head_without_data)->mempool_id
                           : QBUF_POOL_MEMPOOL_ID_INVALID);
        if (local_pool->buf_cnt_without_data >= num) {
            if (qbuf_debug_on()) {
                g_dbg_stats.alloc_nodata_tls_hit += num;
            }
        }
        if (local_pool->buf_cnt_without_data < num) {
            int ret =
                umq_qbuf_local_pool_fetch_and_expand(num - local_pool->buf_cnt_without_data, local_pool, false, 0,
                                                     deadline_ns);
            if (ret != UMQ_SUCCESS) {
                if (ret == -UMQ_ERR_ETIMEOUT) {
                    /* 超时是等待异步扩容的预期性背压（高并发常见），报 WARN；
                     * 真正的故障（预算耗尽/系统 OOM）保持 ERR。 */
                    UMQ_LIMIT_VLOG_WARN(
                        VLOG_UMQ,
                        "umq nodata qbuf local pool fetch and expand timeout, ret: %d, sc: 0, "
                        "allocation deadline (umq_buf_alloc timeout_ms) reached while waiting for async "
                        "expansion to complete; suggestion: increase the alloc timeout or enlarge the pool "
                        "initial capacity so this alloc can be served without waiting on expansion\n",
                        ret);
                } else {
                    UMQ_LIMIT_VLOG_ERR(
                        VLOG_UMQ,
                        "umq nodata qbuf local pool fetch and expand failed, ret: %d, sc: 0, "
                        "expansion budget may be exhausted (see 'expand mem size max' log) or system "
                        "memory is insufficient; suggestion: increase umq_buf_pool_max_size (the expansion "
                        "budget is max_size minus the pool initial size)\n",
                        ret);
                }
                return ret;
            }
            g_thread_cache.stats.tls_fetch_cnt_without_data++;
        }

        umq_qbuf_alloc_nodata(local_pool, num, list, param.shm);
        thread_cache_self_shrink(false, 0);
        g_thread_cache.stats.alloc_cnt_without_data += num;
        __atomic_add_fetch(&g_qbuf_pool.nodata_alloc_count, num, __ATOMIC_RELAXED);
        {
            uint64_t _alloc = __atomic_load_n(&g_qbuf_pool.nodata_alloc_count, __ATOMIC_RELAXED);
            uint64_t _free = __atomic_load_n(&g_qbuf_pool.nodata_free_count, __ATOMIC_RELAXED);
            if (_alloc > _free) {
                uint64_t _outstanding = _alloc - _free;
                uint64_t _old_max = __atomic_load_n(&g_qbuf_pool.nodata_outstanding_max, __ATOMIC_RELAXED);
                while (_outstanding > _old_max) {
                    if (__atomic_compare_exchange_n(&g_qbuf_pool.nodata_outstanding_max, &_old_max,
                                                    _outstanding, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
                        break;
                    }
                }
            }
        }
        if (qbuf_debug_on() &&
            __atomic_add_fetch(&g_dbg_alloc_count, num, __ATOMIC_RELAXED) % QBUF_DBG_SUMMARY_INTERVAL < num) {
            qbuf_dbg_print_summary();
        }
        if (qbuf_debug_on()) qbuf_dbg_record_alloc_nodata(_t0);
        return 0;
    }

    // multi-level: select size_class based on need
    uint32_t need = request_size + param.headroom_size;
    uint32_t sc = select_size_class(need);
    if (sc >= g_qbuf_pool.size_class_count) {
        // need exceeds the largest single block — reject instead of multi-block chaining
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ,
                           "umq alloc size too large, request_size: %u, headroom: %u, need: %u, "
                           "max block size: %u\n",
                           request_size, param.headroom_size, need,
                           g_qbuf_pool.size_class_count > 0
                               ? g_qbuf_pool.block_sizes[g_qbuf_pool.size_class_count - 1] : 0);
        return -UMQ_ERR_ENOMEM;
    }
    uint32_t blk_size = g_qbuf_pool.block_sizes[sc];

    if (g_qbuf_pool.mode == UMQ_BUF_SPLIT) {
        if (need <= blk_size) {
            param.actual_buf_count = num;
        } else {
            param.actual_buf_count = num * ((need + blk_size - 1) / blk_size);
        }
    } else {
        uint32_t align_size = blk_size - (uint32_t)sizeof(umq_buf_t);
        if (need <= align_size) {
            param.actual_buf_count = num;
        } else {
            param.actual_buf_count = num * ((need + align_size - 1) / align_size);
        }
    }

    uint32_t needed = param.actual_buf_count;
    uint32_t buf_cnt = (uint32_t)local_pool->buf_cnt_with_data[sc];

    UMQ_VLOG_DEBUG(VLOG_UMQ, "ALLOC data: req=%u num=%u sc=%u blk=%u need=%u tls=%u %s mpool=%u\n",
                   request_size, num, sc, blk_size, needed, buf_cnt,
                   buf_cnt >= needed ? "TLS_HIT" : "TLS_MISS",
                   QBUF_LIST_FIRST(&local_pool->head_with_data[sc])
                       ? QBUF_LIST_FIRST(&local_pool->head_with_data[sc])->mempool_id
                       : QBUF_POOL_MEMPOOL_ID_INVALID);
    if (buf_cnt >= needed) {
        if (qbuf_debug_on()) {
            g_dbg_stats.alloc_with_data_tls_hit += needed;
        }
    }
    if (buf_cnt < needed) {
        int ret = umq_qbuf_local_pool_fetch_and_expand(needed - buf_cnt, local_pool, true, sc, deadline_ns);
        if (ret != UMQ_SUCCESS) {
            bool explicit_normal = option != NULL && (option->flag & UMQ_ALLOC_FLAG_POOL_TYPE) != 0 &&
                                   option->pool_type == UMQ_ALLOC_POOL_NORMAL;
            if (param.actual_buf_count == 1 && !explicit_normal && !g_qbuf_pool.disable_malloc_escape &&
                ret != -UMQ_ERR_ETIMEOUT && ret != -UMQ_ERR_EINVAL) {
                if (qbuf_debug_on()) qbuf_dbg_record_alloc_escape(_t0);
                ret = umq_qbuf_alloc_escape(list, sc);
                if (ret != UMQ_SUCCESS) {
                    if (qbuf_debug_on()) {
                        g_dbg_stats.alloc_with_data_fetch_fail++;
                    }
                    return ret;
                }
                return ret;
            }
            if (ret == -UMQ_ERR_ETIMEOUT) {
                /* 超时是等待异步扩容的预期性背压（高并发常见），报 WARN；
                 * 真正的故障（预算耗尽/系统 OOM）保持 ERR。 */
                UMQ_LIMIT_VLOG_WARN(
                    VLOG_UMQ,
                    "umq with data qbuf local pool fetch and expand timeout, ret: %d, sc: %u, "
                    "allocation deadline (umq_buf_alloc timeout_ms) reached while waiting for async "
                    "expansion to complete; suggestion: increase the alloc timeout or enlarge the pool "
                    "initial capacity so this alloc can be served without waiting on expansion\n",
                    ret, sc);
            } else {
                UMQ_LIMIT_VLOG_ERR(
                    VLOG_UMQ,
                    "umq with data qbuf local pool fetch and expand failed, ret: %d, sc: %u, "
                    "expansion budget may be exhausted (see 'expand mem size max' log) or system "
                    "memory is insufficient; suggestion: increase umq_buf_pool_max_size (the expansion "
                    "budget is max_size minus the pool initial size)\n",
                    ret, sc);
            }
            return ret;
        }
        g_thread_cache.stats.tls_fetch_cnt_with_data++;
        g_thread_cache.stats.sc_tls_fetch_cnt[sc]++;
    }

    if (g_qbuf_pool.mode == UMQ_BUF_SPLIT) {
        umq_qbuf_alloc_data_with_split(local_pool, request_size, &param, list, blk_size, sc);
    } else {
        umq_qbuf_alloc_data_with_combine(local_pool, request_size, &param, list, blk_size, sc);
    }

    thread_cache_self_shrink(true, sc);
    g_thread_cache.stats.alloc_cnt_with_data += param.actual_buf_count;
    g_thread_cache.stats.sc_alloc_cnt[sc] += param.actual_buf_count;
    __atomic_add_fetch(&g_qbuf_pool.alloc_count[sc], param.actual_buf_count, __ATOMIC_RELAXED);
    {
        uint64_t _alloc = __atomic_load_n(&g_qbuf_pool.alloc_count[sc], __ATOMIC_RELAXED);
        uint64_t _free = __atomic_load_n(&g_qbuf_pool.free_count[sc], __ATOMIC_RELAXED);
        if (_alloc > _free) {
            uint64_t _outstanding = _alloc - _free;
            uint64_t _old_max = __atomic_load_n(&g_qbuf_pool.outstanding_max[sc], __ATOMIC_RELAXED);
            while (_outstanding > _old_max) {
                if (__atomic_compare_exchange_n(&g_qbuf_pool.outstanding_max[sc], &_old_max,
                                                _outstanding, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
                    break;
                }
            }
        }
    }
    if (qbuf_debug_on())
        g_dbg_stats.alloc_with_data_by_sc[sc] += param.actual_buf_count;
    if (qbuf_debug_on())
        g_dbg_stats.alloc_with_data_bytes_by_sc[sc] += (uint64_t)param.actual_buf_count * blk_size;
    if (qbuf_debug_on() &&
        __atomic_add_fetch(&g_dbg_alloc_count, param.actual_buf_count, __ATOMIC_RELAXED) % QBUF_DBG_SUMMARY_INTERVAL <
        param.actual_buf_count) {
        qbuf_dbg_print_summary();
    }
    if (qbuf_debug_on()) {
        qbuf_dbg_record_alloc_data(_t0, sc);
    }
    return UMQ_SUCCESS;
}

void umq_qbuf_free(umq_buf_list_t *list)
{
    if (!g_qbuf_pool.inited) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "qbuf pool has not been inited\n");
        return;
    }
    if (list == NULL || QBUF_LIST_FIRST(list) == NULL) {
        return;
    }

    if (QBUF_LIST_FIRST(list)->mempool_id == QBUF_POOL_MEMPOOL_ID_MAX && !g_qbuf_pool.disable_malloc_escape) {
        umq_buf_t *esc_buf = QBUF_LIST_FIRST(list);
        uint32_t esc_sc = blk_size_to_sc(esc_buf->data_size);
        escape_registry_remove(esc_buf, esc_sc);
        free(esc_buf->buf_data);
        if (esc_sc < UMQ_QBUF_SIZE_CLASS_MAX) {
            (void)__atomic_sub_fetch(&g_escape_buf_cnt[esc_sc], 1, __ATOMIC_RELAXED);
        }
        UMQ_VLOG_DEBUG(VLOG_UMQ, "FREE_ESCAPE: sc=%u sc_escape=%llu mpool=1023\n", esc_sc,
                       (esc_sc < UMQ_QBUF_SIZE_CLASS_MAX) ?
                           (unsigned long long)__atomic_load_n(&g_escape_buf_cnt[esc_sc], __ATOMIC_RELAXED) : 0ULL);
        return;
    }

    UMQ_VLOG_DEBUG(VLOG_UMQ, "FREE: %s mpool=%u nodata=%u\n",
                   QBUF_LIST_FIRST(list)->mempool_without_data ? "nodata" : "data",
                   QBUF_LIST_FIRST(list)->mempool_id,
                   QBUF_LIST_FIRST(list)->mempool_without_data);
    uint64_t _t0 = 0;
    local_block_pool_t *local_pool = get_thread_cache();
    if (g_qbuf_pool.mode == UMQ_BUF_SPLIT && QBUF_LIST_FIRST(list)->mempool_without_data == 1) {
        uint32_t cnt = release_batch(list, &local_pool->head_without_data, false);
        (void)__atomic_fetch_add(&local_pool->buf_cnt_without_data, cnt, __ATOMIC_RELAXED);

        uint32_t batch_cnt = umq_qbuf_pool_batch_cnt();
        uint32_t cap = g_qbuf_pool.disable_scale_cap
                           ? QBUF_POOL_TLS_MAX
                           : (uint32_t)__atomic_load_n(&local_pool->capacity_without_data, __ATOMIC_RELAXED);
        uint32_t min_cap = batch_cnt * 2;
        uint32_t effective_cap = (cap >= min_cap) ? cap : min_cap;
        if (local_pool->buf_cnt_without_data > effective_cap) {
            uint32_t threshold = effective_cap - batch_cnt;
            return_to_global(&g_qbuf_pool.block_pool[0], local_pool, &g_thread_cache.stats, false, 0, threshold);
            g_thread_cache.stats.tls_return_cnt_without_data++;
        }

        thread_cache_self_shrink(false, 0);

        g_thread_cache.stats.free_cnt_without_data += cnt;
        __atomic_add_fetch(&g_qbuf_pool.nodata_free_count, cnt, __ATOMIC_RELAXED);
        if (qbuf_debug_on())
            g_dbg_stats.free_without_data += cnt;
        return;
    }
    if (qbuf_debug_on()) _t0 = qbuf_mono_ns();

    // with_data: partition by size_class so each buf returns to its correct sc bucket
    umq_buf_t *sc_heads[UMQ_QBUF_SIZE_CLASS_MAX] = {NULL};
    umq_buf_t *sc_tails[UMQ_QBUF_SIZE_CLASS_MAX] = {NULL};
    uint32_t total_cnt = 0;
    umq_buf_t *nodata_head = NULL;
    umq_buf_t *nodata_tail = NULL;
    umq_buf_t *cur = QBUF_LIST_FIRST(list);
    while (cur != NULL) {
        /* 链上遇到已归还 pool 的节点（double free）：其 qbuf_next 已被 pool
         * 改写为 free-list 元数据，沿它继续走会摘到 free-list 节点甚至被
         * 重新分配的存活块并错误归还（活块被偷）。在污染点截断整条链，
         * 可疑后缀丢弃（泄漏但安全）。 */
        if (cur->alloc_state == QBUF_ALLOC_STATE_FREE) {
            break;
        }
        umq_buf_t *next = QBUF_LIST_NEXT(cur);
        QBUF_LIST_NEXT(cur) = NULL;

        if (g_qbuf_pool.mode == UMQ_BUF_SPLIT && cur->mempool_without_data == 1) {
            if (nodata_head == NULL) {
                nodata_head = cur;
            } else {
                QBUF_LIST_NEXT(nodata_tail) = cur;
            }
            nodata_tail = cur;
            cur = next;
            continue;
        }

        uint32_t cur_blk;
        if (g_qbuf_pool.mode == UMQ_BUF_SPLIT) {
            if (cur->buf_size < (uint32_t)sizeof(umq_buf_t)) {
                UMQ_LIMIT_VLOG_ERR(VLOG_UMQ,
                    "umq_qbuf_free: buf_size=%u underflow (< %zu), mpool=%u nodata=%u\n",
                    cur->buf_size, sizeof(umq_buf_t), cur->mempool_id, cur->mempool_without_data);
                cur = next;
                continue;
            }
            cur_blk = cur->buf_size - (uint32_t)sizeof(umq_buf_t);
        } else {
            cur_blk = cur->buf_size;
        }

        uint32_t cur_sc = blk_size_to_sc(cur_blk);
        if (cur_sc >= g_qbuf_pool.size_class_count) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ,
                "umq_qbuf_free: blk_size_to_sc unmatched blk_size=%u mpool=%u nodata=%u\n",
                cur_blk, cur->mempool_id, cur->mempool_without_data);
            cur = next;
            continue;
        }
        if (sc_heads[cur_sc] == NULL) {
            sc_heads[cur_sc] = cur;
            sc_tails[cur_sc] = cur;
        } else {
            QBUF_LIST_NEXT(sc_tails[cur_sc]) = cur;
            sc_tails[cur_sc] = cur;
        }
        total_cnt++;
        if (cur->rx_fallback) {
            __atomic_sub_fetch(&g_rx_fallback_outstanding, 1, __ATOMIC_RELAXED);
        }
        cur = next;
    }
    QBUF_LIST_FIRST(list) = NULL;

    if (nodata_head != NULL) {
        umq_buf_list_t nodata_list;
        QBUF_LIST_FIRST(&nodata_list) = nodata_head;
        uint32_t cnt = release_batch(&nodata_list, &local_pool->head_without_data, false);
        (void)__atomic_fetch_add(&local_pool->buf_cnt_without_data, cnt, __ATOMIC_RELAXED);
        uint32_t cap = g_qbuf_pool.disable_scale_cap
                           ? QBUF_POOL_TLS_MAX
                           : (uint32_t)__atomic_load_n(&local_pool->capacity_without_data, __ATOMIC_RELAXED);
        uint32_t nodata_batch = umq_qbuf_pool_batch_cnt();
        uint32_t nodata_min_cap = nodata_batch * 2;
        uint32_t nodata_effective_cap = (cap >= nodata_min_cap) ? cap : nodata_min_cap;
        if (local_pool->buf_cnt_without_data > nodata_effective_cap) {
            uint32_t threshold = nodata_effective_cap - nodata_batch;
            return_to_global(&g_qbuf_pool.block_pool[0], local_pool, &g_thread_cache.stats, false, 0, threshold);
            g_thread_cache.stats.tls_return_cnt_without_data++;
        }
        g_thread_cache.stats.free_cnt_without_data += cnt;
        __atomic_add_fetch(&g_qbuf_pool.nodata_free_count, cnt, __ATOMIC_RELAXED);
        if (qbuf_debug_on())
            g_dbg_stats.free_without_data += cnt;
    }

    for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
        if (sc_heads[sc] == NULL) {
            continue;
        }
        umq_buf_list_t tmp;
        QBUF_LIST_FIRST(&tmp) = sc_heads[sc];
        uint32_t cnt = release_batch(&tmp, &local_pool->head_with_data[sc], false);
        (void)__atomic_fetch_add(&local_pool->buf_cnt_with_data[sc], cnt, __ATOMIC_RELAXED);
        __atomic_add_fetch(&g_qbuf_pool.free_count[sc], cnt, __ATOMIC_RELAXED);
        g_thread_cache.stats.sc_free_cnt[sc] += cnt;

        if (qbuf_debug_on())
            g_dbg_stats.free_sc_count[sc] += 1;  // per-release_batch call count (same granularity as alloc_sc_count++)

        uint32_t batch_cnt = get_batch_count(sc);
        uint64_t cap_cnt = g_qbuf_pool.disable_scale_cap
                               ? (uint64_t)QBUF_POOL_TLS_MAX
                               : (uint64_t)__atomic_load_n(&local_pool->capacity_with_data[sc], __ATOMIC_RELAXED);
        uint64_t actual_cnt = local_pool->buf_cnt_with_data[sc];
        uint64_t min_cap = (uint64_t)batch_cnt * 2;
        uint64_t effective_cap = (cap_cnt >= min_cap) ? cap_cnt : min_cap;
        if (actual_cnt > effective_cap) {
            uint64_t threshold_cnt = effective_cap - (uint64_t)batch_cnt;
            return_to_global(&g_qbuf_pool.block_pool[sc], local_pool, &g_thread_cache.stats, true, sc,
                             (uint32_t)threshold_cnt);
            g_thread_cache.stats.tls_return_cnt_with_data++;
            g_thread_cache.stats.sc_tls_return_cnt[sc]++;
        }

        thread_cache_self_shrink(true, sc);
    }

    g_thread_cache.stats.free_cnt_with_data += total_cnt;
    if (qbuf_debug_on())
        g_dbg_stats.free_with_data += total_cnt;
    if (qbuf_debug_on()) qbuf_dbg_record_free(_t0);
}

int umq_qbuf_headroom_reset(umq_buf_t *qbuf, uint16_t headroom_size)
{
    if (!g_qbuf_pool.inited) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "qbuf pool has not been inited\n");
        return -UMQ_ERR_ENOMEM;
    }
    if (qbuf->buf_size <= (uint32_t)sizeof(umq_buf_t)) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "umq_qbuf_headroom_reset: buf_size=%u underflow (<= %zu)\n",
            qbuf->buf_size, sizeof(umq_buf_t));
        return -UMQ_ERR_EINVAL;
    }
    uint32_t block_size;
    if (g_qbuf_pool.mode == UMQ_BUF_SPLIT) {
        block_size = qbuf->buf_size - (uint32_t)sizeof(umq_buf_t);
    } else {
        block_size = qbuf->buf_size;
    }
    return headroom_reset(qbuf, headroom_size, g_qbuf_pool.mode, block_size);
}

static inline umq_buf_t *escape_data_to_head(void *data)
{
    return escape_registry_lookup(data);
}

static ALWAYS_INLINE umq_buf_t *umq_qbuf_data_to_head_escape(void *data)
{
    uintptr_t addr = (uintptr_t)data;

    /* Lock-free linear scan over per-slot-id entries.
     * Each entry is atomically set (expand) or cleared (shrink).
     * No expansion_pool_lock needed on the read side. */
    uint32_t blk_size = 0;
    uint32_t sub_data_size = 0;
    if (exp_addr_lookup(addr, &blk_size, &sub_data_size)) {
        if (g_qbuf_pool.mode == UMQ_BUF_SPLIT) {
            uint64_t buffer_head = addr & (~(QBUF_MEMALIGN_SIZE - 1));
            uint64_t id = (addr - buffer_head) / blk_size;
            return (umq_buf_t *)(uintptr_t)(buffer_head + sub_data_size + id * sizeof(umq_buf_t));
        }
        uint64_t buffer_head = addr & (~(QBUF_MEMALIGN_SIZE - 1));
        uint64_t id = (addr - buffer_head) / blk_size;
        return (umq_buf_t *)(uintptr_t)(buffer_head + id * blk_size);
    }

    /* Skip escape registry lookup when escape allocation is disabled —
     * no escape buffers can exist, so the lookup would always return NULL. */
    if (g_qbuf_pool.disable_malloc_escape) {
        return NULL;
    }

    return escape_data_to_head(data);
}
umq_buf_t *umq_qbuf_data_to_head(void *data)
{
    if (!g_qbuf_pool.inited) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "qbuf pool has not been inited\n");
        return NULL;
    }
    if (data == NULL) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "data is NULL\n");
        return NULL;
    }

    /* Fast path only applies to blocks inside the main pool's allocated buffer. Pointers
     * belonging to other pools (rx / tiny / escape) would otherwise be misclassified by
     * buf_data_to_size_class, yielding an out-of-bounds candidate header read. The main
     * pool buffer spans [data_buffer, data_buffer + total_size) regardless of the
     * descending block_size write order used inside. */
    char *pool_start = (char *)g_qbuf_pool.data_buffer;
    char *pool_end = pool_start + g_qbuf_pool.total_size;
    bool in_main_pool = ((char *)data >= pool_start && (char *)data < pool_end);

    if (g_qbuf_pool.mode == UMQ_BUF_SPLIT) {
        if (in_main_pool) {
            uint32_t sc = buf_data_to_size_class(data);
            if (sc < UMQ_QBUF_SIZE_CLASS_MAX) {
                uint32_t blk_size = g_qbuf_pool.block_sizes[sc];
                uint64_t offset = (uint64_t)(uintptr_t)data - (uint64_t)(uintptr_t)g_qbuf_pool.data_region_start[sc];
                uint64_t id = offset / blk_size;
                /* Guard: if id exceeds per_sc_block_count, candidate points outside
                 * header_region and dereferencing candidate->buf_data would SEGV.
                 * This happens when buf_data_to_size_class returns a false positive
                 * for an expansion/escape buf whose address falls within a normal
                 * pool's data_region range but with a mismatched offset. */
                if (id < g_qbuf_pool.per_sc_block_counts[sc]) {
                    umq_buf_t *candidate =
                        (umq_buf_t *)(uintptr_t)(g_qbuf_pool.header_region_start[sc] + id * sizeof(umq_buf_t));
                    /* Validate that data falls within the block identified by id.
                     * Note: candidate->buf_data may have a headroom offset (e.g.
                     * sizeof(Block)=32 for RX zero-copy bufs), so we must compare
                     * against the block start (data_region_start + id * blk_size),
                     * not against candidate->buf_data directly. */
                    char *blk_start = (char *)g_qbuf_pool.data_region_start[sc] + id * blk_size;
                    if ((char *)data >= blk_start && (char *)data < blk_start + blk_size &&
                        candidate->buf_data >= blk_start && candidate->buf_data < blk_start + blk_size) {
                        return candidate;
                    }
                }
                /* Fall through to escape / expansion path. */
            }
        }

        /* Always try expansion pool / escape lookup. Expansion-pool blocks
         * don't increment g_escape_buf_cnt[], so we can't gate on it. */
        umq_buf_t *esc = umq_qbuf_data_to_head_escape(data);
        if (esc != NULL && esc->buf_data != NULL && esc->buf_data <= (char *)data &&
            esc->buf_data + esc->buf_size > (char *)data) {
            return esc;
        }
        /* Not in normal/expansion/escape pools. Caller (umq_data_to_head) will
         * fallthrough to tiny pool / expansion pool and log diagnostic if all
         * lookups fail. */
        return NULL;
    }

    if (in_main_pool) {
        uint32_t sc = buf_data_to_size_class(data);
        if (sc < UMQ_QBUF_SIZE_CLASS_MAX) {
            uint32_t blk_size = g_qbuf_pool.block_sizes[sc];
            uint64_t offset = (uint64_t)(uintptr_t)data - (uint64_t)(uintptr_t)g_qbuf_pool.data_region_start[sc];
            uint64_t id = offset / blk_size;
            umq_buf_t *candidate = (umq_buf_t *)(uintptr_t)(g_qbuf_pool.data_region_start[sc] + id * blk_size);
            /* Guard: ensure candidate stays within data_region bounds, and data
             * falls within the candidate block. (headroom-aware, see SPLIT mode). */
            if ((char *)candidate >= g_qbuf_pool.data_region_start[sc] &&
                (char *)candidate + blk_size <= g_qbuf_pool.data_region_end[sc] &&
                candidate->buf_data != NULL &&
                candidate->buf_data <= (char *)data &&
                candidate->buf_data + blk_size > (char *)data) {
                return candidate;
            }
            /* Fall through to escape / expansion path. */
        }
    }

    return umq_qbuf_data_to_head_escape(data);
}

umq_buf_t *umq_qbuf_expansion_data_to_head(void *data)
{
    if (!g_qbuf_pool.inited || data == NULL) {
        return NULL;
    }
    return umq_qbuf_data_to_head_escape(data);
}

uint32_t umq_qbuf_headroom_get(void)
{
    return g_qbuf_pool.headroom_size;
}

umq_buf_mode_t umq_qbuf_mode_get(void)
{
    return g_qbuf_pool.mode;
}

/*
 * Copy timing stats from a single expansion pool into DFX snapshot via atomic reads.
 * Works for both umq_expansion_pool_stats_t and umq_qbuf_sc_info_t (same timing sub-struct).
 *
 * @param dst DFX snapshot timing field (umq_dfx_timing_stats_t*)
 * @param src source expansion pool (qbuf_expansion_pool_t*)
 */
static void dfx_copy_timing(umq_dfx_timing_stats_t *dst, qbuf_expansion_pool_t *src)
{
    dst->wait_async_expand_count = __atomic_load_n(&src->fetch_timing.wait_async_expand_count, __ATOMIC_RELAXED);
    dst->wait_async_expand_total_us = __atomic_load_n(&src->fetch_timing.wait_async_expand_total_us, __ATOMIC_RELAXED);
    dst->wait_async_expand_max_us = __atomic_load_n(&src->fetch_timing.wait_async_expand_max_us, __ATOMIC_RELAXED);
    dst->sync_expand_count = __atomic_load_n(&src->fetch_timing.sync_expand_count, __ATOMIC_RELAXED);
    dst->sync_expand_total_us = __atomic_load_n(&src->fetch_timing.sync_expand_total_us, __ATOMIC_RELAXED);
    dst->sync_expand_max_us = __atomic_load_n(&src->fetch_timing.sync_expand_max_us, __ATOMIC_RELAXED);
    dst->fetch_total_count = __atomic_load_n(&src->fetch_timing.fetch_total_count, __ATOMIC_RELAXED);
    dst->fetch_total_us = __atomic_load_n(&src->fetch_timing.fetch_total_us, __ATOMIC_RELAXED);
    dst->fetch_max_us = __atomic_load_n(&src->fetch_timing.fetch_max_us, __ATOMIC_RELAXED);
}

int umq_qbuf_pool_info_get(umq_qbuf_pool_stats_t *qbuf_pool_stats)
{
    if (qbuf_pool_stats == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "qbuf pool stats parameter invalid\n");
        return -UMQ_ERR_EINVAL;
    }

    if (!g_qbuf_pool.inited) {
        UMQ_VLOG_ERR(VLOG_UMQ, "qbuf pool has not been inited\n");
        return -UMQ_ERR_ENOMEM;
    }

    if (qbuf_pool_stats->num >= UMQ_STATS_QBUF_POOL_TYPE_MAX) {
        UMQ_VLOG_ERR(VLOG_UMQ, "count of qbuf pool info exceeds maximum %u\n", UMQ_STATS_QBUF_POOL_TYPE_MAX);
        return -UMQ_ERR_EINVAL;
    }

    umq_qbuf_pool_info_t *qbuf_pool_info = &qbuf_pool_stats->qbuf_pool_info[qbuf_pool_stats->num];
    uint32_t block_size = g_qbuf_pool.block_sizes[0];
    uint32_t umq_buf_t_size = (uint32_t)sizeof(umq_buf_t);
    umq_buf_mode_t mode = g_qbuf_pool.mode;
    qbuf_pool_info->type = UMQ_QBUF_POOL_TYPE_SMALL;
    qbuf_pool_info->mode = mode;
    qbuf_pool_info->total_size = g_qbuf_pool.total_size;
    qbuf_pool_info->headroom_size = g_qbuf_pool.headroom_size;
    qbuf_pool_info->block_size = block_size;
    qbuf_pool_info->total_block_num = g_qbuf_pool.total_block_num;
    qbuf_pool_info->umq_buf_t_size = umq_buf_t_size;

    /* multi-level size_class config + per-sc raw state (new DFX fields).
     * These expose previously hidden g_qbuf_pool internals; the legacy sum-based
     * single-level fields above remain unchanged for existing consumers. */
    qbuf_pool_info->config.size_class_count = g_qbuf_pool.size_class_count;
    (void)memcpy(qbuf_pool_info->config.explicit_block_sizes, g_qbuf_pool.block_sizes,
                 sizeof(uint32_t) * g_qbuf_pool.size_class_count);
    // per_sc_block_count replaced by per-SC counts in sc_info[]
    qbuf_pool_info->config.disable_scale_cap = (uint8_t)g_qbuf_pool.disable_scale_cap;
    qbuf_pool_info->config.disable_malloc_escape = (uint8_t)g_qbuf_pool.disable_malloc_escape;
    qbuf_pool_info->config.expansion_size = g_qbuf_pool.expansion_size;
    qbuf_pool_info->config.expansion_threshold = g_qbuf_pool.expansion_threshold;
    qbuf_pool_info->config.expansion_mem_size_max = g_qbuf_pool.expansion_mem_size_max;
    qbuf_pool_info->config.exp_total_mem_pool_size =
        __atomic_load_n(&g_qbuf_pool.exp_total_mem_pool_size, __ATOMIC_RELAXED);
    qbuf_pool_info->config.tls_expand_qbuf_pool_depth = g_qbuf_pool.tls_expand_qbuf_pool_depth;
    qbuf_pool_info->config.tls_qbuf_pool_depth = g_qbuf_pool.tls_qbuf_pool_depth;
    for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
        qbuf_pool_info->config.per_sc_batch_count[sc] = get_batch_count(sc);
        qbuf_pool_info->config.per_sc_block_counts[sc] = g_qbuf_pool.per_sc_block_counts[sc];
        qbuf_pool_info->config.per_sc_tls_qbuf_pool_depth[sc] = g_qbuf_pool.per_sc_tls_qbuf_pool_depth[sc];
    }
    qbuf_pool_info->sc_count = g_qbuf_pool.size_class_count;
    /* Global pool-granularity alloc/free counters (atomic, cross-thread).
     * Collected once into alloc_stats (not per-pool-type, since counters are global). */
    qbuf_pool_stats->alloc_stats.nodata_alloc_count =
        __atomic_load_n(&g_qbuf_pool.nodata_alloc_count, __ATOMIC_RELAXED);
    qbuf_pool_stats->alloc_stats.nodata_free_count =
        __atomic_load_n(&g_qbuf_pool.nodata_free_count, __ATOMIC_RELAXED);
    qbuf_pool_stats->alloc_stats.nodata_outstanding_max =
        __atomic_load_n(&g_qbuf_pool.nodata_outstanding_max, __ATOMIC_RELAXED);
    umq_rx_qbuf_pool_alloc_free_count_get(&qbuf_pool_stats->alloc_stats.rx_pool_alloc_count,
                                          &qbuf_pool_stats->alloc_stats.rx_pool_free_count);
    qbuf_pool_stats->alloc_stats.rx_pool_outstanding_max = umq_rx_qbuf_pool_outstanding_max_get();
    /* Fill rx_pool_* config fields for DFX display (RX pool has no expansion,
     * so these are the initial reserved totals; free_depth is the current free). */
    umq_rx_qbuf_pool_depth_get(&qbuf_pool_info->config.rx_pool_total_size,
                               &qbuf_pool_info->config.rx_pool_block_size,
                               &qbuf_pool_info->config.rx_pool_depth,
                               &qbuf_pool_info->config.rx_pool_free_depth);
    for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
        umq_qbuf_sc_info_t *sci = &qbuf_pool_info->sc_info[sc];
        sci->blk_size = g_qbuf_pool.block_sizes[sc];
        sci->data_region_start = (uint64_t)(uintptr_t)g_qbuf_pool.data_region_start[sc];
        sci->data_region_end = (uint64_t)(uintptr_t)g_qbuf_pool.data_region_end[sc];
        sci->header_region_start = (uint64_t)(uintptr_t)g_qbuf_pool.header_region_start[sc];
        sci->buf_cnt_with_data = g_qbuf_pool.block_pool[sc].buf_cnt_with_data;
        /* When disable_scale_cap is true, the expansion pool's slot_list is
         * not initialized and traversing it causes SEGV (slot==NULL). Skip
         * all expansion info; the output fields remain zero from caller's
         * memset. global_total/capacity reflect the initial pool only. */
        sci->global_total = g_qbuf_pool.per_sc_block_counts[sc];
        sci->capacity = g_qbuf_pool.per_sc_block_counts[sc];
        sci->init_block_count = g_qbuf_pool.per_sc_block_counts[sc];
        qbuf_pool_stats->alloc_stats.sc_alloc_count[sc] =
            __atomic_load_n(&g_qbuf_pool.alloc_count[sc], __ATOMIC_RELAXED);
        qbuf_pool_stats->alloc_stats.sc_free_count[sc]  =
            __atomic_load_n(&g_qbuf_pool.free_count[sc], __ATOMIC_RELAXED);
        qbuf_pool_stats->alloc_stats.sc_outstanding_max[sc] =
            __atomic_load_n(&g_qbuf_pool.outstanding_max[sc], __ATOMIC_RELAXED);
        if (g_qbuf_pool.disable_scale_cap) {
            continue;
        }
        qbuf_expansion_pool_t *e = &g_qbuf_pool.exp_pool_with_data[sc];
        /* Take expansion_pool_lock to protect the slot_list traversal below
         * from a concurrent async_shrink_global_pool_callback that frees
         * slot buffers and the slot struct itself. Without this lock,
         * reading slot->free_block_cnt can race with slot_uninit/free,
         * causing use-after-free (SEGV on unmapped slot memory). */
        (void)pthread_spin_lock(&e->expansion_pool_lock);
        sci->exp_expansion_count = e->expansion_count;
        sci->exp_total_expansion_count = e->total_expansion_count;
        sci->exp_total_shrink_count = e->total_shrink_count;
        sci->exp_sync_expansion_count = e->sync_expansion_count;
        sci->exp_async_expansion_count = e->async_expansion_count;
        /* Count expansion slots, free blocks, and total capacity for this sc.
         * Total capacity is the sum of slot->total_block_cnt across all slots,
         * NOT expansion_count * expansion_block_count (which assumes uniform
         * slot sizes — broken by dynamic expansion sizing). */
        uint32_t slot_cnt = 0;
        uint64_t exp_free = 0;
        uint64_t exp_capacity = 0;
        qbuf_expansion_pool_slot_t *slot;
        URPC_LIST_FOR_EACH(slot, node, &e->slot_list) {
            slot_cnt++;
            exp_free += slot->free_block_cnt;
            exp_capacity += slot->total_block_cnt;
        }
        (void)pthread_spin_unlock(&e->expansion_pool_lock);
        sci->exp_total_block_num = exp_capacity;
        sci->global_total = g_qbuf_pool.per_sc_block_counts[sc] + sci->exp_total_block_num;
        sci->exp_slots = slot_cnt;
        sci->exp_free_blk = exp_free;
        sci->trigger_expand = __atomic_load_n(&e->trigger_expand_block_num, __ATOMIC_RELAXED);
        dfx_copy_timing(&sci->fetch_timing, e);
    }

    uint64_t total_buf_cnt_with_data = 0;
    uint64_t total_buf_cnt_without_data = 0;
    for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
        total_buf_cnt_with_data += g_qbuf_pool.block_pool[sc].buf_cnt_with_data;
    }
    total_buf_cnt_without_data = g_qbuf_pool.block_pool[0].buf_cnt_without_data;

    if (mode == UMQ_BUF_SPLIT) {
        qbuf_pool_info->data_size = block_size;
        qbuf_pool_info->buf_size = block_size + umq_buf_t_size;
        qbuf_pool_info->available_mem.split.block_num_with_data = total_buf_cnt_with_data;
        /* Per-SC size calculation: each SC has different blk_size,
         * so we must sum (cnt[sc] * blk_size[sc]) instead of using
         * a single block_size for all. Header (umq_buf_t) size is uniform. */
        {
            uint64_t data_bytes = 0;
            for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
                data_bytes += g_qbuf_pool.block_pool[sc].buf_cnt_with_data * g_qbuf_pool.block_sizes[sc];
            }
            qbuf_pool_info->available_mem.split.size_with_data = data_bytes + total_buf_cnt_with_data * umq_buf_t_size;
        }
        qbuf_pool_info->available_mem.split.block_num_without_data = total_buf_cnt_without_data;
        qbuf_pool_info->available_mem.split.size_without_data = total_buf_cnt_without_data * umq_buf_t_size;
        /* Total capacity of without-data pool: fixed at init (QBUF_POOL_INITIAL_NODATA_BUF_CNT),
         * never changes at runtime. Use this for DFX TotalBlk/TotalSize instead of
         * block_num_without_data (which is the free count, decremented on alloc). */
        qbuf_pool_info->available_mem.split.total_block_num_without_data = QBUF_POOL_INITIAL_NODATA_BUF_CNT;
        qbuf_pool_info->available_mem.split.total_size_without_data =
            (uint64_t)QBUF_POOL_INITIAL_NODATA_BUF_CNT * umq_buf_t_size;
    } else {
        qbuf_pool_info->data_size = block_size - umq_buf_t_size;
        qbuf_pool_info->buf_size = block_size;
        qbuf_pool_info->available_mem.combine.block_num_with_data = total_buf_cnt_with_data;
        /* Per-SC size: sum(cnt[sc] * blk_size[sc]) instead of single block_size */
        {
            uint64_t data_bytes = 0;
            for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
                data_bytes += g_qbuf_pool.block_pool[sc].buf_cnt_with_data * g_qbuf_pool.block_sizes[sc];
            }
            qbuf_pool_info->available_mem.combine.size_with_data = data_bytes;
        }
    }
    qbuf_pool_stats->num++;

    if (!g_qbuf_pool.disable_scale_cap) {
        uint64_t exp_count = 0;
        uint64_t exp_free_blocks = 0;
        uint64_t exp_total_blocks = 0;
        uint64_t exp_total_mem = 0;
        uint64_t exp_total_expansion = 0;
        uint64_t exp_total_shrink = 0;
        uint32_t exp_partial_slots = 0;
        for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
            qbuf_expansion_pool_t *e = &g_qbuf_pool.exp_pool_with_data[sc];
            exp_count += e->expansion_count;
            /* exp_free_blocks: sum of free blocks across all exp slots for this sc.
             * e->exp_total_block_num tracks free blocks (decremented on alloc,
             * incremented on free), so it IS the free count. */
            exp_free_blocks += e->exp_total_block_num;
            /* exp_total_blocks: total CAPACITY summed from per-sc slot iteration
             * (slot sizes vary due to dynamic expansion sizing: 1st=8MB, 2nd=16MB,
             * 3rd+=expansion_size). Reuse sci->exp_total_block_num computed above. */
            uint64_t sc_exp_capacity = qbuf_pool_info->sc_info[sc].exp_total_block_num;
            exp_total_blocks += sc_exp_capacity;
            if (mode == UMQ_BUF_SPLIT) {
                exp_total_mem += sc_exp_capacity * (g_qbuf_pool.block_sizes[sc] + umq_buf_t_size);
            } else {
                exp_total_mem += sc_exp_capacity * g_qbuf_pool.block_sizes[sc];
            }
            exp_total_expansion += e->total_expansion_count;
            exp_total_shrink += e->total_shrink_count;
            exp_partial_slots += __atomic_load_n(&e->partial_slot_count, __ATOMIC_RELAXED);
        }
        qbuf_pool_stats->exp_pool_with_data.expansion_count = exp_count;
        qbuf_pool_stats->exp_pool_with_data.partial_slot_count = exp_partial_slots;
        qbuf_pool_stats->exp_pool_with_data.exp_total_free_block_num = exp_free_blocks;
        qbuf_pool_stats->exp_pool_with_data.total_expansion_count = exp_total_expansion;
        /* Accumulate sync/async expansion counts */
        {
            uint64_t sync_total = 0, async_total = 0;
            for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
                sync_total += g_qbuf_pool.exp_pool_with_data[sc].sync_expansion_count;
                async_total += g_qbuf_pool.exp_pool_with_data[sc].async_expansion_count;
            }
            qbuf_pool_stats->exp_pool_with_data.sync_expansion_count = sync_total;
            qbuf_pool_stats->exp_pool_with_data.async_expansion_count = async_total;
        }
        qbuf_pool_stats->exp_pool_with_data.total_shrink_count = exp_total_shrink;
        qbuf_pool_stats->exp_pool_with_data.exp_total_block_num = exp_total_blocks;
        /* Fix P1-5: use per-sc accumulated mem instead of sc0 block_size * total_blocks */
        qbuf_pool_stats->exp_pool_with_data.exp_total_mem_size = exp_total_mem;

        qbuf_expansion_pool_t *exp_without_data = &g_qbuf_pool.exp_pool_without_data;
        qbuf_pool_stats->exp_pool_without_data.expansion_count = exp_without_data->expansion_count;
        qbuf_pool_stats->exp_pool_without_data.partial_slot_count =
            __atomic_load_n(&exp_without_data->partial_slot_count, __ATOMIC_RELAXED);
        qbuf_pool_stats->exp_pool_without_data.exp_total_free_block_num = exp_without_data->exp_total_block_num;
        qbuf_pool_stats->exp_pool_without_data.total_expansion_count = exp_without_data->total_expansion_count;
        qbuf_pool_stats->exp_pool_without_data.total_shrink_count = exp_without_data->total_shrink_count;
        dfx_copy_timing(&qbuf_pool_stats->exp_pool_without_data.fetch_timing, exp_without_data);
        qbuf_pool_stats->exp_pool_without_data.exp_total_block_num =
            exp_without_data->expansion_count * exp_without_data->expansion_block_count;
        qbuf_pool_stats->exp_pool_without_data.exp_total_mem_size =
            qbuf_pool_stats->exp_pool_without_data.exp_total_block_num * umq_buf_t_size;
    }

    /* When g_tls_dtors_running is true, some threads have exited and their
     * TLS nodes in g_tls_register_head are dangling (freed memory). Skip
     * per-thread traversal to avoid SEGV. The !pool_iter->inited check
     * below is insufficient because accessing inited on freed memory is
     * itself undefined behavior. */
    if (!g_tls_dtors_running) {
        (void)pthread_spin_lock(&g_tls_stats_lock);
        local_qbuf_pool_t *pool_iter = NULL;
        URPC_LIST_FOR_EACH(pool_iter, tls_node, &g_tls_register_head)
        {
            /* Skip nodes whose owner thread already tore down its TLS cache during
             * exit() but left the node linked (g_tls_dtors_running fast path). */
            if (!pool_iter->inited) {
                continue;
            }
            if (qbuf_pool_stats->local_qbuf_pool_num >= UMQ_LOCAL_QBUF_POOL_MAX_NUM) {
                break;
            }
            umq_local_qbuf_pool_stats_t *s =
                &qbuf_pool_stats->local_qbuf_pool_stats[qbuf_pool_stats->local_qbuf_pool_num];
            (void)memset(s, 0, sizeof(*s));
            s->type = UMQ_QBUF_POOL_TYPE_SMALL;
            uint64_t sum_cap = 0;
            uint64_t sum_cnt = 0;
            for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
                sum_cap += pool_iter->block_pool.capacity_with_data[sc];
                sum_cnt += pool_iter->block_pool.buf_cnt_with_data[sc];
                /* per-sc TLS breakdown (new DFX field). capacity_with_data/buf_cnt_with_data
                 * above are the SUM of these per-sc entries. */
                s->sc_capacity_with_data[sc] = pool_iter->block_pool.capacity_with_data[sc];
                s->sc_buf_cnt_with_data[sc] = pool_iter->block_pool.buf_cnt_with_data[sc];
            }
            s->sc_count = g_qbuf_pool.size_class_count;
            s->capacity_with_data = sum_cap;
            s->buf_cnt_with_data = sum_cnt;
            s->capacity_without_data = pool_iter->block_pool.capacity_without_data;
            s->buf_cnt_without_data = pool_iter->block_pool.buf_cnt_without_data;
            s->tid = pool_iter->stats.tid;
            s->tls_fetch_cnt_with_data = pool_iter->stats.tls_fetch_cnt_with_data;
            s->tls_fetch_buf_cnt_with_data = pool_iter->stats.tls_fetch_buf_cnt_with_data;
            s->tls_fetch_cnt_without_data = pool_iter->stats.tls_fetch_cnt_without_data;
            s->tls_fetch_buf_cnt_without_data = pool_iter->stats.tls_fetch_buf_cnt_without_data;
            s->tls_return_cnt_with_data = pool_iter->stats.tls_return_cnt_with_data;
            s->tls_return_buf_cnt_with_data = pool_iter->stats.tls_return_buf_cnt_with_data;
            s->tls_return_cnt_without_data = pool_iter->stats.tls_return_cnt_without_data;
            s->tls_return_buf_cnt_without_data = pool_iter->stats.tls_return_buf_cnt_without_data;
            s->alloc_cnt_with_data = pool_iter->stats.alloc_cnt_with_data;
            s->alloc_cnt_without_data = pool_iter->stats.alloc_cnt_without_data;
            s->free_cnt_with_data = pool_iter->stats.free_cnt_with_data;
            s->free_cnt_without_data = pool_iter->stats.free_cnt_without_data;
            for (uint32_t sc = 0; sc < s->sc_count && sc < UMQ_DFX_QBUF_SIZE_CLASS_MAX; sc++) {
                s->sc_tls_fetch_cnt[sc] = pool_iter->stats.sc_tls_fetch_cnt[sc];
                s->sc_tls_fetch_buf_cnt[sc] = pool_iter->stats.sc_tls_fetch_buf_cnt[sc];
                s->sc_tls_return_cnt[sc] = pool_iter->stats.sc_tls_return_cnt[sc];
                s->sc_tls_return_buf_cnt[sc] = pool_iter->stats.sc_tls_return_buf_cnt[sc];
                s->sc_alloc_cnt[sc] = pool_iter->stats.sc_alloc_cnt[sc];
                s->sc_free_cnt[sc] = pool_iter->stats.sc_free_cnt[sc];
            }
            qbuf_pool_stats->local_qbuf_pool_num++;
        }
        (void)pthread_spin_unlock(&g_tls_stats_lock);
    } /* end if (!g_tls_dtors_running) */
    for (uint32_t i = 0; i < UMQ_QBUF_SIZE_CLASS_MAX; i++) {
        qbuf_pool_stats->escape_buf_cnt_by_sc[i] = __atomic_load_n(&g_escape_buf_cnt[i], __ATOMIC_RELAXED);
    }

    /* count non-NULL slots in g_exp_slot_table (new DFX field) */
    if (!g_qbuf_pool.disable_scale_cap) {
        uint32_t slot_used = 0;
        for (uint32_t i = 0; i < QBUF_POOL_EXP_SLOT_TABLE_SIZE; i++) {
            if (g_exp_slot_table[i] != NULL) {
                ++slot_used;
            }
        }
        qbuf_pool_info->exp_slot_used_count = slot_used;
    }
    return UMQ_SUCCESS;
}

int umq_qbuf_register_seg(uint8_t *ctx, mempool_segment_ops_t *ops)
{
    if (ops == NULL || ops->register_seg_callback == NULL) {
        return -UMQ_ERR_EINVAL;
    }

    int ret =
        ops->register_seg_callback(ctx, UMQ_QBUF_DEFAULT_MEMPOOL_ID, g_qbuf_pool.data_buffer, g_qbuf_pool.total_size);
    if (ret != UMQ_SUCCESS) {
        return ret;
    }

    for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
        qbuf_expansion_pool_t *exp_pool = &g_qbuf_pool.exp_pool_with_data[sc];
        (void)pthread_spin_lock(&exp_pool->expansion_pool_lock);
        qbuf_expansion_pool_slot_t *slot;
        URPC_LIST_FOR_EACH(slot, node, &exp_pool->slot_list)
        {
            uint16_t mempool_id = (uint16_t)(slot->slot_id + QBUF_POOL_EXP_SLOT_ID_MIN);
            ret = ops->register_seg_callback(ctx, mempool_id, slot->buffer, slot->total_buf_size);
            if (ret != UMQ_SUCCESS) {
                UMQ_VLOG_ERR(VLOG_UMQ, "failed to register expansion pool seg, ret: %d\n", ret);
                (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);
                goto UNREGISTER_SEG;
            }
        }
        (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);
    }
    return UMQ_SUCCESS;

UNREGISTER_SEG:
    for (uint32_t i = 0; i < QBUF_POOL_EXP_SLOT_TABLE_SIZE; i++) {
        qbuf_expansion_pool_slot_t *slot = g_exp_slot_table[i];
        if (slot != NULL && slot->buffer != NULL) {
            uint16_t mempool_id = (uint16_t)(slot->slot_id + QBUF_POOL_EXP_SLOT_ID_MIN);
            ops->unregister_seg_callback(ctx, mempool_id);
        }
    }
    ops->unregister_seg_callback(ctx, UMQ_QBUF_DEFAULT_MEMPOOL_ID);
    return ret;
}

void umq_qbuf_unregister_seg(uint8_t *ctx, mempool_segment_ops_t *ops)
{
    if (ops == NULL || ops->unregister_seg_callback == NULL) {
        return;
    }
    ops->unregister_seg_callback(ctx, UMQ_QBUF_DEFAULT_MEMPOOL_ID);
    for (uint32_t sc = 0; sc < g_qbuf_pool.size_class_count; sc++) {
        qbuf_expansion_pool_t *exp_pool = &g_qbuf_pool.exp_pool_with_data[sc];
        (void)pthread_spin_lock(&exp_pool->expansion_pool_lock);
        qbuf_expansion_pool_slot_t *slot;
        URPC_LIST_FOR_EACH(slot, node, &exp_pool->slot_list)
        {
            uint16_t mempool_id = (uint16_t)(slot->slot_id + QBUF_POOL_EXP_SLOT_ID_MIN);
            ops->unregister_seg_callback(ctx, mempool_id);
        }
        (void)pthread_spin_unlock(&exp_pool->expansion_pool_lock);
    }
}

bool umq_disable_scale_cap(void)
{
    return g_qbuf_pool.disable_scale_cap;
}

bool umq_qbuf_is_expanding(bool with_data, uint32_t sc)
{
    qbuf_expansion_pool_t *exp_pool = with_data ? &g_qbuf_pool.exp_pool_with_data[sc] :
                                                  &g_qbuf_pool.exp_pool_without_data;
    return __atomic_load_n(&exp_pool->is_expanding, __ATOMIC_ACQUIRE) != 0;
}

/* Fallback bound for the sync wait when the caller specifies no timeout
 * (deadline_ns=0): expansion normally finishes in milliseconds; if is_expanding stays
 * set far beyond that (e.g. urma_register_seg hung in the worker thread), give up
 * instead of spinning forever. */
#define QBUF_EXPAND_WAIT_FALLBACK_MS (20000)
/* Wait loop policy: busy-yield first to keep wake-up latency minimal; once the yield
 * budget is spent (slow expansion or a hung worker), switch to sleep slices so the
 * waiter stops burning CPU while still respecting the deadline. */
#define QBUF_EXPAND_WAIT_YIELD_SPINS (1024)
#define QBUF_EXPAND_WAIT_SLEEP_US (100)

bool umq_qbuf_wait_expansion_done(bool with_data, uint32_t sc, uint64_t deadline_ns)
{
    qbuf_expansion_pool_t *exp_pool = with_data ? &g_qbuf_pool.exp_pool_with_data[sc] :
                                                  &g_qbuf_pool.exp_pool_without_data;

    if (deadline_ns == 0) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        deadline_ns = (uint64_t)ts.tv_sec * NS_PER_SEC + (uint64_t)ts.tv_nsec +
                      (uint64_t)QBUF_EXPAND_WAIT_FALLBACK_MS * NS_PER_MS;
    }

    uint32_t spins = 0;
    while (true) {
        if (__atomic_load_n(&exp_pool->is_expanding, __ATOMIC_ACQUIRE) == 0) {
            return true;
        }
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t now = (uint64_t)ts.tv_sec * NS_PER_SEC + (uint64_t)ts.tv_nsec;
        if (now >= deadline_ns) {
            return false;
        }
        if (++spins < QBUF_EXPAND_WAIT_YIELD_SPINS) {
            (void)sched_yield();
        } else {
            (void)usleep(QBUF_EXPAND_WAIT_SLEEP_US);
        }
    }
}

/*
 * Record a timing stat: increment count, accumulate total, update max.
 * @param cnt  address of the count field
 * @param tot  address of the total_us field
 * @param mx   address of the max_us field
 * @param val  value to record (microseconds)
 */
static void record_timing_stat(uint64_t *cnt, uint64_t *tot, uint64_t *mx, uint64_t val)
{
    __atomic_fetch_add(cnt, 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(tot, val, __ATOMIC_RELAXED);
    uint64_t old_max = __atomic_load_n(mx, __ATOMIC_RELAXED);
    if (val > old_max) {
        __atomic_store_n(mx, val, __ATOMIC_RELAXED);
    }
}

/*
 * Define a timing stat recording function.
 * @param name  function name
 * @param cnt   field name for count
 * @param tot   field name for total_us
 * @param mx    field name for max_us
 * @param val   value parameter name (microseconds)
 */
#define DEFINE_RECORD_TIMING_FUNC(name, cnt, tot, mx, val) \
void umq_qbuf_record_##name(bool with_data, uint32_t sc, uint64_t val) \
{ \
    qbuf_expansion_pool_t *exp_pool = with_data ? &g_qbuf_pool.exp_pool_with_data[sc] : \
                                                  &g_qbuf_pool.exp_pool_without_data; \
    record_timing_stat(&exp_pool->fetch_timing.cnt, \
                       &exp_pool->fetch_timing.tot, \
                       &exp_pool->fetch_timing.mx, val); \
}

DEFINE_RECORD_TIMING_FUNC(wait_async_expand, wait_async_expand_count,
                          wait_async_expand_total_us, wait_async_expand_max_us, wait_us)
DEFINE_RECORD_TIMING_FUNC(sync_expand, sync_expand_count,
                          sync_expand_total_us, sync_expand_max_us, expand_us)
DEFINE_RECORD_TIMING_FUNC(fetch_total, fetch_total_count,
                          fetch_total_us, fetch_max_us, fetch_us)

void umq_qbuf_set_tls_expand_qbuf_pool_depth(uint32_t pjfr_depth)
{
    if (g_qbuf_pool.tls_qbuf_pool_depth > pjfr_depth) {
        g_qbuf_pool.tls_expand_qbuf_pool_depth =
            (g_qbuf_pool.tls_qbuf_pool_depth - pjfr_depth) >> 1;
    } else {
        g_qbuf_pool.tls_expand_qbuf_pool_depth =
            umq_qbuf_pool_expand_max(g_qbuf_pool.tls_qbuf_pool_depth);
    }
}
