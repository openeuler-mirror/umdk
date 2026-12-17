/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 * Description: pervate header file for UMQ
 * Create: 2025-12-22
 * Note:
 * History: 2025-12-22
 */

#ifndef UMQ_UB_PRIVATE_H
#define UMQ_UB_PRIVATE_H

#include <pthread.h>
#include <sys/queue.h>
#include <malloc.h>
#include <stdio.h>
#include <unistd.h>
#include <stdbool.h>
#include <stddef.h>

#include "urma_api.h"

/* 进程退出标志：ubsocket_uninit() 入口置 true。worker 线程的 poll 路径据此
 * 跳过对已释放资源（jfc/jetty/queue）的访问，避免退出时序竞态导致的 UAF。
 * 退出期不再处理 CQE，丢掉的 poll 由 OS 回收资源，安全。 */
extern volatile bool g_ubsocket_exiting;
#include "urma_ubagg.h"
#include "umq_inner.h"
#include "urpc_bitmap.h"
#include "urpc_hash.h"
#include "urpc_hmap.h"
#include "urpc_util.h"
#include "urpc_list.h"
#include "umq_dfx_types.h"
#include "umq_vlog.h"
#include "umq_errno.h"
#include "util_id_generator.h"
#include "umq_qbuf_pool.h"
#include "umq_huge_qbuf_pool.h"
#include "umq_ub_jetty_pool.h"
#include "umq_ub_imm_data.h"
#include "util_lock.h"

#ifdef __cplusplus
extern "C" {
#endif

#define UMQ_MAX_MSG_ID_NUM (1 << 5)
#define UMQ_ID_ALLOC_SIZE (128 * 1024)

#define UMQ_CONTINUE_FLAG 1
#define UMQ_MAX_TSEG_NUM (1024)
#define HUGE_QBUF_BUFFER_INC_BATCH 64

#define UMQ_UB_MAX_REMOTE_EID_NUM 1024

#define MEMPOOL_UBVA_SIZE 28
#define UMQ_IMM_VERSION 1
#define UMQ_UB_FLOW_CONTORL_JETTY_DEPTH 2

#define UMQ_UB_DEV_STR_LENGTH 64
#define UMQ_UB_NAMESPACE_PATH "/proc/self/ns/net"

#define UMQ_UB_ENABLE_SHARE_FC_JFR (true)

typedef enum umq_size_interval {
    UMQ_SIZE_0K_SMALL_INTERVAL,     // (0K, umq_buf_size_small()] size
    UMQ_SIZE_SMALL_MID_INTERVAL,    // (umq_buf_size_small(), umq_buf_size_middle()] size
    UMQ_SIZE_MID_BIG_INTERVAL,      // (umq_buf_size_middle(), umq_buf_size_big()] size
    UMQ_SIZE_BIG_HUGE_INTERVAL,     // (umq_buf_size_big(), umq_buf_size_huge()] size
    UMQ_SIZE_HUGE_GIGANTIC_INTERVAL, // (umq_buf_size_huge(), umq_buf_size_gigantic()] size
    UMQ_SIZE_INTERVAL_MAX,
} umq_size_interval_t;

typedef enum umq_imm_protocol_type {
    IMM_PROTOCAL_TYPE_NONE = 0,
    IMM_PROTOCAL_TYPE_IMPORT_MEM = 1,
} umq_imm_protocol_type_t;

typedef enum ub_queue_jetty_index {
    UB_QUEUE_JETTY_IO,
    UB_QUEUE_JETTY_FLOW_CONTROL, // flow control jetty only send imm without data

    UB_QUEUE_JETTY_NUM,
} ub_queue_jetty_index_t;

typedef struct umq_imm_head {
    uint32_t version : 8;
    uint32_t type : 8;
    uint32_t mem_interval : 4;
    uint32_t mempool_num : 12;
} umq_imm_head_t;

typedef struct ub_ref_sge {
    uint64_t addr;
    uint32_t length;
    uint32_t token_id : 20;
    uint32_t mempool_id : 12;
    uint32_t token_value;
} ub_ref_sge_t;

/*
 * Common 24B wire header of a mempool info entry — the "base" shared by the
 * import (ub_import_mempool_info_t) and no-import (ub_noimport_mempool_info_t)
 * variants: both embed it as their first member, so generic code reads/writes
 * header fields uniformly through either flavor (or via ub_mempool_info_t's
 * hdr member). seg_size bytes of flavor-specific payload follow at offset 24;
 * reserved keeps that payload 8B-aligned for the embedded urma_seg_t.
 */
typedef struct ub_mempool_info_hdr {
    uint32_t seg_size;            /* urma_get_seg_ctx / urma_fill_user_tseg size output, in bytes */
    uint32_t mempool_id;          /* umq mempool id (was 12-bit packed; widened to a full u32) */
    uint32_t mempool_token_value; /* = tseg->user_ctx; urma_token_t carries it into urma_import_seg */
    uint32_t version;             /* bumped each time the source mempool is (re)registered;
                                     the peer compares it to decide reuse / re-import */
    uint32_t token_id;            /* = urma_seg_t.token_id / urma_user_tseg_t.token_id, promoted
                                     so the ubsocket READ WR build and umq import consume it
                                     standalone, without inspecting the opaque payload below */
    uint32_t reserved;            /* explicit padding so the payload starts at offset 24 */
} ub_mempool_info_hdr_t;

_Static_assert(sizeof(ub_mempool_info_hdr_t) == 24, "ub_mempool_info_hdr_t must be 24B");

/*
 * Mempool import descriptor exchanged between peers. The segment context is
 * produced by urma_get_seg_ctx (an urma_seg_t, optionally carrying a
 * has_user_info extension tail on bonding devices), so the entry is variable
 * length: seg_size bytes follow the fixed header. The peer forwards the seg
 * blob verbatim to urma_import_seg. mempool_id / token_value / version are
 * umq-specific and have no place inside urma_seg_t, so they ride in the header.
 *
 * Not __attribute__((packed)): the header is all uint32 and urma_seg_t needs
 * 8B alignment (its uint64 len), which offset 24 satisfies, so the natural
 * layout is already 72B with seg naturally aligned — packing would only force
 * unaligned access on the embedded urma_seg_t. The static_asserts below pin
 * the layout so any drift is caught at compile time.
 */
typedef struct ub_import_mempool_info {
    ub_mempool_info_hdr_t hdr;    /* common header; payload follows at offset 24 */
    urma_seg_t seg;               /* seg_size bytes, including any has_user_info extension tail */
    char seg_ext[0];              /* extension data when seg_size > sizeof(urma_seg_t) */
} ub_import_mempool_info_t;

_Static_assert(sizeof(ub_import_mempool_info_t) == 72, "ub_import_mempool_info_t must be 72B");
_Static_assert(offsetof(ub_import_mempool_info_t, seg) == sizeof(ub_mempool_info_hdr_t),
               "seg must follow the 24B common header");
_Static_assert(sizeof(urma_user_tseg_t) == 12, "urma_user_tseg_t must be 12B");

/* Fixed header before the variable-length payload. Entry total size =
 * UB_IMPORT_MEMPOOL_INFO_HDR_SIZE + entry->hdr.seg_size. */
#define UB_IMPORT_MEMPOOL_INFO_HDR_SIZE (sizeof(ub_mempool_info_hdr_t))

/*
 * No-import (user_tseg) variant: same common header, but the variable-length
 * payload is an urma_user_tseg_t filled by urma_fill_user_tseg instead of an
 * urma_seg_t from urma_get_seg_ctx. The peer never imports it
 * (UMQ_FEATURE_ENABLE_USER_TSEG path); it feeds the blob straight into
 * urma_post_jetty_send_wr. seg sits at the same offset 24 as
 * ub_import_mempool_info_t::seg so umq_ub_fill_seg_ctx (which writes it there)
 * and the ubsocket receiver (which reads it at UMQ_MEMPOOL_INFO_HDR_SIZE)
 * share one wire layout.
 */
typedef struct ub_noimport_mempool_info {
    ub_mempool_info_hdr_t hdr;    /* common header; payload follows at offset 24 */
    urma_user_tseg_t seg;         /* urma_fill_user_tseg output (12B), incl. any URMA-defined extension tail */
    char seg_ext[0];              /* extension data when seg_size > sizeof(urma_user_tseg_t) */
} ub_noimport_mempool_info_t;

_Static_assert(sizeof(ub_noimport_mempool_info_t) == 36, "ub_noimport_mempool_info_t must be 36B");
_Static_assert(offsetof(ub_noimport_mempool_info_t, seg) == sizeof(ub_mempool_info_hdr_t),
               "seg must follow the 24B common header");

/* A mempool info entry in either flavor; hdr aliases the common first member
 * of both variants and the payload sits at offset 24 in both. Which flavor
 * applies is decided at runtime by the queue's user_tseg feature, so code that
 * produces or consumes both flavors (umq_ub_fill_seg_ctx, the bigdata
 * send-side cursor) goes through this union. */
typedef union ub_mempool_info {
    ub_mempool_info_hdr_t hdr;                /* common header view (offset 0 in both variants) */
    ub_import_mempool_info_t import_info;     /* urma_get_seg_ctx blob; peer calls urma_import_seg */
    ub_noimport_mempool_info_t noimport_info; /* urma_fill_user_tseg blob; peer feeds urma_post_jetty_send_wr */
} ub_mempool_info_t;

/* Worst-case wire size of one mempool info entry = fixed struct + extension
 * tail slack (UMQ_*_MEMPOOL_INFO_EXTERN, umq_types.h). The public numeric
 * constants in umq_types.h (component sizes and the worst-case totals, so
 * external callers can size buffers without seeing these private structs)
 * are pinned to the sizeof-based values here by the static_asserts below. */
_Static_assert(UB_IMPORT_MEMPOOL_INFO_HDR_SIZE == UMQ_MEMPOOL_INFO_HDR_SIZE,
               "umq_ub header size must match the public UMQ_MEMPOOL_INFO_HDR_SIZE");
_Static_assert(UMQ_USER_TSEG_SIZE == sizeof(urma_user_tseg_t),
               "UMQ_USER_TSEG_SIZE must match sizeof(urma_user_tseg_t)");
_Static_assert(UMQ_URMA_SEG_SIZE == sizeof(urma_seg_t),
               "UMQ_URMA_SEG_SIZE must match sizeof(urma_seg_t)");
_Static_assert(UMQ_IMPORT_MEMPOOL_INFO_MAX_SIZE == sizeof(ub_import_mempool_info_t) + UMQ_IMPORT_MEMPOOL_INFO_EXTERN,
               "UMQ_IMPORT_MEMPOOL_INFO_MAX_SIZE must match sizeof(ub_import_mempool_info_t) + EXTERN");
_Static_assert(UMQ_NOIMPORT_MEMPOOL_INFO_MAX_SIZE ==
                   sizeof(ub_noimport_mempool_info_t) + UMQ_NOIMPORT_MEMPOOL_INFO_EXTERN,
               "UMQ_NOIMPORT_MEMPOOL_INFO_MAX_SIZE must match sizeof(ub_noimport_mempool_info_t) + EXTERN");

typedef enum ub_packet_stats_type {
    UB_PACKET_STATS_TYPE_SEND,
    UB_PACKET_STATS_TYPE_SEND_SUCCESS,
    UB_PACKET_STATS_TYPE_RECV,
    UB_PACKET_STATS_TYPE_SEND_EAGAIN,
    UB_PACKET_STATS_TYPE_SEND_ERROR,
    UB_PACKET_STATS_TYPE_RECV_ERROR,
    UB_PACKET_STATS_TYPE_RECV_DUPLICATE_REQ,
    UB_PACKET_STATS_TYPE_RECV_DUPLICATE_RSP,
    UB_PACKET_STATS_TYPE_MAX,
} ub_packet_stats_type_t;

struct ub_flow_control;
struct ub_queue;
typedef struct ub_flow_control_window_ops {
    // update tx window after receive IMM_TYPE_FLOW_CONTROL
    uint16_t (*remote_rx_window_inc)(struct ub_flow_control *fc, uint16_t new_win, bool is_return_rollback);
    // alloc tx window, may return [0, required_win]
    uint16_t (*remote_rx_window_dec)(struct ub_flow_control *fc, uint16_t required_win, bool is_return);
    // load current tx window
    uint16_t (*remote_rx_window_load)(struct ub_flow_control *fc);
    uint64_t (*local_rx_allocated_inc)(struct ub_flow_control *fc, uint16_t new_win);
    uint16_t (*local_rx_allocated_dec)(struct ub_flow_control *fc, uint16_t required_win);
    uint64_t (*local_rx_allocated_load)(struct ub_flow_control *fc);
    void (*stats_query)(struct ub_flow_control *fc, struct ub_queue *queue, umq_flow_control_stats_t *out);
    void (*packet_stats)(struct ub_flow_control *fc, uint32_t cnt, ub_packet_stats_type_t type);
} ub_flow_control_window_ops_t;

typedef enum ub_queue_fc_stat_u16 {
    FC_COUNTER_MAX_U16
} ub_queue_fc_stat_u16_t;

typedef enum ub_queue_fc_stat_u64 {
    ALLOCATED_SUCCESS, // credits successfully allocated to the peer
    ALLOCATED_TOTAL, // the total num  of credits allocated to the peer
    FC_COUNTER_MAX_U64
} ub_queue_fc_stat_u64_t;

typedef enum ub_queue_fc_msg_type {
    UB_QUEUE_FC_MSG_TYPE_REQ = 0,
    UB_QUEUE_FC_MSG_TYPE_RSP = 1,
    UB_QUEUE_FC_MSG_TYPE_MAX = 2
} ub_queue_fc_msg_type_t;

typedef struct ub_pending_credit_req {
    urpc_list_t req_node;
    struct ub_queue *queue;
    uint16_t requested;
    uint8_t seq;
} ub_pending_credit_req_t;

// Retry list for FC messages whose REP/ACK send failed. Three urpc lists: free pool + retry_list
// (immediate-notify) + no_jetty_list (jetty-pool-callback-notify). Main=32K, standalone=2 nodes.
#define UMQ_UB_FC_MSG_RETRY_LIST_SIZE_MAIN        32768
#define UMQ_UB_FC_MSG_RETRY_LIST_SIZE_STANDALONE  2

// Max retry time (us) before dropping the imm and returning a fake FC_ERR buf.
#define UMQ_UB_FC_MSG_RETRY_TIMEOUT_US       100000

typedef enum {
    UMQ_UB_RETRY_TYPE_NO_JETTY = 0,   // get_jetty_node failed — wait for jetty-pool callback
    UMQ_UB_RETRY_TYPE_EAGAIN,         // post_send EAGAIN — wait for jetty-pool callback
    UMQ_UB_RETRY_TYPE_OTHER,          // other send failure — wake immediately
} umq_ub_retry_type_t;

typedef struct umq_ub_fc_msg_retry_entry {
    urpc_list_t node;                    // linkage in free/retry/no-jetty list
    umq_ub_imm_t imm;                    // received REQ/RETURN_REQ imm
    umq_ub_retry_type_t retry_type;
    uint64_t enqueue_us;                 // first-enqueue timestamp (preserved across retries)
} umq_ub_fc_msg_retry_entry_t;

typedef struct umq_ub_fc_msg_retry_list {
    umq_ub_fc_msg_retry_entry_t *nodes; // pre-allocated node pool
    urpc_list_t free_list;               // idle nodes
    urpc_list_t retry_list;              // OTHER-retry_type entries (immediate-notify)
    urpc_list_t no_jetty_list;           // NO_JETTY/EAGAIN entries (jetty-pool-callback-notify)
    uint32_t node_cnt;                   // total nodes in pool
    int fc_msg_retry_fd;                // eventfd; created by main/standalone, shared via pointer
    umq_ub_jetty_avail_cb_node_t *avail_cb_node;  // jetty-pool availability callback
    bool inited;
} umq_ub_fc_msg_retry_list_t;

typedef struct ub_queue_idle_check {
    urpc_list_t node;
    struct ub_queue *umq;
    volatile uint64_t last_send;
    volatile uint64_t target_slot_id;
    volatile bool need_return_credit;
    int event_fd;
    util_external_mutex_lock *lock;
} ub_queue_idle_check_t;

typedef struct ub_flow_control {
    ub_flow_control_window_ops_t ops;
    volatile uint64_t total_local_rx_posted;
    volatile uint64_t total_local_rx_notified;
    volatile uint64_t total_local_rx_posted_error;
    volatile uint64_t total_remote_rx_received;
    volatile uint64_t total_remote_rx_consumed;
    volatile uint64_t total_remote_rx_received_error;
    volatile uint64_t total_flow_controlled_wr;
    volatile uint64_t packet_stats[UB_PACKET_STATS_TYPE_MAX];
    volatile uint64_t stats_u64[FC_COUNTER_MAX_U64];
    volatile uint16_t local_rx_posted;
    volatile uint16_t remote_rx_window;
    volatile uint16_t stats_u16[FC_COUNTER_MAX_U16];
    uint16_t credits_per_request;
    uint16_t max_credits_request;
    uint16_t initial_credit;
    uint16_t credit_request_threshold;
    uint16_t return_ratio;
    uint16_t peer_ratio;
    uint16_t min_reserved_credit;
    float credit_multiple;
    uint16_t local_tx_depth;
    uint16_t local_rx_depth;
    uint16_t remote_tx_depth;
    uint16_t remote_rx_depth;
    uint32_t timeout_us;
    uint32_t fc_req_timeout_us; // flow control credit req rsp timeout (us), 0 = never timeout
    ub_pending_credit_req_t pending_req;
    bool local_set;
    bool remote_get;
    bool enabled;
    bool is_credit_applying;
    bool tx_fc_interrupt;
    bool rx_fc_interrupt;
    uint64_t credit_req_send_time; // timestamp(us, CLOCK_MONOTONIC) when a credit req was sent; used to break
                                   // the link if the rsp does not return within the timeout
    uint64_t fc_eagain_start_us; // timestamp(us) of the first continuous EAGAIN on credit req send;
    uint64_t imm[UB_QUEUE_FC_MSG_TYPE_MAX];
    umq_ub_fc_msg_retry_list_t *fc_msg_retry_list;
    ub_queue_idle_check_t *checker;
    uint8_t local_req_seq;
    uint8_t remote_expect_seq;
} ub_flow_control_t;

typedef struct imported_tseg_node {
    struct urpc_hmap_node node;
    urma_target_seg_t *tseg;
    uint32_t mempool_id;
    uint32_t version; /* the version carried when this mempool was imported; the
                         receiver compares it against the freshly arrived version
                         to decide reuse / unimport+reimport (design §3.5) */
} imported_tseg_node_t;

typedef struct import_remote_record_node {
    struct urpc_hmap_node node;
    uint32_t mempool_id;
    bool imported;
} import_remote_record_node_t;

typedef struct import_tseg_table {
    struct urpc_hmap tseg_hmap;
    util_external_rwlock *tseg_hmap_lock;
} import_tseg_table_t;

typedef struct remote_eid_hmap_node {
    struct urpc_hmap_node node;
    urma_eid_t eid;
    uint32_t pid;
    uint32_t ref_cnt;
    import_tseg_table_t tseg; // save the current ub ctx imported tseg
    urpc_bitmap_t tseg_imported; // record whether the peer has imported the local memory
    char remote_namespace[0]; // namespace string, allocated with namespace_len (see umq_ub_eid_node_create)
} remote_eid_hmap_node_t;

typedef struct remote_imported_tseg_info {
    struct urpc_hmap remote_eid_table;
    util_external_mutex_lock *remote_eid_table_lock;
} remote_imported_tseg_info_t;

typedef struct umq_ub_ctx {
    uint8_t io_lock_free : 1;
    uint8_t rq_lock_free : 1;
    uint8_t rsvd : 6;
    volatile uint32_t ref_cnt;
    uint32_t feature;
    umq_flow_control_cfg_t flow_control;
    urma_context_t *urma_ctx;
    urma_token_id_t *token_id;
    urma_device_attr_t dev_attr;
    umq_dev_assign_t dev_info;
    pthread_spinlock_t tseg_list_lock;
    urma_target_seg_t *tseg_list[UMQ_MAX_TSEG_NUM];
    /* Per-mempool version, bumped each time the local mempool is (re)registered
     * so the peer can detect a recycled/reallocated mempool and re-import
     * (design §3.5). Read/written under tseg_list_lock (together with the
     * tseg_list[mempool_id] publish in umq_ub_register_seg / read in
     * umq_ub_mempool_info_get_impl). */
    uint32_t mempool_version[UMQ_MAX_TSEG_NUM];
    remote_imported_tseg_info_t *remote_imported_info;
    urma_target_jetty_t *tjetty;
    umq_trans_info_t trans_info;
    volatile uint64_t *umq_ctx_table;
    volatile uint32_t *umq_ctx_ref_cnt_table;
    volatile uint64_t *rx_consumed_jetty_table;
    volatile bool is_bonding_port_configured;
} umq_ub_ctx_t;

typedef struct rx_buf_ctx {
    urpc_list_t node;
    umq_buf_t *buffer;
} rx_buf_ctx_t;

typedef struct rx_buf_ctx_list {
    void *addr; // The starting address of the memory allocated to rx buf ctx list
    urpc_list_t idle_rx_buf_ctx_list;
    urpc_list_t used_rx_buf_ctx_list;
} rx_buf_ctx_list_t;

typedef enum umq_ub_bind_version {
    UMQ_UB_BIND_VERSION_0 = 0,
    UMQ_UB_BIND_VERSION_MAX,
} umq_ub_bind_version_t;

#define UMQ_UB_BIND_VERSION (0)

typedef enum umq_ub_bind_info_type {
    UMQ_UB_BIND_INFO_TYPE_VERSION = 0x10000,
    UMQ_UB_BIND_INFO_TYPE_DEV,
    UMQ_UB_BIND_INFO_TYPE_QUEUE,
    UMQ_UB_BIND_INFO_TYPE_FC,
    UMQ_UB_BIND_INFO_TYPE_MAX,
} umq_ub_bind_info_type_t;

typedef struct umq_ub_bind_version_info {
    uint32_t version;
} umq_ub_bind_version_info_t;

/*
 * Device info serialized in bind info. The segment context is produced by
 * urma_get_seg_ctx (an urma_seg_t, optionally carrying a has_user_info
 * extension tail on bonding devices), so the seg blob is variable length:
 * seg_size bytes follow the namespace. mempool_token_value carries
 * tseg->user_ctx for the peer's urma_import_seg.
 *
 * Layout: [fixed header][bind_namespace: namespace_len bytes (8-byte aligned)]
 *         [seg blob: seg_size bytes (8-byte aligned)]
 * The 8-byte alignment of namespace_len ensures the seg blob (which contains
 * urma_seg_t with uint64_t fields) is naturally aligned.
 */
typedef struct umq_ub_bind_dev_info {
    umq_trans_mode_t umq_trans_mode;
    umq_buf_mode_t buf_pool_mode;
    uint32_t feature;
    uint32_t pid;
    uint32_t namespace_len;       /* 8-byte aligned; bounds the namespace string */
    uint32_t seg_size;            /* urma_get_seg_ctx size output, in bytes (>= sizeof(urma_seg_t)) */
    uint32_t mempool_token_value; /* = tseg->user_ctx; carried for urma_import_seg */
    uint32_t reserved;            /* padding so bind_namespace starts at offset 32 (8-byte aligned) */
    char bind_namespace[0];       /* namespace_len bytes, then seg_size bytes of seg blob */
} umq_ub_bind_dev_info_t;

_Static_assert(sizeof(umq_ub_bind_dev_info_t) == 32, "umq_ub_bind_dev_info_t must be 32B");
_Static_assert(offsetof(umq_ub_bind_dev_info_t, bind_namespace) == 32,
    "bind_namespace must start at offset 32 for 8-byte alignment");

/* Total TLV value length = fixed header + namespace_len + seg_size. */
#define UB_BIND_DEV_INFO_TOTAL_LEN(di) \
    (sizeof(umq_ub_bind_dev_info_t) + (di)->namespace_len + (di)->seg_size)

/* Pointer to the variable-length seg blob (urma_seg_t + optional extension tail),
 * located immediately after bind_namespace. 8-byte aligned when namespace_len
 * is 8-byte aligned (guaranteed by umq_ub_dev_info_serialize). */
static inline urma_seg_t *umq_ub_bind_dev_info_seg(const umq_ub_bind_dev_info_t *di)
{
    return (urma_seg_t *)((const char *)di->bind_namespace + di->namespace_len);
}

typedef struct umq_ub_bind_queue_info {
    urma_token_t token;
    uint32_t umq_id;
    uint32_t is_binded : 1;
    uint32_t rsvd : 31;
    uint32_t rx_depth;
    uint32_t tx_depth;
    uint32_t rx_buf_size;
    umq_state_t state;
    uint32_t rjetty_size;
    urma_rjetty_t rjetty[0];
} umq_ub_bind_queue_info_t;

typedef struct umq_ub_bind_fc_info {
    urma_token_t token;
    uint32_t initial_credit : 16;
    uint32_t rsvd : 16;
    uint32_t rjetty_size;
    urma_rjetty_t rjetty[0];
} umq_ub_bind_fc_info_t;

typedef struct umq_ub_bind_info {
    umq_ub_bind_version_info_t *version_info;
    umq_ub_bind_dev_info_t *dev_info;
    umq_ub_bind_queue_info_t *queue_info;
    umq_ub_bind_fc_info_t *fc_info;
} umq_ub_bind_info_t;

typedef struct ub_bind_ctx {
    urma_target_jetty_t *tjetty[UB_QUEUE_JETTY_NUM];
    import_tseg_table_t *tseg_table;
    urpc_bitmap_t tseg_imported;
    uint32_t remote_pid;
    char remote_namespace[0]; // namespace string, allocated with namespace_len (see umq_ub_bind_inner_impl)
} ub_bind_ctx_t;

struct ub_credit_pool;
typedef struct ub_credit_pool_ops {
    // update shared jfr rx_posted after post rx buffer
    uint16_t (*available_credit_inc)(struct ub_credit_pool *shared_credit, uint16_t count);
    // distribute x in batch
    uint16_t (*available_credit_dec)(struct ub_credit_pool *shared_credit, uint16_t count);
    // return unused credit
    uint16_t (*available_credit_return)(struct ub_credit_pool *shared_credit, uint16_t count);
    uint16_t (*allocated_credit_dec)(struct ub_credit_pool *shared_credit, uint16_t count);
    void (*stats_query)(struct ub_credit_pool *fc, umq_credit_pool_stats_t *out);
} ub_credit_pool_ops_t;

typedef enum ub_credit_stat_u64 {
    CREDIT_POOL_IDLE_TOTAL = 0,     // the total number of idle credit in the statistics pool
    CREDIT_POOL_ALLOCATED_TOTAL,    // the total number of credit allocated from the credit pool
    CREDIT_POOL_ERR_TOTAL,          // invalid total credit count (which will cause pool_idle statistics failure)
    CREDIT_POOL_ALLOCATED_UNLIMITED,
    CREDIT_COUNTER_MAX_U64
} ub_credit_stat_u64_t;

typedef enum ub_credit_stat_u16 {
    CREDIT_POOL_IDLE = 0,           // the number of credits available in the current credit pool
    CREDIT_POOL_ALLOCATED,          // the number of credit currently be allocated form the credit pool
    CREDIT_COUNTER_MAX_U16
} ub_credit_stat_u16_t;

typedef struct ub_credit_pending_queue {
    urpc_list_t pending_list;
    uint32_t pending_count;
    uint32_t max_pending;
    uint16_t pending_credit_threshold;
    util_external_mutex_lock *lock;
} ub_credit_pending_queue_t;

typedef struct ub_credit_pool {
    ub_credit_pool_ops_t ops;
    volatile uint64_t stats_u64[CREDIT_COUNTER_MAX_U64];
    volatile uint16_t stats_u16[CREDIT_COUNTER_MAX_U16];
    uint16_t capacity;
    ub_credit_pending_queue_t pending_queue;
    bool is_limited;
} ub_credit_pool_t;

typedef struct jfr_ctx {
    urma_jfr_t *jfr;
    urma_jfc_t *jfr_jfc;
    urma_jfce_t *jfr_jfce; // io and flow control jetty share same jfce
    volatile uint32_t ref_cnt;
    rx_buf_ctx_list_t rx_buf_ctx_list;
    ub_credit_pool_t credit;
} jfr_ctx_t;

typedef struct wait_ack_import {
    util_external_rwlock *lock;
    uint16_t *wait_ack_pool_id;
    uint16_t wait_ack_idx;
} wait_ack_import_t;

typedef enum jetty_pool_node_state {
    JETTY_POOL_NODE_IDLE,             // node is in free_q/active_q or thread-local cache
    JETTY_POOL_NODE_IN_USE,           // node is borrowed by a Logic UMQ
    JETTY_POOL_NODE_ERR,              // node has error, should not be allocated
} jetty_pool_node_state_t;

// umq_ref encoding: u32_hi = umq_id (owner), u32_lo = ref_cnt (concurrent users).
// 0 means "unowned, 0 refs" — freeable.
#define UMQ_JETTY_NODE_REF_CNT_MASK 0xFFFFFFFFULL
#define UMQ_JETTY_NODE_REF_CNT_INC  1ULL
#define UMQ_JETTY_NODE_UMQ_ID_SHIFT 32

#define UMQ_CTX_UNINIT_WAIT_SLICE_US 1000
#define UMQ_CTX_UNINIT_WAIT_MAX_RETRY 10

typedef struct jetty_pool_node {
    urpc_list_t node;                   // For list linkage (cache / free_q / active_q / err_q)
    urma_jetty_t *jetty[UB_QUEUE_JETTY_NUM];
    urma_jfc_t *jfs_jfc[UB_QUEUE_JETTY_NUM];
    urma_jfce_t *jfs_jfce;
    volatile uint64_t umq_ref;          // owner umq_id (hi 32) + ref_cnt (lo 32), single atomic access
    volatile uint32_t tx_outstanding;
    volatile uint32_t state;            // Track node state (atomic CAS operations)
    uint32_t borrow_limit;              // Max WRs per borrow (0 = unlimited)
    bool in_global_pool;                // Whether node is in a global pool list (free_q/active_q/err_q)
    bool is_jetty_err;
    bool is_jetty_recovering;         // bond ACK_TIMEOUT: urma async rebuild in flight (parked in recover_q)
    // Invariant: true only while this node is parked in relay_q (terminal err). Set by
    // recycle_node_to_relay_q(); cleared by every path that leaves relay_q (currently only
    // recycle_node_to_free_q()) and by umq_ub_jetty_pool_put_free_node(); calloc/memset nodes
    // start false. Used to make duplicate modify idempotent and to select the correct counter
    // in umq_ub_jetty_node_remove(). Must not be read/written outside the pool lock.
    bool in_relay_q;
    uint16_t node_list_pos;             // index of this node's slot id in jetty_node_list->valid_idx[]
                                        // (valid only while the slot is occupied; 0-initialized on alloc)
    bool tx_flush_done;                 // polled URMA_CR_WR_FLUSH_ERR_DONE on this jetty; flush_sqe pending
} jetty_pool_node_t;

typedef struct ub_queue_cfg {
    bondp_port_id_t *used_port;
    umq_ub_ctx_t *dev_ctx;   // device ctx; Logic UMQ borrows share_rq's cfg (same dev_ctx, validated)
    urma_jfce_t *jfs_jfce;  // io and flow control jetty share same jfce
    jfr_ctx_t *jfr_ctx[UB_QUEUE_JETTY_NUM];
    umq_ub_jetty_node_list_t *jetty_node_list;  // main+share queue owns it; Logic UMQ borrows via share_rq's cfg
    umq_buf_t *addr_list;                       // msg_id->buf map; lazily alloc; Logic UMQ borrows via share_rq's cfg
    wait_ack_import_t wait_ack_import;          // lazily init; Logic UMQ does not use it
    urma_order_type_t order_type;
    urma_transport_mode_t tp_mode;
    urma_tp_type_t tp_type;
    umq_queue_mode_t mode;      // mode of queue, QUEUE_MODE_POLLING for default

    uint32_t rx_buf_size;
    uint32_t tx_buf_size;
    uint32_t rx_depth;
    uint32_t tx_depth;
    uint32_t fc_rx_depth;
    uint32_t require_rx_count;
    uint32_t prefill_rqe_cnt;
    bool prefill_done;          // until prefill_rqe_cnt = rqe_post_factor * rx_depth, prefill is done
    uint8_t priority;           // priority of the queue
    uint8_t max_rx_sge;         // max sge number of receive array
    uint8_t max_tx_sge;         // max sge number of send array
    uint8_t err_timeout;        // jetty timeout before report error
    uint8_t rnr_retry;          // number of times that jfs will resend packets before report error, when remote (RNR)
    uint8_t min_rnr_timer;      // minimum RNR NACK timer
    uint8_t rqe_post_factor;    // 1 by default, and multiple times when use port_ids
    uint8_t used_port_num;
} ub_queue_cfg_t;

typedef struct ub_queue {
    /* `mode` MUST be the first member (offset 0) so an external uint64_t handle
     * (a ub_queue_t pointer) can be cast to umq_t* to read mode, matching the
     * umq_t layout defined in umq_inner.h. `state` follows at offset 4 to fill
     * the 4B alignment pad before qctx_node (8B-aligned), avoiding memory waste;
     * moved up from its previous position with no net increase of sizeof(ub_queue_t). */
    umq_trans_mode_t mode;
    umq_state_t state;
    urpc_list_t qctx_node;
    // queue param
    urma_jetty_t *jetty[UB_QUEUE_JETTY_NUM];
    urma_jfc_t *jfs_jfc[UB_QUEUE_JETTY_NUM];
    ub_bind_ctx_t *bind_ctx;
    ub_flow_control_t *flow_control;

    volatile uint64_t jetty_node;       // jetty_pool_node_t *, atomically accessed
    pthread_spinlock_t get_jetty_node_lock;

    uint64_t share_rq_umqh;
    uint64_t umq_ctx;
    uint32_t ref_cnt;
    uint32_t tx_outstanding;

    uint32_t create_flag;
    uint32_t umq_id;
    uint32_t remote_umq_id;
    uint32_t remote_rx_buf_size;

    bool tx_flush_done;               // tx recv flush err done
    bool rx_flush_done;               // rx buf ctx all report

    // config param, logic umq get cfg from share_rq_umqh
    ub_queue_cfg_t cfg[0];
} ub_queue_t;

/* Lock the overlay cast contract: ub_queue_t::mode MUST sit at offset 0 so an
 * external uint64_t handle (a ub_queue_t pointer) can be cast to umq_t* to read
 * mode before dispatching into umq_ub. See umq_inner.h for the umq_t layout. */
_Static_assert(offsetof(ub_queue_t, mode) == 0, "ub_queue_t.mode must be at offset 0 for umq_t overlay cast");

typedef struct user_ctx {
    umq_buf_t *dst_buf;
    uint32_t wr_cnt;
    uint32_t wr_total;
    uint32_t msg_id;
} user_ctx_t;

typedef struct ub_queue_ctx_list {
    urpc_list_t queue_list;
    util_external_rwlock *lock;
} ub_queue_ctx_list_t;

typedef struct umq_ub_raw_dev {
    urma_device_t *urma_dev;
    umq_eid_t eid;
    uint32_t eid_index;
} umq_ub_raw_dev_t;

typedef struct umq_create_jetty_config {
    ub_queue_jetty_index_t jetty_idx;
    const char *port_str;
    urma_jfc_t *jfs_jfc;
    bondp_port_id_t *used_port;
    uint8_t used_port_num;
} umq_create_jetty_config_t;

typedef enum umq_ub_ack_import_type {
    UMQ_UB_ACK_IMPORT_TYPE_NO_ACK,
    UMQ_UB_ACK_IMPORT_TYPE_ACK_IMM,
    UMQ_UB_ACK_IMPORT_TYPE_ACK_DELAY,
} umq_ub_ack_import_type_t;

int rx_buf_ctx_list_init(rx_buf_ctx_list_t *rx_buf_ctx_list, uint32_t ctx_num);
void rx_buf_ctx_list_uninit(rx_buf_ctx_list_t *rx_buf_ctx_list);
umq_buf_t *umq_get_buf_by_user_ctx(ub_queue_t *queue, uint64_t user_ctx, ub_queue_jetty_index_t jetty_index);

// for control plane on umq ub api
int umq_ub_post_rx_inner_impl(ub_queue_t *queue, umq_buf_t *qbuf, umq_buf_t **bad_qbuf, umq_io_option_t *option);
int umq_ub_data_plan_import_mem(uint64_t umqh_tp, umq_buf_t *rx_buf, uint32_t ref_seg_num,
    umq_ub_ack_import_type_t ack_type);
rx_buf_ctx_t *queue_rx_buf_ctx_flush(rx_buf_ctx_list_t *rx_buf_ctx_list);

/*
 * Serialize a local target segment into a peer-bound mempool info entry:
 * ub_import_mempool_info_t (urma_get_seg_ctx urma_seg_t blob; the peer forwards
 * &entry->seg verbatim to urma_import_seg) or, when use_user_tseg,
 * ub_noimport_mempool_info_t (urma_fill_user_tseg urma_user_tseg_t blob; the
 * peer feeds it straight into urma_post_jetty_send_wr). Fills the fixed header
 * (seg_size, mempool_id, mempool_token_value, version, token_id) and the
 * seg_size-byte blob after it. The full variable-length blob (including any
 * extension tail) is always carried; callers must size their wire buffer to
 * hold the worst-case seg_size (ubsocket sizes its stack buffer to
 * UMQ_IMPORT_MEMPOOL_INFO_MAX_SIZE / UMQ_NOIMPORT_MEMPOOL_INFO_MAX_SIZE, which
 * reserve UMQ_IMPORT_MEMPOOL_INFO_EXTERN / UMQ_NOIMPORT_MEMPOOL_INFO_EXTERN
 * bytes for this).
 *
 * @param tseg         local target segment to export (must outlive the call)
 * @param mempool_id   umq mempool id carried in the header
 * @param token_value  tseg->user_ctx, carried as the urma_token_t value
 * @param version      mempool version carried in the header
 * @param out          destination entry (ub_mempool_info_t: import_info flavor
 *                    when use_user_tseg=false, noimport_info flavor otherwise);
 *                    the full entry (header + seg blob) must fit within out_cap
 *                    bytes starting at @out
 * @param out_cap     total bytes available at @out (covers header + seg blob;
 *                    must be >= UB_IMPORT_MEMPOOL_INFO_HDR_SIZE + seg_size)
 * @return total bytes written (UB_IMPORT_MEMPOOL_INFO_HDR_SIZE + seg_size),
 *         or 0 on failure (urma_get_seg_ctx / urma_fill_user_tseg failed or
 *         out_cap too small)
 */
uint32_t umq_ub_fill_seg_ctx(urma_target_seg_t *tseg, uint32_t mempool_id, uint32_t token_value,
                             uint32_t version, ub_mempool_info_t *out, uint32_t out_cap,
                             bool use_user_tseg);

int umq_ub_post_rx(uint64_t umqh, umq_buf_t *qbuf, umq_buf_t **bad_qbuf, umq_io_option_t *option);
int umq_ub_post_tx(uint64_t umqh, umq_buf_t *qbuf, umq_buf_t **bad_qbuf, umq_io_option_t *option);
int umq_ub_poll_rx(uint64_t umqh, umq_buf_t **buf, uint32_t buf_count, umq_io_option_t *option);
int umq_ub_poll_tx(uint64_t umqh, umq_buf_t **buf, uint32_t buf_count, umq_io_option_t *option);

// token
uint32_t token_policy_get(bool enable);
int umq_ub_token_generate(bool enable_token, uint32_t *token);
int umq_ub_bind_info_check(ub_queue_t *queue, umq_ub_bind_info_t *info);
int umq_ub_remote_tseg_info_release(remote_imported_tseg_info_t *remote_imported_info, ub_bind_ctx_t *ctx);
int umq_ub_bind_inner_impl(ub_queue_t *queue, umq_ub_bind_info_t *info);
uint32_t umq_ub_bind_info_serialize(ub_queue_t *queue, uint8_t *bind_info, uint32_t bind_info_size);
int umq_ub_bind_info_deserialize(uint8_t *bind_info_buf, uint32_t bind_info_size, umq_ub_bind_info_t *bind_info);
int umq_modify_ubq_to_err(ub_queue_t *queue, umq_io_direction_t direction, ub_queue_jetty_index_t jetty_idx);
remote_imported_tseg_info_t *umq_ub_ctx_imported_info_create(void);
void umq_ub_ctx_imported_info_destroy(umq_ub_ctx_t *ub_ctx);
urma_jetty_t *umq_create_jetty(ub_queue_t *queue, umq_ub_ctx_t *dev_ctx, umq_create_jetty_config_t *config);
int check_and_set_param(umq_ub_ctx_t *dev_ctx, umq_create_option_t *option, ub_queue_t *queue);
bool umq_ub_config_bonding_port(umq_ub_ctx_t *dev_ctx, ub_queue_cfg_t *qcfg);
int umq_ub_register_seg(umq_ub_ctx_t *ctx, uint16_t mempool_id, void *addr, uint64_t size);
void umq_ub_unregister_seg(umq_ub_ctx_t *ctx_list, uint32_t ctx_cnt, uint16_t mempool_id);
int share_rq_param_reset(ub_queue_t *queue, ub_queue_t *share_rq);
int umq_ub_jfr_ctx_put(ub_queue_t *queue, ub_queue_jetty_index_t jetty_idx);
int umq_ub_jfr_ctx_get(ub_queue_t *queue, umq_ub_ctx_t *dev_ctx, umq_create_option_t *option,
                       ub_queue_t *share_queue, ub_queue_jetty_index_t jetty_idx);
jfr_ctx_t *umq_ub_jfr_ctx_create(ub_queue_t *queue, umq_ub_ctx_t *dev_ctx, ub_queue_jetty_index_t jetty_idx);
int umq_ub_jfr_ctx_destroy(ub_queue_t *queue, ub_queue_jetty_index_t jetty_idx);
void umq_ub_fc_msg_retry_notify(umq_ub_fc_msg_retry_list_t *retry_list);
int umq_ub_fc_msg_retry_drain(ub_queue_t *queue, umq_buf_t **buf, uint32_t buf_count);
int umq_status_convert(urma_status_t urma_status);
umq_tp_mode_t umq_tp_mode_convert(urma_transport_mode_t tp_mode);
umq_tp_type_t umq_tp_type_convert(urma_tp_type_t tp_type);

// hanele async event
void handle_async_event_jfc_err(urma_async_event_t *urma_event, umq_async_event_t *umq_event);
void handle_async_event_jfr_err(urma_async_event_t *urma_event, umq_async_event_t *umq_event);
void handle_async_event_jfr_limit(urma_async_event_t *urma_event, umq_async_event_t *umq_event);
void handle_async_event_jetty_err(urma_async_event_t *urma_event, umq_async_event_t *umq_event);
void handle_async_event_jetty_limit(urma_async_event_t *urma_event, umq_async_event_t *umq_event);

// queue ctx list
int umq_ub_queue_ctx_list_init(void);
void umq_ub_queue_ctx_list_uninit(void);
void umq_ub_queue_ctx_list_push(urpc_list_t *qctx_node);
void umq_ub_queue_ctx_list_remove(urpc_list_t *qctx_node);

// msg id
int umq_ub_id_allocator_init(void);
void umq_ub_id_allocator_uninit(void);
util_id_allocator_t *umq_ub_id_allocator_get(void);

umq_buf_t *umq_ub_read_ctx_create(ub_queue_t *queue, umq_imm_head_t *umq_imm_head, uint16_t buf_num, uint16_t msg_id);

int umq_ub_plus_fill_wr_impl(umq_buf_t *qbuf, ub_queue_t *queue, urma_jfs_wr_t *urma_wr_ptr,
                             urma_sge_t *sges, uint32_t remain_tx);
int umq_ub_dequeue_plus_with_poll_tx(ub_queue_t *queue, urma_cr_t *cr, umq_buf_t **buf, int return_rx_cnt);
uint32_t umq_ub_ref_sge_cnt(umq_buf_t *buffer);

typedef struct mempool_info_ctx {
    ub_mempool_info_t *mempool_info; /* cursor for next entry (variable-length, either flavor) */
    uint32_t mempool_info_cap;       /* remaining bytes from the cursor */
    umq_imm_head_t *umq_imm_head;
    bool mempool_info_record[UMQ_MAX_TSEG_NUM];
} mempool_info_ctx_t;

/*
 * Fill ref_sge for one buffer; if this mempool is being imported for the first
 * time on the peer, also append a mempool info entry (ub_import_mempool_info_t
 * or ub_noimport_mempool_info_t per the queue's user_tseg feature, via
 * umq_ub_fill_seg_ctx) at ctx->mempool_info; the caller advances that cursor
 * by *written bytes.
 * Returns UMQ_SUCCESS with *written set to the bytes appended to the
 * mempool-info area (0 when the mempool was already recorded in this message),
 * or UMQ_FAIL without touching ref_sge on error.
 */
int fill_big_data_ref_sge(ub_queue_t *queue, ub_ref_sge_t *ref_sge, umq_buf_t *buffer,
                          mempool_info_ctx_t *ctx, uint32_t *written);
void umq_ub_fill_rx_buffer(ub_queue_t *queue, int rx_cnt);
int umq_ub_dequeue_with_poll_rx(ub_queue_t *queue, urma_cr_t *cr, umq_buf_t **buf);
int umq_ub_dequeue_plus_with_poll_rx(uint64_t umqh_tp, urma_cr_t *cr, umq_buf_t **buf);
void process_bad_qbuf(umq_buf_t *bad_qbuf, umq_buf_t *qbuf, ub_queue_t *queue);
void umq_ub_enqueue_with_poll_tx(ub_queue_t *queue, umq_buf_t **buf);
void umq_ub_enqueue_plus_with_poll_tx(ub_queue_t *queue, umq_buf_t **buf);
void umq_flush_rx(ub_queue_t *queue, uint32_t max_retry_times);
void umq_flush_tx(ub_queue_t *queue, uint32_t max_retry_times);
void ub_fill_umq_imm_head(umq_imm_head_t *umq_imm_head, umq_buf_t *buffer);
int umq_ub_send_imm(ub_queue_t *queue, uint64_t imm_value, urma_sge_t *sge, uint64_t user_ctx);
int umq_ub_write_imm(uint64_t umqh_tp, uint64_t target_addr, uint32_t len, uint64_t imm_value);
int umq_ub_read(uint64_t umqh_tp, umq_buf_t *rx_buf, umq_ub_imm_t imm);
int umq_ub_fill_wr_impl(umq_buf_t *qbuf, ub_queue_t *queue, urma_jfs_wr_t *urma_wr_ptr,
                        urma_sge_t *sges, uint32_t remain_tx);

int umq_ub_fill_fc_rx_buf(ub_queue_t *queue);
int umq_ub_fill_fc_rx_buf_batch(ub_queue_t *queue, uint8_t rqe_post_factor);
int umq_ub_poll_fc_tx(ub_queue_t *queue, umq_buf_t **buf, uint32_t buf_count, uint32_t tp_handle_idx,
                      umq_io_option_t *option);

int umq_ub_wait_rx_interrupt(ub_queue_t *queue, int time_out, urma_jfc_t *jfc[]);
int umq_ub_wait_tx_interrupt(ub_queue_t *queue, int time_out, urma_jfc_t *jfc[]);
int umq_ub_wait_tp_handle_tx_interrupt(urma_jfce_t *jfs_jfce, int time_out, urma_jfc_t *jfc[], bool fc_enable);
int umq_flow_control_stats_get(uint64_t umqh_tp, umq_flow_control_stats_t *flow_control_stats);
uint32_t umq_ub_timer_timeout_get(void);
int umq_ub_queue_addr_list_alloc(ub_queue_t *queue);
void umq_ub_queue_addr_list_record(umq_buf_t *addr_list, uint16_t msg_id, umq_buf_t *buf);
umq_buf_t *umq_ub_queue_addr_list_remove(umq_buf_t *addr_list, uint16_t msg_id);
void umq_ub_ack_import_tseg(ub_queue_t *queue);

// dev info
int umq_ub_dev_str_get(umq_dev_assign_t *dev_info, char *dev_str, int dev_str_len);
int umq_ub_dev_info_init(void);
void umq_ub_dev_info_uninit(void);
int umq_ub_dev_num_get(void);
void umq_ub_dev_info_dump(umq_trans_mode_t umq_trans_mode, int num, umq_dev_info_t *out);
int umq_ub_dev_info_dump_by_name(char *dev_name, umq_trans_mode_t umq_trans_mode, umq_dev_info_t *out);
int umq_ub_dev_lookup_by_name(char *dev_name, uint32_t eid_index, umq_ub_raw_dev_t *out);
int umq_ub_dev_lookup_by_eid(umq_eid_t *eid, umq_ub_raw_dev_t *out);
int umq_ub_get_urma_dev(umq_dev_assign_t *dev_info, urma_device_t **urma_dev, umq_eid_t *eid, uint32_t *eid_index);
umq_ub_ctx_t *umq_ub_get_ub_ctx_by_dev_info(umq_ub_ctx_t *ub_ctx_list, uint32_t ub_ctx_cnt, umq_dev_assign_t *dev_info);
int umq_ub_create_urma_ctx(urma_device_t *urma_dev, uint32_t eid_index, umq_ub_ctx_t *ub_ctx);
int umq_ub_delete_urma_ctx(umq_ub_ctx_t *ub_ctx);

int umq_ub_get_jetty_node(ub_queue_t *queue, uint32_t wr_cnt);
void umq_ub_post_release_jetty_node(ub_queue_t *queue, uint32_t failed_cnt);

int umq_bondp_port_id_set(umq_used_ports_t *used_ports, bondp_port_id_t *used_port, uint8_t used_port_num);

urma_target_seg_t *umq_ub_tseg_lookup(import_tseg_table_t *tseg_table, uint32_t mempool_id);

/* Look up the imported-tseg node (carrying its import-time version) for a
 * mempool, under the table's read lock. Returns NULL if not imported. The
 * caller must not free the returned node; it is owned by the table. */
imported_tseg_node_t *umq_ub_tseg_node_lookup(import_tseg_table_t *tseg_table, uint32_t mempool_id);

/* Same as umq_ub_tseg_node_lookup but assumes the caller already holds
 * tseg_hmap_lock (read or write) — does not take the lock itself. Use when the
 * caller dereferences the returned node before dropping the lock, so a
 * concurrent umq_ub_tseg_remove cannot free it in between. */
imported_tseg_node_t *umq_ub_tseg_node_lookup_locked(import_tseg_table_t *tseg_table, uint32_t mempool_id);

/* Remove and unimport the node for a mempool (no-op if absent). Used by the
 * version-aware re-import path: the caller detected a stale version and must
 * unimport before re-importing the same mempool (design §3.5). */
void umq_ub_tseg_remove(import_tseg_table_t *tseg_table, uint32_t mempool_id);

static ALWAYS_INLINE bool umq_ub_enable_import_remote_mem(uint32_t feature)
{
    return (feature & UMQ_FEATURE_ENABLE_REMOTE_MEM_ACCESS) != 0;
}

static ALWAYS_INLINE bool umq_ub_enable_user_tseg(uint32_t feature)
{
    return (feature & UMQ_FEATURE_ENABLE_USER_TSEG) != 0;
}

// Logic UMQ: SHARE_TRANSPORT + SHARE_RQ, without MAIN_UMQ and SUB_UMQ flags
static ALWAYS_INLINE bool is_umq_ub_logic_queue(uint32_t create_flag)
{
    return (create_flag & UMQ_CREATE_FLAG_SHARE_TRANSPORT) != 0 &&
        (create_flag & UMQ_CREATE_FLAG_SHARE_RQ) != 0 &&
        (create_flag & UMQ_CREATE_FLAG_MAIN_UMQ) == 0 &&
        (create_flag & UMQ_CREATE_FLAG_SUB_UMQ) == 0;
}

static inline ub_queue_cfg_t *umq_ub_queue_cfg_get(ub_queue_t *queue)
{
    if (!is_umq_ub_logic_queue(queue->create_flag)) {
        return queue->cfg;
    }

    // share_rq_umqh has been validated
    ub_queue_t *share_rq = (ub_queue_t *)(uintptr_t)queue->share_rq_umqh;
    return share_rq->cfg;
}

// jetty_node_list is main-queue-only; Logic UMQ borrows share_rq's cfg (hence its list).
static inline umq_ub_jetty_node_list_t *umq_ub_queue_jetty_node_list_get(ub_queue_t *queue)
{
    return umq_ub_queue_cfg_get(queue)->jetty_node_list;
}

// addr_list is lazily alloc'd on first big-data send; Logic UMQ borrows share_rq's cfg (hence its list).
static inline umq_buf_t *umq_ub_queue_addr_list_get(ub_queue_t *queue)
{
    return umq_ub_queue_cfg_get(queue)->addr_list;
}

// wait_ack_import is lazily init'd on import-mem; Logic UMQ does not use it.
static inline wait_ack_import_t *umq_ub_queue_wait_ack_import_get(ub_queue_t *queue)
{
    return &umq_ub_queue_cfg_get(queue)->wait_ack_import;
}

// for exclusive acquisition of umq, it needs to be put back after use
static ALWAYS_INLINE ub_queue_t *umq_ub_get_real_queue_by_umq_id(ub_queue_t *queue, const uint32_t umq_id)
{
    if (umq_id >= UMQ_ID_ALLOC_SIZE) {
        return NULL;
    }

    umq_ub_ctx_t *dev_ctx = umq_ub_queue_cfg_get(queue)->dev_ctx;
    uint32_t old_ref_cnt = __atomic_load_n(&dev_ctx->umq_ctx_ref_cnt_table[umq_id], __ATOMIC_ACQUIRE);
    do {
        if (old_ref_cnt == 0) {
            return NULL;
        }
    } while (!__atomic_compare_exchange_n(&dev_ctx->umq_ctx_ref_cnt_table[umq_id], &old_ref_cnt, old_ref_cnt + 1,
        false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));

    return (ub_queue_t *)(uintptr_t)dev_ctx->umq_ctx_table[umq_id];
}

static ALWAYS_INLINE void umq_ub_put_real_queue(ub_queue_t *queue, uint32_t umq_id)
{
    if (umq_id >= UMQ_ID_ALLOC_SIZE) {
        return;
    }

    umq_ub_ctx_t *dev_ctx = umq_ub_queue_cfg_get(queue)->dev_ctx;
    (void)__atomic_fetch_sub(&dev_ctx->umq_ctx_ref_cnt_table[umq_id], 1, __ATOMIC_RELAXED);
}

static ALWAYS_INLINE bool is_umq_ub_main_queue(uint32_t create_flag)
{
    return (create_flag & UMQ_CREATE_FLAG_MAIN_UMQ) != 0;
}

static ALWAYS_INLINE bool is_umq_ub_sub_queue(uint32_t create_flag)
{
    return (create_flag & UMQ_CREATE_FLAG_SUB_UMQ) != 0;
}

static ALWAYS_INLINE bool is_umq_ub_share_transport(uint32_t create_flag)
{
    return (create_flag & UMQ_CREATE_FLAG_SHARE_TRANSPORT) != 0;
}

static ALWAYS_INLINE bool is_umq_ub_share_rq(uint32_t create_flag)
{
    return (create_flag & UMQ_CREATE_FLAG_SHARE_RQ) != 0;
}

static inline bool is_umq_ub_bonding_dev(const char *name)
{
    return strstr(name, "bonding") != NULL;
}

static inline uint64_t *umq_ub_queue_packet_stats_get(ub_queue_t *queue)
{
    if ((umq_ub_queue_cfg_get(queue)->dev_ctx->feature & UMQ_FEATURE_ENABLE_STATS) == 0) {
        return NULL;
    }

    uint32_t offset = is_umq_ub_logic_queue(queue->create_flag) ? 0 : sizeof(ub_queue_cfg_t);
    return (uint64_t *)((char *)queue->cfg + offset);
}

static ALWAYS_INLINE void umq_ub_io_packet_stats(ub_queue_t *queue, ub_packet_stats_type_t type, uint32_t cnt,
                                                 bool lock_free)
{
    uint64_t *packet_stats = umq_ub_queue_packet_stats_get(queue);
    if (packet_stats == NULL) {
        return;
    }

    if (lock_free) {
        packet_stats[type] += cnt;
    } else {
        (void)__atomic_add_fetch(&packet_stats[type], cnt, __ATOMIC_RELAXED);
    }
}

static ALWAYS_INLINE void umq_bondp_port_id_from_umq(const umq_port_id_t *src, bondp_port_id_t *dst)
{
    dst->bs.chip_id = src->bs.chip_id;
    dst->bs.die_id = src->bs.die_id;
    dst->bs.port_idx = src->bs.port_idx;
}

static ALWAYS_INLINE void umq_set_src_bondp_wr_hint(const umq_port_id_t *src, bondp_wr_hint_t *bond_hint)
{
    bond_hint->version = BONDP_WR_HINT_VERSION_V0;
    bond_hint->size = sizeof(bondp_wr_hint_t);
    bond_hint->mask = BONDP_WR_HINT_MASK_SRC_ALL;
    umq_bondp_port_id_from_umq(src, &bond_hint->local_id);
}

static ALWAYS_INLINE void umq_set_dst_bondp_wr_hint(const umq_port_id_t *dst, bondp_wr_hint_t *bond_hint)
{
    bond_hint->version = BONDP_WR_HINT_VERSION_V0;
    bond_hint->size = sizeof(bondp_wr_hint_t);
    bond_hint->mask = BONDP_WR_HINT_MASK_DST_ALL;
    umq_bondp_port_id_from_umq(dst, &bond_hint->remote_id);
}

#ifdef __cplusplus
}
#endif

#endif
