/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 * Description: UMQ UB
 * Create: 2025-12-22
 * Note:
 * History: 2025-12-22
 */

#include <sys/epoll.h>
#include "perf.h"
#include "urpc_tlv.h"
#include "umq_qbuf_pool.h"
#include "umq_huge_qbuf_pool.h"
#include "umq_ub_flow_control.h"
#include "qbuf_list.h"
#include "umq_ub_api.h"
#include "umq_ub_private.h"
#include "umq_symbol_private.h"

#define DEFAULT_RNR_RETRY 6      // Retry 6 times
#define DEFAULT_ERR_TIMEOUT 2
#define UB_IMPORT_HDR_U32_COUNT 5  // u32 count of ub_import_mempool_info_t fixed header (20B)

static void umq_tseg_node_destroy(imported_tseg_node_t *tseg_node);
#define DEFAULT_MIN_RNR_TIMER 19 // RNR single retransmission time: 2us*2^19 = 1.049s
#define UMQ_MAX_QBUF_NUM 1
#define UMQ_LEN_ALIGNMENT_4 4
#define UMQ_LEN_ALIGNMENT_8 8
/* Buckets for the per-peer imported-tseg hmap. Each peer typically imports
 * only 1-2 mempools, so 8 buckets keeps chains at length 1 while avoiding the
 * 4KB-per-connection cost a large bucket array would add at 48K+ peers. */
#define TSEG_MAP_NUM 8
#define UMQ_CTP_MAX_BUF_SIZE 4096
#define UMQ_INITIAL_CREDIT 0

static util_id_allocator_t g_umq_ub_id_allocator = {0};
static ub_queue_ctx_list_t g_umq_ub_queue_ctx_list;
static const char *g_umq_ub_tp_type_str[UMQ_TP_TYPE_MAX + 1] = {"rtp", "ctp", "utp", "unknown"};

static inline uint32_t umq_ub_bind_fature_allowlist_get(void)
{
    return UMQ_FEATURE_ENABLE_STATS | UMQ_FEATURE_ENABLE_PERF;
}

static inline bool umq_ub_bind_feature_check(uint32_t local_feature, uint32_t remote_feature)
{
    return ((local_feature ^ remote_feature) & (~umq_ub_bind_fature_allowlist_get())) == 0;
}

static inline uint32_t umq_ub_pjfr_depth(ub_queue_t *queue)
{
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    return qcfg->rqe_post_factor * qcfg->rx_depth;
}

umq_tp_mode_t umq_tp_mode_convert(urma_transport_mode_t tp_mode)
{
    switch (tp_mode) {
        case URMA_TM_RC:
            return UMQ_TM_RC;
        case URMA_TM_RM:
            return UMQ_TM_RM;
        case URMA_TM_UM:
            return UMQ_TM_UM;
        default:
            return UMQ_TM_RM;
    };
}

umq_tp_type_t umq_tp_type_convert(urma_tp_type_t tp_type)
{
    switch (tp_type) {
        case URMA_RTP:
            return UMQ_TP_TYPE_RTP;
        case URMA_CTP:
            return UMQ_TP_TYPE_CTP;
        case URMA_UTP:
            return UMQ_TP_TYPE_UTP;
        default:
            return UMQ_TP_TYPE_CTP;
    };
}

int umq_ub_bind_info_check(ub_queue_t *queue, umq_ub_bind_info_t *info)
{
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    if (info->version_info == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), version_info does not exist\n", queue->umq_id);
        return -UMQ_ERR_EINVAL;
    }

    umq_ub_bind_dev_info_t *dev_info = (umq_ub_bind_dev_info_t *)(uintptr_t)info->dev_info;
    if (dev_info == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), dev_info does not exist\n", queue->umq_id);
        return -UMQ_ERR_EINVAL;
    }

    umq_ub_bind_queue_info_t *queue_info = (umq_ub_bind_queue_info_t *)(uintptr_t)info->queue_info;
    if (queue_info == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), remote pid: %u, queue_info does not exist\n",
                     queue->umq_id, dev_info->pid);
        return -UMQ_ERR_EINVAL;
    }

    if (queue_info->rjetty_size < sizeof(urma_rjetty_t)) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), remote umq_id: %u, remote pid: %u, "
            "rjetty size %u is less than %zu\n", queue->umq_id, queue_info->umq_id, dev_info->pid,
            queue_info->rjetty_size, sizeof(urma_rjetty_t));
        return -UMQ_ERR_EINVAL;
    }

    if (queue->flow_control != NULL && info->fc_info == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), remote umq_id: %u, remote pid: %u, "
                     "fc_info does not exist\n", queue->umq_id, queue_info->umq_id, dev_info->pid);
        return -UMQ_ERR_EINVAL;
    }

    if (dev_info->umq_trans_mode != UMQ_TRANS_MODE_UB && dev_info->umq_trans_mode != UMQ_TRANS_MODE_UB_PLUS) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), remote umq_id: %u, remote pid: %u, "
            "trans mode %u is not UB\n", queue->umq_id, queue_info->umq_id, dev_info->pid, dev_info->umq_trans_mode);
        return -UMQ_ERR_EINVAL;
    }

    if (queue->state > QUEUE_STATE_READY || queue_info->state > QUEUE_STATE_READY) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), remote umq_id: %u, remote pid: %u, queue state is not ready or idle, "
            "local is %u, remote is %u\n", queue->umq_id, queue_info->umq_id, dev_info->pid,
            queue->state, queue_info->state);
        return -UMQ_ERR_EINVAL;
    }

    if (qcfg->dev_ctx->trans_info.trans_mode != dev_info->umq_trans_mode) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), remote umq_id: %u, remote pid: %u, trans mode mismatch, "
            "local is %u but remote %u\n", queue->umq_id, queue_info->umq_id, dev_info->pid,
            qcfg->dev_ctx->trans_info.trans_mode, dev_info->umq_trans_mode);
        return -UMQ_ERR_EINVAL;
    }

    if (qcfg->tp_mode != queue_info->rjetty->trans_mode) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), remote umq_id: %u, remote pid: %u, tp_mode mismatch, "
            "local is %u but remote %u\n", queue->umq_id, queue_info->umq_id, dev_info->pid,
            umq_tp_mode_convert(qcfg->tp_mode), umq_tp_mode_convert(queue_info->rjetty->trans_mode));
        return -UMQ_ERR_EINVAL;
    }

    if (qcfg->tp_type != queue_info->rjetty->tp_type) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), remote umq_id: %u, remote pid: %u, tp_type mismatch, "
            "local is %u but remote %u\n", queue->umq_id, queue_info->umq_id, dev_info->pid,
            umq_tp_type_convert(qcfg->tp_type), umq_tp_type_convert(queue_info->rjetty->tp_type));
        return -UMQ_ERR_EINVAL;
    }

    if (!umq_ub_bind_feature_check(qcfg->dev_ctx->feature, dev_info->feature)) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), remote umq_id: %u, remote pid: %u, feature mismatch, local is %u "
            "but remote %u\n", queue->umq_id, queue_info->umq_id, dev_info->pid,
            qcfg->dev_ctx->feature, dev_info->feature);
        return -UMQ_ERR_EINVAL;
    }

    if (dev_info->buf_pool_mode != umq_qbuf_mode_get()) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), remote umq_id: %u, remote pid: %u, buf pool mode negotiation inconsistency,"
            " recv mode: %d\n", queue->umq_id, queue_info->umq_id, dev_info->pid, dev_info->buf_pool_mode);
        return -UMQ_ERR_EINVAL;
    }

    if (queue->bind_ctx != NULL || queue_info->is_binded != 0) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), remote umq_id: %u, remote pid: %u, "
                     "umq has already been binded\n", queue->umq_id, queue_info->umq_id, dev_info->pid);
        return -UMQ_ERR_EEXIST;
    }

    return UMQ_SUCCESS;
}

static int umq_ub_prefill_rx_buf(ub_queue_t *queue)
{
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    uint32_t headroom_size = umq_qbuf_headroom_get();
    uint32_t factor = (umq_qbuf_mode_get() == UMQ_BUF_SPLIT) ? 0 : sizeof(umq_buf_t);
    if (qcfg->rx_buf_size <= headroom_size + factor) {
        UMQ_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, post rx failed, rx_buf_size(%u) <= "
            "headroom_size(%u) + factor(%u)\n", EID_ARGS(queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid),
            queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id, qcfg->rx_buf_size, headroom_size, factor);
        return -UMQ_ERR_EINVAL;
    }
    uint32_t require_rx_count = umq_ub_pjfr_depth(queue);
    uint32_t cur_batch_count = 0;
    int ret = UMQ_SUCCESS;

    umq_inc_ref(qcfg->dev_ctx->io_lock_free, &queue->ref_cnt, 1);
    umq_alloc_option_t rx_option = {UMQ_ALLOC_FLAG_POOL_TYPE, 0, UMQ_ALLOC_POOL_RX};
    umq_io_option_t option = {0};
    do {
        cur_batch_count = require_rx_count > UMQ_BATCH_SIZE ? UMQ_BATCH_SIZE : require_rx_count;
        umq_buf_t *qbuf = umq_buf_alloc(qcfg->rx_buf_size - headroom_size - factor, cur_batch_count, 0, &rx_option);
        if (qbuf == NULL) {
            UMQ_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, alloc rx failed\n",
                EID_ARGS(queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid), queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id);
            ret = -UMQ_ERR_ENOMEM;
            goto DEC_REF;
        }

        umq_buf_t *bad_buf = NULL;
        ret = umq_ub_post_rx_inner_impl(queue, qbuf, &bad_buf, &option);
        if (ret != UMQ_SUCCESS) {
            umq_buf_free(bad_buf);
            goto DEC_REF;
        }
        require_rx_count -= cur_batch_count;
    } while (require_rx_count > 0);

DEC_REF:
    umq_dec_ref(qcfg->dev_ctx->io_lock_free, &queue->ref_cnt, 1);
    return ret;
}

/*
 * Import the peer-provided segment context. The seg blob was produced on the
 * peer by urma_get_seg_ctx and forwarded verbatim, so it is a valid urma_seg_t
 * (including any has_user_info extension tail on bonding devices) and can be
 * handed straight to urma_import_seg without reassembly. token_value carries
 * the tseg->user_ctx the peer stashed in the header.
 */
static urma_target_seg_t *import_mem(urma_context_t *urma_ctx, urma_seg_t *seg,
                                     uint32_t seg_size, uint32_t token_value)
{
    if (urma_ctx == NULL || seg == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "import_mem invalid param, seg_size=%u\n", seg_size);
        return NULL;
    }

    if (seg_size < sizeof(urma_seg_t)) {
        UMQ_VLOG_ERR(VLOG_UMQ, "import_mem seg_size %u smaller than urma_seg_t %zu\n", seg_size, sizeof(urma_seg_t));
        return NULL;
    }

    urma_token_t token = {.token = token_value};
    urma_import_seg_flag_t flag = {
        .bs.cacheable = URMA_NON_CACHEABLE,
        .bs.mapping = URMA_SEG_NOMAP,
        .bs.reserved = 0,
        .bs.access = URMA_ACCESS_READ | URMA_ACCESS_WRITE | URMA_ACCESS_ATOMIC
    };

    urma_target_seg_t *import_tseg = umq_symbol_urma()->urma_import_seg(urma_ctx, seg, &token, 0, flag);
    if (import_tseg == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "urma_import_seg failed, errno: %d\n", errno);
        return NULL;
    }
    return import_tseg;
}

uint32_t umq_ub_fill_seg_ctx(urma_target_seg_t *tseg, uint32_t mempool_id, uint32_t token_value,
                             uint32_t version, ub_mempool_info_t *out, uint32_t out_cap,
                             bool use_user_tseg)
{
    if (tseg == NULL || out == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "fill_seg_ctx invalid param\n");
        return 0;
    }

    if (out_cap < UMQ_MEMPOOL_INFO_HDR_SIZE) {
        UMQ_VLOG_ERR(VLOG_UMQ, "fill_seg_ctx out_cap %u too small, mempool_id: %u\n", out_cap, mempool_id);
        return 0;
    }

    urma_seg_t *seg = NULL;
    urma_user_tseg_t *utseg = &out->noimport_info.seg;
    uint32_t seg_size = out_cap - UMQ_MEMPOOL_INFO_HDR_SIZE;
    uint64_t start_timestamp = umq_perf_get_start_timestamp();
    urma_status_t status = URMA_SUCCESS;
    uint32_t min_size;
    if (use_user_tseg) {
        /* user_tseg path: no urma_import_seg at the peer. The blob is a
         * urma_user_tseg_t (plus any URMA-defined extension tail); the peer
         * carries it to urma_post_jetty_send_wr and URMA parses it directly. */
        urma_token_t token = {.token = token_value};
        status = umq_symbol_urma()->urma_fill_user_tseg(tseg, &token, utseg, &seg_size);
        min_size = sizeof(urma_user_tseg_t);
    } else {
        status = umq_symbol_urma()->urma_get_seg_ctx(tseg, &seg, &seg_size);
        min_size = sizeof(urma_seg_t);
    }
    umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_SEG_CTX_GET, start_timestamp);
    if (status != URMA_SUCCESS || seg_size < min_size) {
        UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "urma_%s failed, status: %d, seg_size=%u\n",
            use_user_tseg ? "fill_user_tseg" : "get_seg_ctx", (int)status, seg_size);
        if (seg != NULL) {
            umq_symbol_urma()->urma_put_seg_ctx(seg);
        }
        return 0;
    }

    uint32_t total = UMQ_MEMPOOL_INFO_HDR_SIZE + seg_size;
    /* out_cap is the total bytes available starting at @out (covers both the
     * fixed header and the seg blob). Ensure it can hold the whole entry,
     * otherwise the memcpy below would overflow the caller's buffer. */
    if (out_cap < total) {
        UMQ_VLOG_ERR(VLOG_UMQ, "fill_seg_ctx out_cap %u < total %u (hdr %u + seg_size %u), mempool_id: %u\n",
                     out_cap, total, UMQ_MEMPOOL_INFO_HDR_SIZE, seg_size, mempool_id);
        start_timestamp = umq_perf_get_start_timestamp();
        if (seg != NULL) {
            umq_symbol_urma()->urma_put_seg_ctx(seg);
        }
        umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_SEG_CTX_PUT, start_timestamp);
        return 0;
    }

    /* Copy the variable-length seg blob (header fields set by urma_get_seg_ctx,
     * including has_user_info + extension tail on bonding devices) verbatim.
     * The peer's urma_import_seg reads it directly — no field reassembly. */
    if (!use_user_tseg) {
        (void)memcpy(&out->import_info.seg, seg, seg_size);
    }
    /* Zero the compiler-inserted 4-byte padding between the 20B header and the
     * 8B-aligned seg (offset 20..24) so no stack garbage is carried over the
     * wire — the wire mirror in ubsocket reserves the same 4 bytes explicitly. */
    (void)memset((uint8_t *)out + UB_IMPORT_HDR_U32_COUNT * sizeof(uint32_t), 0,
                 UMQ_MEMPOOL_INFO_HDR_SIZE - UB_IMPORT_HDR_U32_COUNT * sizeof(uint32_t));
    /* The 24B header is common to both flavors; write it via the hdr member. */
    out->hdr.seg_size = seg_size;
    out->hdr.mempool_id = mempool_id;
    out->hdr.mempool_token_value = token_value;
    out->hdr.version = version;
    out->hdr.token_id = seg ? seg->token_id : utseg->token_id;

    start_timestamp = umq_perf_get_start_timestamp();
    if (seg != NULL) {
        umq_symbol_urma()->urma_put_seg_ctx(seg);
    }
    umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_SEG_CTX_PUT, start_timestamp);
    return total;
}

static ALWAYS_INLINE uint32_t umq_ub_eid_id_hash_get(
    urma_eid_t *remote_eid, uint32_t pid, char *remote_namespace, uint32_t namespace_len)
{
    uint32_t hash_namespce = urpc_hash_bytes(remote_namespace, namespace_len, 0);
    uint32_t hash_eid = urpc_hash_bytes(remote_eid, sizeof(urma_eid_t), 0);
    uint32_t hash_eid_pid = urpc_hash_add(hash_eid, pid);
    return urpc_hash_add(hash_eid_pid, hash_namespce);
}

static ALWAYS_INLINE uint32_t umq_ub_tseg_hash_get(uint32_t mempool_id)
{
    return urpc_hash_uint64((uint64_t)mempool_id);
}

urma_target_seg_t *umq_ub_tseg_lookup(import_tseg_table_t *tseg_table, uint32_t mempool_id)
{
    imported_tseg_node_t *tseg_node = NULL;
    urma_target_seg_t *tseg = NULL;
    uint32_t hash = umq_ub_tseg_hash_get(mempool_id);
    (void)util_rwlock_rdlock(tseg_table->tseg_hmap_lock);
    URPC_HMAP_FOR_EACH_WITH_HASH(tseg_node, node, hash, &tseg_table->tseg_hmap) {
        if (tseg_node->mempool_id == mempool_id) {
            tseg = tseg_node->tseg;
            (void)util_rwlock_unlock(tseg_table->tseg_hmap_lock);
            return tseg;
        }
    }
    (void)util_rwlock_unlock(tseg_table->tseg_hmap_lock);
    return NULL;
}

imported_tseg_node_t *umq_ub_tseg_node_lookup(import_tseg_table_t *tseg_table, uint32_t mempool_id)
{
    imported_tseg_node_t *tseg_node = NULL;
    uint32_t hash = umq_ub_tseg_hash_get(mempool_id);
    (void)util_rwlock_rdlock(tseg_table->tseg_hmap_lock);
    URPC_HMAP_FOR_EACH_WITH_HASH(tseg_node, node, hash, &tseg_table->tseg_hmap) {
        if (tseg_node->mempool_id == mempool_id) {
            (void)util_rwlock_unlock(tseg_table->tseg_hmap_lock);
            return tseg_node;
        }
    }
    (void)util_rwlock_unlock(tseg_table->tseg_hmap_lock);
    return NULL;
}

/*
 * Same as umq_ub_tseg_node_lookup but does NOT take the lock — the caller must
 * already hold tseg_hmap_lock (read or write). Use this when the caller needs
 * to keep the node pointer stable across a following in-lock access (version
 * read/write), so a concurrent umq_ub_tseg_remove cannot free the node between
 * the lookup and the dereference.
 */
imported_tseg_node_t *umq_ub_tseg_node_lookup_locked(import_tseg_table_t *tseg_table, uint32_t mempool_id)
{
    imported_tseg_node_t *tseg_node = NULL;
    uint32_t hash = umq_ub_tseg_hash_get(mempool_id);
    URPC_HMAP_FOR_EACH_WITH_HASH(tseg_node, node, hash, &tseg_table->tseg_hmap) {
        if (tseg_node->mempool_id == mempool_id) {
            return tseg_node;
        }
    }
    return NULL;
}

void umq_ub_tseg_remove(import_tseg_table_t *tseg_table, uint32_t mempool_id)
{
    imported_tseg_node_t *tseg_node = NULL;
    imported_tseg_node_t *found = NULL;
    uint32_t hash = umq_ub_tseg_hash_get(mempool_id);
    /*
     * Destroy (urma_unimport_seg + free) the node under the write lock, not
     * after unlocking. umq_ub_tseg_lookup returns the tseg pointer to callers
     * that then use it outside the lock (e.g. umq_ub_read's read_post_send).
     * If we removed the node from the hmap but deferred destroy to lock-free
     * scope, a concurrent lookup could still resolve and hand out the about-to-
     * be-freed tseg, racing with our destroy -> use-after-free. By holding the
     * wrlock across hmap_remove + umq_tseg_node_destroy, any rdlock-holding
     * lookup is either fully before (sees the live node) or fully after (sees
     * nothing and returns NULL), never a dangling pointer.
     *
     * Note: this closes the remove-vs-lookup race. Callers that keep a tseg
     * pointer across the lock boundary (umq_ub_read's path) are still
     * responsible at the bigdata layer for not re-importing a mempool while an
     * in-flight READ still references it.
     */
    (void)util_rwlock_wrlock(tseg_table->tseg_hmap_lock);
    URPC_HMAP_FOR_EACH_WITH_HASH(tseg_node, node, hash, &tseg_table->tseg_hmap) {
        if (tseg_node->mempool_id == mempool_id) {
            found = tseg_node;
            break;
        }
    }
    if (found != NULL) {
        urpc_hmap_remove(&tseg_table->tseg_hmap, &found->node);
        umq_tseg_node_destroy(found);
    }
    (void)util_rwlock_unlock(tseg_table->tseg_hmap_lock);
}

static imported_tseg_node_t *umq_ub_tseg_node_create(
    ub_queue_t *queue, urma_seg_t *seg, uint32_t seg_size, uint32_t token_value, uint32_t mempool_id)
{
    /*
     * Bind-info path: the peer shipped the seg blob produced by urma_get_seg_ctx
     * (an urma_seg_t, optionally carrying a has_user_info extension tail on
     * bonding devices). Forward it verbatim to import_mem, which hands it to
     * urma_import_seg. token_value carries the peer's tseg->user_ctx.
     */
    imported_tseg_node_t *tseg_node = (imported_tseg_node_t *)calloc(1, sizeof(imported_tseg_node_t));
    if (tseg_node == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), malloc tseg node failed\n", queue->umq_id);
        return NULL;
    }

    tseg_node->tseg = import_mem(umq_ub_queue_cfg_get(queue)->dev_ctx->urma_ctx, seg, seg_size, token_value);
    if (tseg_node->tseg == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), import mem failed\n", queue->umq_id);
        free(tseg_node);
        return NULL;
    }
    tseg_node->mempool_id = mempool_id;
    return tseg_node;
}

static void umq_tseg_node_destroy(imported_tseg_node_t *tseg_node)
{
    umq_symbol_urma()->urma_unimport_seg(tseg_node->tseg);
    free(tseg_node);
}

static remote_eid_hmap_node_t *umq_ub_eid_node_create(ub_queue_t *queue, umq_ub_bind_info_t *info)
{
    urma_eid_t *remote_eid = &info->queue_info->rjetty->jetty_id.eid;
    remote_eid_hmap_node_t *eid_node =
        (remote_eid_hmap_node_t *)malloc(sizeof(remote_eid_hmap_node_t) + info->dev_info->namespace_len);
    if (eid_node == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), malloc eid node failed\n", queue->umq_id);
        return NULL;
    }

    eid_node->tseg_imported = urpc_bitmap_alloc(UMQ_MAX_TSEG_NUM);
    if (eid_node->tseg_imported == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), alloc tseg imported failed\n", queue->umq_id);
        goto FREE_EID_NODE;
    }

    if (urpc_hmap_init(&eid_node->tseg.tseg_hmap, TSEG_MAP_NUM) != 0) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), tseg hmap init failed\n", queue->umq_id);
        goto FREE_TSEG_BITMAP;
    }

    import_tseg_table_t *import_tseg_table = &eid_node->tseg;
    import_tseg_table->tseg_hmap_lock = util_rwlock_create();
    if (import_tseg_table->tseg_hmap_lock == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), tseg hmap lock create failed\n", queue->umq_id);
        goto UNINIT_HAMP;
    }
    int ret = snprintf(eid_node->remote_namespace, info->dev_info->namespace_len, "%s", info->dev_info->bind_namespace);
    if (ret < 0 || ret >= (int)info->dev_info->namespace_len) {
        UMQ_VLOG_ERR(VLOG_UMQ, "snprintf failed, ret: %d\n", ret);
        goto DESTROY_LOCK;
    }

    if (umq_ub_enable_import_remote_mem(umq_ub_queue_cfg_get(queue)->dev_ctx->feature)) {
        imported_tseg_node_t *tseg_node =
            umq_ub_tseg_node_create(queue, umq_ub_bind_dev_info_seg(info->dev_info),
                                    info->dev_info->seg_size, info->dev_info->mempool_token_value,
                                    UMQ_QBUF_DEFAULT_MEMPOOL_ID);
        if (tseg_node == NULL) {
            UMQ_VLOG_ERR(VLOG_UMQ,
                "UMQ(ID:%u), remote eid " EID_FMT ", remote jetty_id: "
                "%u, create tseg node failed\n", queue->umq_id, EID_ARGS(info->queue_info->rjetty->jetty_id.eid),
                info->queue_info->rjetty->jetty_id.id);
            goto DESTROY_LOCK;
        }

        (void)util_rwlock_wrlock(import_tseg_table->tseg_hmap_lock);
        urpc_hmap_insert(&import_tseg_table->tseg_hmap,
            &tseg_node->node, umq_ub_tseg_hash_get(UMQ_QBUF_DEFAULT_MEMPOOL_ID));
        (void)util_rwlock_unlock(import_tseg_table->tseg_hmap_lock);
    }

    eid_node->pid = info->dev_info->pid;
    eid_node->ref_cnt = 1;
    (void)memcpy(&eid_node->eid, remote_eid, sizeof(urma_eid_t));
    urpc_bitmap_set1(eid_node->tseg_imported, UMQ_QBUF_DEFAULT_MEMPOOL_ID);

    return eid_node;

DESTROY_LOCK:
    util_rwlock_destroy(import_tseg_table->tseg_hmap_lock);

UNINIT_HAMP:
    urpc_hmap_uninit(&eid_node->tseg.tseg_hmap);

FREE_TSEG_BITMAP:
    urpc_bitmap_free(eid_node->tseg_imported);

FREE_EID_NODE:
    free(eid_node);

    return NULL;
}

static void umq_ub_eid_node_destroy(remote_eid_hmap_node_t *eid_node)
{
    (void)util_rwlock_wrlock(eid_node->tseg.tseg_hmap_lock);
    imported_tseg_node_t *tseg_node = NULL;
    imported_tseg_node_t *tseg_next = NULL;
    URPC_HMAP_FOR_EACH_SAFE(tseg_node, tseg_next, node, &eid_node->tseg.tseg_hmap) {
        urpc_hmap_remove(&eid_node->tseg.tseg_hmap, &tseg_node->node);
        umq_tseg_node_destroy(tseg_node);
    }
    (void)util_rwlock_unlock(eid_node->tseg.tseg_hmap_lock);
    (void)util_rwlock_destroy(eid_node->tseg.tseg_hmap_lock);
    urpc_hmap_uninit(&eid_node->tseg.tseg_hmap);
    urpc_bitmap_free(eid_node->tseg_imported);
    free(eid_node);
}

static int umq_ub_remote_tseg_info_get(ub_queue_t *queue, umq_ub_bind_info_t *info, ub_bind_ctx_t *ctx)
{
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    if (umq_ub_enable_user_tseg(qcfg->dev_ctx->feature)) {
        /* user_tseg path: no urma_import_seg. The imported-tseg table and its
         * bitmap are not created/registered; both stay NULL and the READ/WRITE
         * WR build uses the user_tseg blob carried by the offer instead. */
        ctx->tseg_table = NULL;
        ctx->tseg_imported = NULL;
        return UMQ_SUCCESS;
    }

    remote_imported_tseg_info_t *remote_imported_info = qcfg->dev_ctx->remote_imported_info;
    urma_eid_t *remote_eid = &info->queue_info->rjetty->jetty_id.eid;
    uint32_t hash = umq_ub_eid_id_hash_get(remote_eid,
        info->dev_info->pid, info->dev_info->bind_namespace, strlen(info->dev_info->bind_namespace));
    bool find = false;
    int ret = 0;
    remote_eid_hmap_node_t *eid_node;
    (void)util_mutex_lock(remote_imported_info->remote_eid_table_lock);
    URPC_HMAP_FOR_EACH_WITH_HASH(eid_node, node, hash, &remote_imported_info->remote_eid_table) {
        if ((memcmp(&eid_node->eid, remote_eid, sizeof(urma_eid_t)) == 0) && (info->dev_info->pid == eid_node->pid) &&
            strcmp(info->dev_info->bind_namespace, eid_node->remote_namespace) == 0) {
            find = true;
            break;
        }
    }

    if (find) {
        ctx->tseg_table = &eid_node->tseg;
        ctx->tseg_imported = eid_node->tseg_imported;
        eid_node->ref_cnt++;
        (void)util_mutex_unlock(remote_imported_info->remote_eid_table_lock);
        return UMQ_SUCCESS;
    }

    // The jetty for a bind operation originates from a new EID
    eid_node = umq_ub_eid_node_create(queue, info);
    if (eid_node == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), create remote eid node failed\n", queue->umq_id);
        ret = -UMQ_ERR_ENOMEM;
        goto UNLOCK_EID_TABLE;
    }

    ctx->tseg_table = &eid_node->tseg;
    ctx->tseg_imported = eid_node->tseg_imported;

    urpc_hmap_insert(&remote_imported_info->remote_eid_table, &eid_node->node, hash);
    (void)util_mutex_unlock(remote_imported_info->remote_eid_table_lock);
    return UMQ_SUCCESS;

UNLOCK_EID_TABLE:
    (void)util_mutex_unlock(remote_imported_info->remote_eid_table_lock);
    return ret;
}

int umq_ub_remote_tseg_info_release(remote_imported_tseg_info_t *remote_imported_info, ub_bind_ctx_t *ctx)
{
    if (remote_imported_info == NULL || ctx == NULL || ctx->tjetty[UB_QUEUE_JETTY_IO] == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "invalid parameter\n");
        return -UMQ_ERR_EINVAL;
    }
    /* user_tseg path: nothing was registered in umq_ub_remote_tseg_info_get. */
    if (ctx->tseg_imported == NULL) {
        return UMQ_SUCCESS;
    }
    urma_eid_t *remote_eid = &ctx->tjetty[UB_QUEUE_JETTY_IO]->id.eid;
    uint32_t hash = umq_ub_eid_id_hash_get(remote_eid,
        ctx->remote_pid, ctx->remote_namespace, strlen(ctx->remote_namespace));
    bool find = false;
    remote_eid_hmap_node_t *eid_node;
    (void)util_mutex_lock(remote_imported_info->remote_eid_table_lock);
    URPC_HMAP_FOR_EACH_WITH_HASH(eid_node, node, hash, &remote_imported_info->remote_eid_table) {
        if (memcmp(&eid_node->eid, remote_eid, sizeof(urma_eid_t)) == 0 && (ctx->remote_pid == eid_node->pid) &&
            strcmp(ctx->remote_namespace, eid_node->remote_namespace) == 0) {
            find = true;
            break;
        }
    }

    if (!find) {
        (void)util_mutex_unlock(remote_imported_info->remote_eid_table_lock);
        UMQ_VLOG_ERR(VLOG_UMQ, "remote eid "EID_FMT", remote pid %u, namespace %s, not find eid node\n",
            EID_ARGS(*remote_eid), ctx->remote_pid, ctx->remote_namespace);
        return -UMQ_ERR_ENODEV;
    }

    eid_node->ref_cnt--;
    if (eid_node->ref_cnt == 0) {
        urpc_hmap_remove(&remote_imported_info->remote_eid_table, &eid_node->node);
        umq_ub_eid_node_destroy(eid_node);
    }
    (void)util_mutex_unlock(remote_imported_info->remote_eid_table_lock);
    return UMQ_SUCCESS;
}

static urma_target_jetty_t *umq_ub_connect_jetty(ub_queue_t *queue, umq_ub_bind_info_t *info, ub_queue_jetty_index_t i)
{
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    urma_rjetty_t *rjetty = NULL;
    urma_token_t token;
    uint32_t length;
    if (i == UB_QUEUE_JETTY_IO) {
        rjetty = info->queue_info->rjetty;
        token = info->queue_info->token;
        length = info->queue_info->rjetty_size;
    } else {
        rjetty = info->fc_info->rjetty;
        token = info->fc_info->token;
        length = info->fc_info->rjetty_size;
    }

    if (length < sizeof(urma_rjetty_t)) {
        UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "UMQ(ID:%u), umq_ub_connect_jetty failed, jetty[%d], length[%u] invalid\n",
            queue->umq_id, i, length);
        errno = UMQ_ERR_EINVAL;
        return NULL;
    }
    uint64_t start_timestamp = umq_perf_get_start_timestamp();
    urma_target_jetty_t *tjetty = umq_symbol_urma()->urma_import_jetty(qcfg->dev_ctx->urma_ctx, rjetty, &token);
    umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_IMPORT_JETTY, start_timestamp);
    if (tjetty == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "UMQ(ID:%u), remote eid: " EID_FMT ", "
                                        "remote jetty_id: %u, urma_import_jetty failed, jetty[%d], errno: %d\n",
                     queue->umq_id, EID_ARGS(rjetty->jetty_id.eid), rjetty->jetty_id.id, i, errno);
        return NULL;
    }
    if (qcfg->tp_mode != URMA_TM_RC) {
        return tjetty;
    }

    start_timestamp = umq_perf_get_start_timestamp();
    urma_status_t status = umq_symbol_urma()->urma_bind_jetty(queue->jetty[i], tjetty);
    umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_BIND_JETTY, start_timestamp);
    if (status != URMA_SUCCESS && status != URMA_EEXIST) {
        UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "UMQ(ID:%u), local eid: " EID_FMT ", local jetty_id: %u, remote eid: "
                     "" EID_FMT ", remote jetty_id: %u, urma_bind_jetty failed, jetty[%d], status: %d, errno %d\n",
                     queue->umq_id, EID_ARGS(queue->jetty[i]->jetty_id.eid), queue->jetty[i]->jetty_id.id,
                     EID_ARGS(rjetty->jetty_id.eid), rjetty->jetty_id.id, i, (int)status, errno);
        goto UNIMPORT_JETTY;
    }

    return tjetty;

UNIMPORT_JETTY:
    umq_symbol_urma()->urma_unimport_jetty(tjetty);
    return NULL;
}

static void umq_ub_disconnect_jetty(ub_queue_t *queue, ub_bind_ctx_t *ctx, ub_queue_jetty_index_t i)
{
    uint64_t start_timestamp;
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    if (qcfg->tp_mode == URMA_TM_RC) {
        start_timestamp = umq_perf_get_start_timestamp();
        umq_symbol_urma()->urma_unbind_jetty(queue->jetty[i]);
        umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_UNBIND_JETTY, start_timestamp);
    }
    start_timestamp = umq_perf_get_start_timestamp();
    umq_symbol_urma()->urma_unimport_jetty(ctx->tjetty[i]);
    umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_UNIMPORT_JETTY, start_timestamp);
    ctx->tjetty[i] = NULL;
}

static uint32_t max_msg_size_get(ub_queue_t *queue)
{
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    if (qcfg->tp_type != URMA_CTP || qcfg->dev_ctx->dev_attr.dev_cap.max_msg_size < UMQ_CTP_MAX_BUF_SIZE) {
        return qcfg->dev_ctx->dev_attr.dev_cap.max_msg_size;
    }
    return UMQ_CTP_MAX_BUF_SIZE;
}

int umq_ub_bind_inner_impl(ub_queue_t *queue, umq_ub_bind_info_t *info)
{
    int ret = UMQ_SUCCESS;
    if (info->dev_info->namespace_len > UMQ_NAMESPACE_SIZE) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), remote umq_id: %u, remote pid: %u, "
                     "dev info namespace len %u exceeds the maximum length %u\n",
                     queue->umq_id, info->queue_info->umq_id,
                     info->dev_info->pid, info->dev_info->namespace_len, UMQ_NAMESPACE_SIZE);
        return -UMQ_ERR_EINVAL;
    }

    ub_bind_ctx_t *ctx = (ub_bind_ctx_t *)calloc(1, sizeof(ub_bind_ctx_t) + info->dev_info->namespace_len);
    if (ctx == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), remote umq_id: %u, remote pid: %u, "
            "bind ctx calloc failed\n", queue->umq_id, info->queue_info->umq_id, info->dev_info->pid);
        return -UMQ_ERR_ENOMEM;
    }

    queue->remote_umq_id = info->queue_info->umq_id;
    ctx->tjetty[UB_QUEUE_JETTY_IO] = umq_ub_connect_jetty(queue, info, UB_QUEUE_JETTY_IO);
    if (ctx->tjetty[UB_QUEUE_JETTY_IO] == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), remote umq_id: %u, remote pid: %u, "
            "umq_ub_connect_jetty failed\n", queue->umq_id, info->queue_info->umq_id, info->dev_info->pid);
        ret = UMQ_FAIL;
        goto FREE_CTX;
    }

    if (queue->flow_control != NULL) {
        ctx->tjetty[UB_QUEUE_JETTY_FLOW_CONTROL] = umq_ub_connect_jetty(queue, info, UB_QUEUE_JETTY_FLOW_CONTROL);
        if (ctx->tjetty[UB_QUEUE_JETTY_FLOW_CONTROL] == NULL) {
            UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), remote umq_id: %u, remote pid: %u, "
                "umq_ub_connect_jetty failed\n", queue->umq_id, info->queue_info->umq_id, info->dev_info->pid);
            ret = UMQ_FAIL;
            goto DISCONNECT_IO_JETTY;
        }
    }
    // if mode is UB, post rx here. if mode is UB PRO, no need to post rx
    if ((umq_ub_queue_cfg_get(queue)->dev_ctx->feature & UMQ_FEATURE_API_PRO) == 0) {
        ret = umq_ub_prefill_rx_buf(queue);
        if (ret != UMQ_SUCCESS) {
            UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), remote umq_id: %u, remote eid: " EID_FMT ", remote jetty_id: %u, "
                "remote pid: %u, umq_ub_prefill_rx_buf failed\n", queue->umq_id, info->queue_info->umq_id,
                EID_ARGS(ctx->tjetty[UB_QUEUE_JETTY_IO]->id.eid), ctx->tjetty[UB_QUEUE_JETTY_IO]->id.id,
                info->dev_info->pid);
            goto DISCONNECT_FC_JETTY;
        }
    }

    ctx->remote_pid = info->dev_info->pid;
    ret = snprintf(ctx->remote_namespace, info->dev_info->namespace_len, "%s", info->dev_info->bind_namespace);
    if (ret < 0 || ret >= (int)info->dev_info->namespace_len) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), remote umq_id: %u, remote eid: " EID_FMT ", remote jetty_id: %u, "
            "remote pid: %u, snprintf failed, ret: %d\n",
            queue->umq_id, queue->remote_umq_id, EID_ARGS(ctx->tjetty[UB_QUEUE_JETTY_IO]->id.eid),
            ctx->tjetty[UB_QUEUE_JETTY_IO]->id.id, info->dev_info->pid, ret);
        goto RESET_BIND_CTX;
    }
    ret = umq_ub_remote_tseg_info_get(queue, info, ctx);
    if (ret != UMQ_SUCCESS) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), remote umq_id: %u, remote eid: " EID_FMT ", remote jetty_id: %u, "
            "remote pid: %u, remote namespace: %s, get eid id failed, status: %d\n",
            queue->umq_id, queue->remote_umq_id, EID_ARGS(ctx->tjetty[UB_QUEUE_JETTY_IO]->id.eid),
            ctx->tjetty[UB_QUEUE_JETTY_IO]->id.id, info->dev_info->pid, info->dev_info->bind_namespace, ret);
        goto RESET_BIND_CTX;
    }
    queue->bind_ctx = ctx;

    uint32_t max_msg_size = max_msg_size_get(queue);
    queue->remote_rx_buf_size =
        (max_msg_size > info->queue_info->rx_buf_size) ? info->queue_info->rx_buf_size : max_msg_size;

    queue->state = QUEUE_STATE_READY;
    UMQ_VLOG_DEBUG(VLOG_UMQ, "UMQ(ID:%u), remote umq_id: %u, remote eid: " EID_FMT ", remote jetty_id: %u, "
                  "remote pid: %u, remote namespace: %s, bind jetty success\n",
                  queue->umq_id, queue->remote_umq_id, EID_ARGS(ctx->tjetty[UB_QUEUE_JETTY_IO]->id.eid),
                  ctx->tjetty[UB_QUEUE_JETTY_IO]->id.id, info->dev_info->pid, info->dev_info->bind_namespace);
    umq_ub_fc_msg_retry_list_t *retry_list =
        (queue->flow_control != NULL) ? queue->flow_control->fc_msg_retry_list : NULL;
    if (retry_list != NULL && retry_list->inited && !urpc_list_is_empty(&retry_list->no_jetty_list)) {
        umq_ub_fc_msg_retry_notify(retry_list);
    }
    return UMQ_SUCCESS;

RESET_BIND_CTX:
    queue->bind_ctx = NULL;

DISCONNECT_FC_JETTY:
    if (queue->flow_control != NULL) {
        umq_ub_disconnect_jetty(queue, ctx, UB_QUEUE_JETTY_FLOW_CONTROL);
    }

DISCONNECT_IO_JETTY:
    umq_ub_disconnect_jetty(queue, ctx, UB_QUEUE_JETTY_IO);

FREE_CTX:
    free(ctx);
    return ret;
}

static ALWAYS_INLINE uint32_t umq_ub_version_info_serialize(uint8_t *bind_info_buf, uint32_t left_buf_size)
{
    if (left_buf_size < (uint32_t)sizeof(umq_ub_bind_version_info_t) + (uint32_t)sizeof(urpc_tlv_head_t)) {
        errno = UMQ_ERR_ENOMEM;
        UMQ_VLOG_ERR(VLOG_UMQ, "bind info size insufficient, version info cannot serialize, errno: %d\n", errno);
        return 0;
    }
    urpc_tlv_head_t *info_tlv_head = (urpc_tlv_head_t *)(uintptr_t)bind_info_buf;
    umq_ub_bind_version_info_t *version_info = (umq_ub_bind_version_info_t *)(uintptr_t)info_tlv_head->value;
    version_info->version = UMQ_UB_BIND_VERSION;
    info_tlv_head->type = UMQ_UB_BIND_INFO_TYPE_VERSION;
    info_tlv_head->len = (uint32_t)sizeof(umq_ub_bind_version_info_t);
    return urpc_tlv_get_total_len(info_tlv_head);
}

static int umq_ub_get_namespace(char *remote_namespace, uint32_t namespace_buf_size)
{
    char buf[UMQ_NAMESPACE_SIZE] = {0};
    ssize_t len = readlink(UMQ_UB_NAMESPACE_PATH, buf, sizeof(buf) - 1);
    if (len == -1 || len >= UMQ_NAMESPACE_SIZE) {
        if (errno != ENOENT) {
            UMQ_VLOG_ERR(VLOG_UMQ, "readlink failed %d, %s\n", errno, strerror(errno));
            return UMQ_FAIL;
        }
        len = 0;
        UMQ_VLOG_WARN(VLOG_UMQ, "%s file not exist\n", UMQ_UB_NAMESPACE_PATH);
    }

    buf[len++] = '\0';
    if (len > namespace_buf_size) {
        errno = UMQ_ERR_ENOMEM;
        UMQ_VLOG_ERR(VLOG_UMQ, "namespace buf size insufficient, max buf size: %u, but real namespace size: %zd\n",
            namespace_buf_size, len);
        return UMQ_FAIL;
    }
    memcpy(remote_namespace, buf, len);
    if ((uint32_t)len < namespace_buf_size) {
        // clean remote_namespace
        (void)memset(remote_namespace + len, 0, namespace_buf_size - (uint32_t)len);
    }
    return (int)len;
}

static ALWAYS_INLINE uint32_t umq_ub_dev_info_serialize(
    umq_ub_ctx_t *dev_ctx, uint8_t *bind_info_buf, uint32_t left_buf_size)
{
    if (left_buf_size <
        (uint32_t)sizeof(umq_ub_bind_dev_info_t) + (uint32_t)sizeof(urpc_tlv_head_t) + UMQ_NAMESPACE_SIZE) {
        errno = UMQ_ERR_ENOMEM;
        UMQ_VLOG_ERR(VLOG_UMQ, "bind info size insufficient, dev info cannot serialize, errno: %d\n", errno);
        return 0;
    }
    urpc_tlv_head_t *info_tlv_head = (urpc_tlv_head_t *)(uintptr_t)bind_info_buf;
    umq_ub_bind_dev_info_t *dev_info = (umq_ub_bind_dev_info_t *)(uintptr_t)info_tlv_head->value;
    dev_info->umq_trans_mode = dev_ctx->trans_info.trans_mode;
    dev_info->buf_pool_mode = umq_qbuf_mode_get();
    dev_info->feature = dev_ctx->feature;
    dev_info->pid = (uint32_t)getpid();

    int ret = umq_ub_get_namespace(dev_info->bind_namespace, UMQ_NAMESPACE_SIZE);
    if (ret < 0) {
        UMQ_VLOG_ERR(VLOG_UMQ, "get remote_namespace failed\n");
        return 0;
    }

    /* namespace_len 8-byte aligned so the seg blob that follows is 8-byte
     * aligned (urma_seg_t contains uint64_t fields). */
    dev_info->namespace_len = (((uint32_t)ret + UMQ_LEN_ALIGNMENT_8 - 1) & ~(UMQ_LEN_ALIGNMENT_8 - 1));

    /* Serialize the default mempool segment via urma_get_seg_ctx (produces a
     * valid urma_seg_t, including any has_user_info extension tail on bonding
     * devices). The peer forwards this blob verbatim to urma_import_seg. */
    urma_target_seg_t *tseg = dev_ctx->tseg_list[UMQ_QBUF_DEFAULT_MEMPOOL_ID];
    if (tseg == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "default mempool tseg is NULL, cannot serialize seg ctx\n");
        return 0;
    }
    urma_seg_t *seg = NULL;
    uint32_t seg_size = 0;
    urma_status_t status = umq_symbol_urma()->urma_get_seg_ctx(tseg, &seg, &seg_size);
    if (status != URMA_SUCCESS || seg == NULL || seg_size < sizeof(urma_seg_t)) {
        UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "urma_get_seg_ctx failed, status: %d, seg_size=%u\n",
                     (int)status, seg_size);
        if (seg != NULL) {
            umq_symbol_urma()->urma_put_seg_ctx(seg);
        }
        return 0;
    }

    uint32_t total = (uint32_t)sizeof(umq_ub_bind_dev_info_t) + dev_info->namespace_len + seg_size;
    if (left_buf_size < (uint32_t)sizeof(urpc_tlv_head_t) + total) {
        UMQ_VLOG_ERR(VLOG_UMQ, "bind info size insufficient for seg blob, need %u, have %u\n",
                     (uint32_t)sizeof(urpc_tlv_head_t) + total, left_buf_size);
        umq_symbol_urma()->urma_put_seg_ctx(seg);
        errno = UMQ_ERR_ENOMEM;
        return 0;
    }

    dev_info->seg_size = seg_size;
    dev_info->mempool_token_value = (uint32_t)tseg->user_ctx;
    (void)memcpy(umq_ub_bind_dev_info_seg(dev_info), seg, seg_size);
    umq_symbol_urma()->urma_put_seg_ctx(seg);

    info_tlv_head->type = UMQ_UB_BIND_INFO_TYPE_DEV;
    info_tlv_head->len = total;
    return urpc_tlv_get_total_len(info_tlv_head);
}

static uint32_t umq_ub_rjetty_get(urma_rjetty_t *dst_rjetty, ub_queue_jetty_index_t index,
    uint32_t left_buf_size, ub_queue_t *queue, urma_jetty_t *jetty)
{
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    urma_rjetty_t *rjetty = NULL;
    uint32_t length = 0;
    uint64_t start_timestamp = umq_perf_get_start_timestamp();
    urma_status_t status = umq_symbol_urma()->urma_get_rjetty(jetty, &rjetty, &length);
    umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_RJETTY_GET, start_timestamp);
    if (status != URMA_SUCCESS) {
        UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "eid: " EID_FMT ", jetty_id: %u, urma_get_rjetty failed, status: %d\n",
            EID_ARGS(jetty->jetty_id.eid), jetty->jetty_id.id, (int)status);
        return 0;
    }
    if (left_buf_size < length || length == 0) {
        errno = UMQ_ERR_ENOMEM;
        UMQ_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, bind info size insufficient, cannot "
            "serialize, index: %d, left_buf_size: %u, length: %u, errno: %d\n",
            EID_ARGS(jetty->jetty_id.eid), jetty->jetty_id.id, index, left_buf_size, length, errno);
        start_timestamp = umq_perf_get_start_timestamp();
        umq_symbol_urma()->urma_put_rjetty(rjetty);
        umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_RJETTY_PUT, start_timestamp);
        return 0;
    }
    memcpy((char *)dst_rjetty, (char *)rjetty, length);
    dst_rjetty->flag.bs.token_policy =
        token_policy_get((qcfg->dev_ctx->feature & UMQ_FEATURE_ENABLE_TOKEN_POLICY) != 0);
    dst_rjetty->tp_type = qcfg->tp_type;
    start_timestamp = umq_perf_get_start_timestamp();
    umq_symbol_urma()->urma_put_rjetty(rjetty);
    umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_RJETTY_PUT, start_timestamp);
    return length;
}

static ALWAYS_INLINE uint32_t umq_ub_queue_info_serialize(
    ub_queue_t *queue, uint8_t *bind_info_buf, uint32_t left_buf_size)
{
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    uint32_t temp_size = (uint32_t)sizeof(umq_ub_bind_queue_info_t) + (uint32_t)sizeof(urpc_tlv_head_t);
    if (left_buf_size < temp_size) {
        errno = UMQ_ERR_ENOMEM;
        UMQ_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, bind info size insufficient, queue info cannot "
            "serialize, errno: %d\n", EID_ARGS(queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid),
            queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id, errno);
        return 0;
    }

    urma_jetty_t *jetty = queue->jetty[UB_QUEUE_JETTY_IO];
    if (is_umq_ub_logic_queue(queue->create_flag)) {
        ub_queue_t *main_queue = (ub_queue_t *)(uintptr_t)queue->share_rq_umqh;
        jetty = main_queue->jetty[UB_QUEUE_JETTY_IO];
    }

    urpc_tlv_head_t *info_tlv_head = (urpc_tlv_head_t *)(uintptr_t)bind_info_buf;
    umq_ub_bind_queue_info_t *queue_info = (umq_ub_bind_queue_info_t *)(uintptr_t)info_tlv_head->value;

    queue_info->is_binded = queue->bind_ctx != NULL ? 1 : 0;
    queue_info->token = jetty->jetty_cfg.shared.jfr->jfr_cfg.token_value;
    queue_info->rsvd = 0;
    queue_info->rx_depth = qcfg->rx_depth;
    queue_info->tx_depth = qcfg->tx_depth;
    queue_info->rx_buf_size = qcfg->rx_buf_size;
    queue_info->state = queue->state;
    queue_info->umq_id = queue->umq_id;
    queue_info->rjetty_size = umq_ub_rjetty_get(queue_info->rjetty, UB_QUEUE_JETTY_IO,
        left_buf_size - temp_size, queue, jetty);
    if (queue_info->rjetty_size == 0) {
        return 0;
    }
    info_tlv_head->type = UMQ_UB_BIND_INFO_TYPE_QUEUE;
    info_tlv_head->len = sizeof(umq_ub_bind_queue_info_t) + queue_info->rjetty_size;
    return urpc_tlv_get_total_len(info_tlv_head);
}

static ALWAYS_INLINE uint32_t umq_ub_fc_info_serialize(
    ub_queue_t *queue, uint8_t *bind_info_buf, uint32_t left_buf_size)
{
    uint32_t temp_size = (uint32_t)sizeof(umq_ub_bind_fc_info_t) + (uint32_t)sizeof(urpc_tlv_head_t);
    if (left_buf_size < temp_size) {
        errno = UMQ_ERR_ENOMEM;
        UMQ_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, bind info size insufficient, version info cannot "
            "serialize, errno: %d\n", EID_ARGS(queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid),
            queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id, errno);
        return 0;
    }

    urma_jetty_t *jetty = queue->jetty[UB_QUEUE_JETTY_FLOW_CONTROL];
    if (is_umq_ub_logic_queue(queue->create_flag)) {
        ub_queue_t *main_queue = (ub_queue_t *)(uintptr_t)queue->share_rq_umqh;
        jetty = main_queue->jetty[UB_QUEUE_JETTY_FLOW_CONTROL];
    }

    urpc_tlv_head_t *info_tlv_head = (urpc_tlv_head_t *)(uintptr_t)bind_info_buf;
    umq_ub_bind_fc_info_t *fc_info = (umq_ub_bind_fc_info_t *)(uintptr_t)info_tlv_head->value;
    fc_info->rsvd = 0;
    fc_info->initial_credit = 0;
    if (queue->flow_control != NULL) {
        fc_info->token = jetty->jetty_cfg.shared.jfr->jfr_cfg.token_value;
        fc_info->rjetty_size = umq_ub_rjetty_get(fc_info->rjetty, UB_QUEUE_JETTY_FLOW_CONTROL,
            left_buf_size - temp_size, queue, jetty);
        if (fc_info->rjetty_size == 0) {
            return 0;
        }
        // proactive defense to prevent resource exhaustion
        ub_flow_control_t *fc = queue->flow_control;
        if (fc->ops.local_rx_allocated_load(fc) == 0) {
            ub_credit_pool_t *pool = &umq_ub_queue_cfg_get(queue)->jfr_ctx[UB_QUEUE_JETTY_IO]->credit;
            uint16_t allocated = pool->ops.available_credit_dec(pool, UMQ_INITIAL_CREDIT);
            fc_info->initial_credit = allocated;
            (void)queue->flow_control->ops.local_rx_allocated_inc(queue->flow_control, allocated);
        }
    } else {
        fc_info->rjetty_size = 0;
        fc_info->token.token = 0;
    }

    info_tlv_head->type = UMQ_UB_BIND_INFO_TYPE_FC;
    info_tlv_head->len = (uint32_t)sizeof(umq_ub_bind_fc_info_t) + fc_info->rjetty_size;
    return urpc_tlv_get_total_len(info_tlv_head);
}

uint32_t umq_ub_bind_info_serialize(ub_queue_t *queue, uint8_t *bind_info, uint32_t bind_info_size)
{
    uint32_t info_data_size = 0;
    // fill version info
    uint32_t data_size = umq_ub_version_info_serialize(bind_info, bind_info_size);
    if (data_size == 0) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), serialize version info failed\n", queue->umq_id);
        return 0;
    }
    info_data_size += data_size;

    // fill dev info
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    data_size = umq_ub_dev_info_serialize(qcfg->dev_ctx, bind_info + info_data_size, bind_info_size - info_data_size);
    if (data_size == 0) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), serialize dev info failed\n", queue->umq_id);
        return 0;
    }
    info_data_size += data_size;

    // fill queue info
    data_size = umq_ub_queue_info_serialize(queue, bind_info + info_data_size, bind_info_size - info_data_size);
    if (data_size == 0) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), serialize queue info failed\n", queue->umq_id);
        return 0;
    }
    info_data_size += data_size;

    // fill fc info, credit has been allocated, need to consider rollback
    data_size = umq_ub_fc_info_serialize(queue, bind_info + info_data_size, bind_info_size - info_data_size);
    if (data_size == 0) {
        UMQ_VLOG_ERR(VLOG_UMQ, "UMQ(ID:%u), serialize fc info failed\n", queue->umq_id);
        return 0;
    }
    info_data_size += data_size;
    return info_data_size;
}

int umq_ub_bind_info_deserialize(uint8_t *bind_info_buf, uint32_t bind_info_size, umq_ub_bind_info_t *bind_info)
{
    if (bind_info_size < (uint32_t)sizeof(urpc_tlv_head_t)) {
        UMQ_VLOG_ERR(VLOG_UMQ, "bind info size %u insufficient\n", bind_info_size);
        return -UMQ_ERR_EINVAL;
    }

    uint32_t left_info_size = bind_info_size;
    urpc_tlv_head_t *info_tlv_head = (urpc_tlv_head_t *)(uintptr_t)bind_info_buf;
    if (info_tlv_head->len > (UINT32_MAX - (uint32_t)sizeof(urpc_tlv_head_t))) {
        UMQ_VLOG_ERR(VLOG_UMQ, "bind info size %u exceeds the maximum value\n", info_tlv_head->len);
        return -UMQ_ERR_EINVAL;
    }
    while (left_info_size >= urpc_tlv_get_total_len(info_tlv_head)) {
        switch (info_tlv_head->type) {
            case UMQ_UB_BIND_INFO_TYPE_VERSION:
                if (info_tlv_head->len < (uint32_t)sizeof(umq_ub_bind_version_info_t)) {
                    UMQ_VLOG_ERR(VLOG_UMQ, "bind version info size %u insufficient\n", info_tlv_head->len);
                    return -UMQ_ERR_EINVAL;
                }
                bind_info->version_info = (umq_ub_bind_version_info_t *)(uintptr_t)info_tlv_head->value;
                break;
            case UMQ_UB_BIND_INFO_TYPE_DEV:
                if (info_tlv_head->len < (uint32_t)sizeof(umq_ub_bind_dev_info_t)) {
                    UMQ_VLOG_ERR(VLOG_UMQ, "bind dev info size %u insufficient\n", info_tlv_head->len);
                    return -UMQ_ERR_EINVAL;
                }
                bind_info->dev_info = (umq_ub_bind_dev_info_t *)(uintptr_t)info_tlv_head->value;
                /* Validate variable-length payload: namespace + seg blob.
                 * seg_size must be >= sizeof(urma_seg_t) and the TLV value
                 * length must be >= header + namespace_len + seg_size
                 * (allows future extensions to append extra trailing data). */
                if (bind_info->dev_info->seg_size < sizeof(urma_seg_t) ||
                    info_tlv_head->len < UB_BIND_DEV_INFO_TOTAL_LEN(bind_info->dev_info)) {
                    UMQ_VLOG_ERR(VLOG_UMQ,
                        "bind dev info size insufficient, tlv_len=%u, need>=%u (hdr %zu + ns %u + seg %u)\n",
                        info_tlv_head->len, UB_BIND_DEV_INFO_TOTAL_LEN(bind_info->dev_info),
                        sizeof(umq_ub_bind_dev_info_t), bind_info->dev_info->namespace_len,
                        bind_info->dev_info->seg_size);
                    return -UMQ_ERR_EINVAL;
                }
                size_t len = strnlen(bind_info->dev_info->bind_namespace, bind_info->dev_info->namespace_len);
                if (len == bind_info->dev_info->namespace_len) {
                    UMQ_VLOG_ERR(VLOG_UMQ, "bind dev info namespace not be null-terminated\n");
                    return -UMQ_ERR_EINVAL;
                }
                break;
            case UMQ_UB_BIND_INFO_TYPE_QUEUE:
                if (info_tlv_head->len < (uint32_t)sizeof(umq_ub_bind_queue_info_t)) {
                    UMQ_VLOG_ERR(VLOG_UMQ, "bind queue info size %u insufficient\n", info_tlv_head->len);
                    return -UMQ_ERR_EINVAL;
                }
                bind_info->queue_info = (umq_ub_bind_queue_info_t *)(uintptr_t)info_tlv_head->value;
                if (bind_info->queue_info->rjetty_size < sizeof(urma_rjetty_t) ||
                    info_tlv_head->len < (sizeof(umq_ub_bind_queue_info_t) + bind_info->queue_info->rjetty_size)) {
                    UMQ_VLOG_ERR(VLOG_UMQ, "bind queue info size insufficient, tlv_len: %u, rjetty_size: %u, "
                        "min rjetty size: %zu\n", info_tlv_head->len, bind_info->queue_info->rjetty_size,
                        sizeof(urma_rjetty_t));
                    return -UMQ_ERR_EINVAL;
                }
                break;
            case UMQ_UB_BIND_INFO_TYPE_FC:
                if (info_tlv_head->len < (uint32_t)sizeof(umq_ub_bind_fc_info_t)) {
                    UMQ_VLOG_ERR(VLOG_UMQ, "bind flow control info size %u insufficient\n", info_tlv_head->len);
                    return -UMQ_ERR_EINVAL;
                }
                bind_info->fc_info = (umq_ub_bind_fc_info_t *)(uintptr_t)info_tlv_head->value;
                if (info_tlv_head->len < (sizeof(umq_ub_bind_fc_info_t) + bind_info->fc_info->rjetty_size)) {
                    UMQ_VLOG_ERR(VLOG_UMQ, "bind flow control info size insufficient, size: %u, rjetty_size: %u\n",
                        info_tlv_head->len, bind_info->fc_info->rjetty_size);
                    return -UMQ_ERR_EINVAL;
                }
                break;
            default:
                UMQ_VLOG_WARN(VLOG_UMQ, "unknown type %u\n", info_tlv_head->type);
                break;
        }

        left_info_size -= urpc_tlv_get_total_len(info_tlv_head);
        if (left_info_size < (uint32_t)sizeof(urpc_tlv_head_t)) {
            break;
        }
        info_tlv_head = urpc_tlv_get_next_element(info_tlv_head);
        if (info_tlv_head->len > (UINT32_MAX - (uint32_t)sizeof(urpc_tlv_head_t))) {
            UMQ_VLOG_ERR(VLOG_UMQ, "bind info size %u exceeds the maximum value\n", info_tlv_head->len);
            return -UMQ_ERR_EINVAL;
        }
    }
    return UMQ_SUCCESS;
}

int umq_modify_ubq_to_err(ub_queue_t *queue, umq_io_direction_t direction, ub_queue_jetty_index_t jetty_idx)
{
    urma_status_t urma_status = URMA_EINVAL;
    if (!is_umq_ub_logic_queue(queue->create_flag) && (direction == UMQ_IO_ALL || direction == UMQ_IO_TX)) {
        urma_jetty_attr_t jetty_attr = {
            .mask = JETTY_STATE,
            .state = URMA_JETTY_STATE_ERROR,
        };
        urma_status = umq_symbol_urma()->urma_modify_jetty(queue->jetty[jetty_idx], &jetty_attr);
        if (urma_status != URMA_SUCCESS) {
            UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "eid: " EID_FMT ", jetty_id: %u, urma_modify_jetty to "
                "URMA_JETTY_STATE_ERROR failed, status: %d\n",  EID_ARGS(queue->jetty[jetty_idx]->jetty_id.eid),
                queue->jetty[jetty_idx]->jetty_id.id, (int)urma_status);
        }
    }

    if (!is_umq_ub_logic_queue(queue->create_flag) && (direction == UMQ_IO_ALL || direction == UMQ_IO_RX)) {
        urma_jfr_attr_t jfr_attr = {
            .mask = JETTY_STATE,
            .state = URMA_JFR_STATE_ERROR,
        };
        ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
        urma_status = umq_symbol_urma()->urma_modify_jfr(qcfg->jfr_ctx[jetty_idx]->jfr, &jfr_attr);
        if (urma_status != URMA_SUCCESS) {
            UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "eid: " EID_FMT ", jetty_id: %u, urma_modify_jfr to URMA_JFR_STATE_ERROR"
                " failed, status: %d\n", EID_ARGS(queue->jetty[jetty_idx]->jetty_id.eid),
                queue->jetty[jetty_idx]->jetty_id.id, (int)urma_status);
        }
    }

    queue->state = QUEUE_STATE_ERR;
    return umq_status_convert(urma_status);
}

static int umq_find_ub_dev_by_ip_addr(umq_dev_assign_t *dev_info, umq_ub_raw_dev_t *out)
{
    const char *ip_addr =
        dev_info->assign_mode == UMQ_DEV_ASSIGN_MODE_IPV4 ? dev_info->ipv4.ip_addr : dev_info->ipv6.ip_addr;
    umq_eid_t eid;
    int ret = umq_symbol_urma()->urma_str_to_eid(ip_addr, (urma_eid_t *)(uintptr_t)&eid);
    if (ret != UMQ_SUCCESS) {
        UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "urma_str_to_eid for format ip addr to eid failed, ip_addr %s, status: %d\n",
            ip_addr, ret);
        return ret;
    }
    return umq_ub_dev_lookup_by_eid(&eid, out);
}

int umq_ub_get_urma_dev(umq_dev_assign_t *dev_info, urma_device_t **urma_dev, umq_eid_t *eid, uint32_t *eid_index)
{
    int ret;
    umq_ub_raw_dev_t out;
    if (dev_info->assign_mode == UMQ_DEV_ASSIGN_MODE_DEV) {
        ret = umq_ub_dev_lookup_by_name(dev_info->dev.dev_name, dev_info->dev.eid_idx, &out);
    } else if (dev_info->assign_mode == UMQ_DEV_ASSIGN_MODE_EID) {
        ret = umq_ub_dev_lookup_by_eid(&dev_info->eid.eid, &out);
    } else if (dev_info->assign_mode == UMQ_DEV_ASSIGN_MODE_IPV4 ||
               dev_info->assign_mode == UMQ_DEV_ASSIGN_MODE_IPV6) {
        ret = umq_find_ub_dev_by_ip_addr(dev_info, &out);
    } else {
        ret = -UMQ_ERR_EINVAL;
        UMQ_VLOG_ERR(VLOG_UMQ, "assign mode: %u not supported\n", dev_info->assign_mode);
    }

    if (ret != UMQ_SUCCESS) {
        return ret;
    }

    *urma_dev = out.urma_dev;
    *eid = out.eid;
    *eid_index = out.eid_index;

    return UMQ_SUCCESS;
}

int umq_ub_create_urma_ctx(urma_device_t *urma_dev, uint32_t eid_index, umq_ub_ctx_t *ub_ctx)
{
    urma_device_attr_t dev_attr;
    urma_status_t status = umq_symbol_urma()->urma_query_device(urma_dev, &dev_attr);
    if (status != URMA_SUCCESS) {
        UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "urma_query_device failed, device name: %s, status: %d\n", urma_dev->name,
            (int)status);
        return umq_status_convert(status);
    }
    ub_ctx->dev_attr = dev_attr;

    ub_ctx->urma_ctx = umq_symbol_urma()->urma_create_context(urma_dev, eid_index);
    if (ub_ctx->urma_ctx == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "urma_create_context failed, errno: %d\n", errno);
        return -UMQ_ERR_ENODEV;
    }

    // bonding device should set URMA_AGGR_MODE_ACTIVE_BACKUP mode
    if (is_umq_ub_bonding_dev(urma_dev->name)) {
        bondp_set_bonding_mode_in_t bond_in = {
            .bonding_mode = BONDP_BONDING_MODE_ACTIVE_BACKUP,
            .bonding_level = BONDP_BONDING_LEVEL_PORT,
        };
        urma_user_ctl_in_t in = {
            .addr = (uint64_t)(uintptr_t)&bond_in,
            .len = sizeof(bond_in),
            .opcode = BONDP_USER_CTL_SET_BONDING_MODE};
        urma_user_ctl_out_t out = {0};
        status = umq_symbol_urma()->urma_user_ctl(ub_ctx->urma_ctx, &in, &out);
        if (status != URMA_SUCCESS) {
            UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "urma_user_ctl for %s setting active/backup failed, status:%d\n",
                         urma_dev->name, (int)status);
            goto DEL_CTX;
        }
        in.addr = 0;
        in.len = 0;
        in.opcode = BONDP_USER_CTL_DISABLE_MSN;
        status = umq_symbol_urma()->urma_user_ctl(ub_ctx->urma_ctx, &in, &out);
        if (status != URMA_SUCCESS) {
            UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "urma_user_ctl for %s setting disable msn failed, status:%d\n",
                         urma_dev->name, (int)status);
            goto DEL_CTX;
        }

        bondp_set_ctx_cfg_in_t cfg = {
            .mask = BONDP_CTX_CFG_ENABLE_RNR_RETRY,
            .enable_rnr_retry = true,
        };
        in.addr = (uint64_t)(uintptr_t)&cfg;
        in.len = sizeof(cfg);
        in.opcode = BONDP_USER_CTL_SET_CTX_CFG;
        status = umq_symbol_urma()->urma_user_ctl(ub_ctx->urma_ctx, &in, &out);
        if (status != URMA_SUCCESS) {
            UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "urma_user_ctl for %s setting enable rnr retry failed, status:%d\n",
                         urma_dev->name, (int)status);
            goto DEL_CTX;
        }
    }

    ub_ctx->token_id = umq_symbol_urma()->urma_alloc_token_id(ub_ctx->urma_ctx);
    if (ub_ctx->token_id == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "urma_alloc_token_id failed, errno: %d\n", errno);
        status = URMA_ENOMEM;
        goto DEL_CTX;
    }

    return UMQ_SUCCESS;

DEL_CTX:
    umq_symbol_urma()->urma_delete_context(ub_ctx->urma_ctx);
    ub_ctx->urma_ctx = NULL;

    return umq_status_convert(status);
}

/* failure does not affect normal functionality */
bool umq_ub_config_bonding_port(umq_ub_ctx_t *dev_ctx, ub_queue_cfg_t *qcfg)
{
    if (qcfg->used_port == NULL || qcfg->used_port_num == 0 ||
        !is_umq_ub_bonding_dev(dev_ctx->urma_ctx->dev->name)) {
        return false;
    }

    if (__atomic_load_n(&dev_ctx->is_bonding_port_configured, __ATOMIC_ACQUIRE)) {
        return false;
    }

    bool expected = false;
    if (!__atomic_compare_exchange_n(&dev_ctx->is_bonding_port_configured, &expected, true,
        false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return false;
    }

    bondp_set_bonding_port_in_t bond_in = {
        .port_ids = qcfg->used_port,
        .port_count = qcfg->used_port_num,
    };
    urma_user_ctl_in_t in = {
        .addr = (uint64_t)(uintptr_t)&bond_in,
        .len = sizeof(bond_in),
        .opcode = BONDP_USER_CTL_SET_BONDING_PORT,
    };
    urma_user_ctl_out_t out = {0};
    urma_status_t status = umq_symbol_urma()->urma_user_ctl(dev_ctx->urma_ctx, &in, &out);
    if (status != URMA_SUCCESS) {
        UMQ_LIMIT_VLOG_WARN(VLOG_UMQ_URMA_API, "urma_user_ctl set bonding port for device %s failed, status: %d\n",
            dev_ctx->urma_ctx->dev->name, (int)status);
    }

    return true;
}

int umq_ub_delete_urma_ctx(umq_ub_ctx_t *ub_ctx)
{
    if (ub_ctx == NULL || ub_ctx->urma_ctx == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "invalid parameter\n");
        return -UMQ_ERR_EINVAL;
    }

    urma_status_t urma_status;
    if (ub_ctx->token_id != NULL) {
        urma_status = umq_symbol_urma()->urma_free_token_id(ub_ctx->token_id);
        if (urma_status != URMA_SUCCESS) {
            UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "urma_free_token_id failed, status: %d\n", (int)urma_status);
        }
        ub_ctx->token_id = NULL;
    }

    urma_status = umq_symbol_urma()->urma_delete_context(ub_ctx->urma_ctx);
    if (urma_status != URMA_SUCCESS) {
        UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "urma_delete_context failed, status: %d\n", (int)urma_status);
        return umq_status_convert(urma_status);
    }

    ub_ctx->urma_ctx = NULL;
    return UMQ_SUCCESS;
}

umq_ub_ctx_t *umq_ub_get_ub_ctx_by_dev_info(umq_ub_ctx_t *ub_ctx_list, uint32_t ub_ctx_cnt, umq_dev_assign_t *dev_info)
{
    umq_ub_ctx_t *ub_ctx = NULL;
    urma_device_t *urma_dev;
    umq_dev_assign_t eid_dev_info = {.assign_mode = UMQ_DEV_ASSIGN_MODE_EID};
    uint32_t eid_index = 0;

    // get ub dev eid
    if (dev_info->assign_mode != UMQ_DEV_ASSIGN_MODE_EID) {
        int ret = umq_ub_get_urma_dev(dev_info, &urma_dev, &eid_dev_info.eid.eid, &eid_index);
        if (ret != UMQ_SUCCESS) {
            char dev_str[UMQ_UB_DEV_STR_LENGTH] = {0};
            (void)umq_ub_dev_str_get(dev_info, dev_str, UMQ_UB_DEV_STR_LENGTH);
            UMQ_VLOG_ERR(VLOG_UMQ, "failed to get urma_dev: %s, status: %d\n", dev_str, ret);
            return NULL;
        }
    } else {
        eid_dev_info.eid.eid = dev_info->eid.eid;
    }

    for (uint32_t i = 0; i < ub_ctx_cnt; i++) {
        if (ub_ctx_list[i].trans_info.dev_info.assign_mode == eid_dev_info.assign_mode &&
            memcmp(&ub_ctx_list[i].trans_info.dev_info.eid.eid, &eid_dev_info.eid.eid, sizeof(umq_eid_t)) == 0) {
            ub_ctx = &ub_ctx_list[i];
            break;
        }
    }
    return ub_ctx;
}

remote_imported_tseg_info_t *umq_ub_ctx_imported_info_create(void)
{
    remote_imported_tseg_info_t *remote_imported_tseg_info =
        (remote_imported_tseg_info_t *)calloc(1, sizeof(remote_imported_tseg_info_t));
    if (remote_imported_tseg_info == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "calloc imported info failed\n");
        return NULL;
    }

    int ret = urpc_hmap_init(&remote_imported_tseg_info->remote_eid_table, UMQ_UB_MAX_REMOTE_EID_NUM);
    if (ret != UMQ_SUCCESS) {
        UMQ_VLOG_ERR(VLOG_UMQ, "remote eid map init failed, status: %d\n", ret);
        goto FREE_INFO;
    }

    remote_imported_tseg_info->remote_eid_table_lock = util_mutex_lock_create(UTIL_MUTEX_ATTR_EXCLUSIVE);
    if (remote_imported_tseg_info->remote_eid_table_lock == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "remote eid_id_table mutex create failed\n");
        goto REMOTE_EID_MAP_UNINIT;
    }
    return remote_imported_tseg_info;

REMOTE_EID_MAP_UNINIT:
    urpc_hmap_uninit(&remote_imported_tseg_info->remote_eid_table);

FREE_INFO:
    free(remote_imported_tseg_info);
    return NULL;
}

void umq_ub_ctx_imported_info_destroy(umq_ub_ctx_t *ub_ctx)
{
    if (ub_ctx == NULL || ub_ctx->remote_imported_info == NULL) {
        return;
    }

    remote_imported_tseg_info_t *remote_imported_tseg_info = ub_ctx->remote_imported_info;
    remote_eid_hmap_node_t *cur = NULL;
    remote_eid_hmap_node_t *next = NULL;
    URPC_HMAP_FOR_EACH_SAFE(cur, next, node, &remote_imported_tseg_info->remote_eid_table) {
        urpc_hmap_remove(&remote_imported_tseg_info->remote_eid_table, &cur->node);
        umq_ub_eid_node_destroy(cur);
    }
    (void)util_mutex_lock_destroy(remote_imported_tseg_info->remote_eid_table_lock);
    remote_imported_tseg_info->remote_eid_table_lock = NULL;
    urpc_hmap_uninit(&remote_imported_tseg_info->remote_eid_table);
    free(ub_ctx->remote_imported_info);
    ub_ctx->remote_imported_info = NULL;
}

urma_jetty_t *umq_create_jetty(ub_queue_t *queue, umq_ub_ctx_t *dev_ctx, umq_create_jetty_config_t *config)
{
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    bondp_jetty_cfg_t bondp_jetty_cfg = {
        .base = {
            .jfs_cfg = {
                .flag.bs.order_type = qcfg->order_type,
                .trans_mode = qcfg->tp_mode,
                .depth = config->jetty_idx == UB_QUEUE_JETTY_IO ? qcfg->tx_depth : UMQ_UB_FLOW_CONTORL_JETTY_DEPTH,
                .priority = qcfg->priority,
                .max_sge = qcfg->max_tx_sge,
                .max_rsge = 1,
                .max_inline_data = 0,
                .jfc = config->jfs_jfc,
                .rnr_retry = qcfg->rnr_retry,
                .err_timeout = qcfg->err_timeout,
            },
            .id = 0,
        },
        .port_ids = config->used_port,
        .port_count = config->used_port_num,
    };
    bondp_jetty_cfg.base.flag.bs.share_jfr = true;
    bondp_jetty_cfg.base.flag.bs.has_drv_ext = ((queue->create_flag & UMQ_CREATE_FLAG_USED_PORTS) != 0);
    bondp_jetty_cfg.base.shared.jfr = qcfg->jfr_ctx[config->jetty_idx]->jfr;

    uint64_t start_timestamp = umq_perf_get_start_timestamp();
    urma_jetty_t *jetty = umq_symbol_urma()->urma_create_jetty(dev_ctx->urma_ctx, &bondp_jetty_cfg.base);
    umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_CREATE_JETTY, start_timestamp);
    if (jetty == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "urma_create_jetty failed,%s errno: %d\n", config->port_str, errno);
        return NULL;
    }
    return jetty;
}

static urma_transport_mode_t umq_tp_mode_convert_to_urma(umq_tp_mode_t tp_mode)
{
    switch (tp_mode) {
        case UMQ_TM_RC:
            return URMA_TM_RC;
        case UMQ_TM_RM:
            return URMA_TM_RM;
        case UMQ_TM_UM:
            return URMA_TM_UM;
        default:
            return URMA_TM_RM;
    };
}

static urma_tp_type_t umq_tp_type_convert_to_urma(umq_tp_type_t tp_type)
{
    switch (tp_type) {
        case UMQ_TP_TYPE_RTP:
            return URMA_RTP;
        case UMQ_TP_TYPE_CTP:
            return URMA_CTP;
        case UMQ_TP_TYPE_UTP:
            return URMA_UTP;
        default:
            return URMA_CTP;
    };
}

static umq_tp_type_t umq_tp_type_get(union urma_tp_type_en tp_type)
{
    if (tp_type.bs.rtp == 1 && tp_type.bs.ctp == 0 && tp_type.bs.utp == 0) {
        return UMQ_TP_TYPE_RTP;
    }
    if (tp_type.bs.rtp == 0 && tp_type.bs.ctp == 1 && tp_type.bs.utp == 0) {
        return UMQ_TP_TYPE_CTP;
    }
    if (tp_type.bs.rtp == 0 && tp_type.bs.ctp == 0 && tp_type.bs.utp == 1) {
        return UMQ_TP_TYPE_UTP;
    }
    return UMQ_TP_TYPE_MAX;
}

static int umq_default_priority_get(umq_ub_ctx_t *dev_ctx, umq_tp_type_t actual_tp_type)
{
    for (int i = 0; i < URMA_MAX_PRIORITY_CNT; i++) {
        umq_tp_type_t tp_type = umq_tp_type_get(dev_ctx->dev_attr.dev_cap.priority_info[i].tp_type);
        if (tp_type == actual_tp_type) {
            return i;
        }
    }
    return UMQ_FAIL;
}

int umq_bondp_port_id_set(umq_used_ports_t *used_ports, bondp_port_id_t *used_port, uint8_t used_port_num)
{
    if (used_ports->num > used_port_num) {
        UMQ_VLOG_ERR(VLOG_UMQ, "insufficient used port buf, used_port_num %u, expected %u\n",
            used_port_num, used_ports->num);
        return -UMQ_ERR_EINVAL;
    }

    for (uint8_t i = 0; i < used_ports->num; i++) {
        for (uint8_t j = i + 1; j < used_ports->num; j++) {
            if (used_ports->port[i].bs.chip_id == used_ports->port[j].bs.chip_id &&
                used_ports->port[i].bs.die_id == used_ports->port[j].bs.die_id &&
                used_ports->port[i].bs.port_idx == used_ports->port[j].bs.port_idx) {
                UMQ_VLOG_ERR(VLOG_UMQ, "chip_id %d, die_id %d, port_idx %d are duplicated\n",
                    used_ports->port[i].bs.chip_id, used_ports->port[i].bs.die_id,
                    used_ports->port[i].bs.port_idx);
                return -UMQ_ERR_EINVAL;
            }
        }

        (void)umq_bondp_port_id_from_umq(&used_ports->port[i], &used_port[i]);
    }
    return UMQ_SUCCESS;
}

static int umq_create_flag_validate(uint32_t create_flag)
{
    if (is_umq_ub_main_queue(create_flag) && is_umq_ub_sub_queue(create_flag)) {
        UMQ_VLOG_ERR(VLOG_UMQ, "queue create_flag[%u] is invalid, main_umq and sub_umq are conflicting\n",
                     create_flag);
        return -UMQ_ERR_EINVAL;
    }

    if (is_umq_ub_share_transport(create_flag) && !is_umq_ub_share_rq(create_flag) &&
        !is_umq_ub_main_queue(create_flag)) {
        UMQ_VLOG_ERR(VLOG_UMQ, "queue create_flag[%u] is invalid, SHARED_TRANSPORT requires SHARE_RQ\n",
                     create_flag);
        return -UMQ_ERR_EINVAL;
    }

    if (!is_umq_ub_logic_queue(create_flag) &&
        ((is_umq_ub_share_rq(create_flag) && !is_umq_ub_sub_queue(create_flag)) ||
        (!is_umq_ub_share_rq(create_flag) && is_umq_ub_sub_queue(create_flag)))) {
        UMQ_VLOG_ERR(VLOG_UMQ, "queue create_flag[%u] is invalid, share_rq_umqh and sub_umq should be combined\n",
                     create_flag);
        return -UMQ_ERR_EINVAL;
    }

    return UMQ_SUCCESS;
}

static int umq_share_rq_validate(umq_ub_ctx_t *dev_ctx, umq_create_option_t *option)
{
    if ((option->create_flag & UMQ_CREATE_FLAG_SHARE_RQ) == 0) {
        return UMQ_SUCCESS;
    }

    if (option->share_rq_umqh == UMQ_INVALID_HANDLE) {
        UMQ_VLOG_ERR(VLOG_UMQ, "share_rq_umqh is invalid\n");
        return -UMQ_ERR_EINVAL;
    }

    ub_queue_t *share_rq = (ub_queue_t *)(uintptr_t)option->share_rq_umqh;
    if (share_rq == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "share_rq_umqh is invalid\n");
        return -UMQ_ERR_EINVAL;
    }

    if (!is_umq_ub_main_queue(share_rq->create_flag)) {
        UMQ_VLOG_ERR(VLOG_UMQ, "only main umq can be used as share_rq\n");
        return -UMQ_ERR_EINVAL;
    }

    if (is_umq_ub_share_transport(option->create_flag) && !is_umq_ub_share_transport(share_rq->create_flag)) {
        UMQ_VLOG_ERR(VLOG_UMQ, "creating_queue has SHARE_TRANSPORT, but share_rq does not have SHARE_TRANSPORT\n");
        return -UMQ_ERR_EINVAL;
    }

    if (share_rq->state == QUEUE_STATE_ERR) {
        UMQ_VLOG_ERR(VLOG_UMQ, "share_rq state is invalid\n");
        return -UMQ_ERR_EINVAL;
    }

    if (share_rq->create_flag & UMQ_CREATE_FLAG_SUB_UMQ) {
        UMQ_VLOG_ERR(VLOG_UMQ, "sub umq cannot be used as share_rq\n");
        return -UMQ_ERR_EINVAL;
    }

    if (umq_ub_queue_cfg_get(share_rq)->dev_ctx != dev_ctx) {
        UMQ_VLOG_ERR(VLOG_UMQ, "dev_ctx of share_rq and creating_queue is different\n");
        return -UMQ_ERR_EINVAL;
    }

    return UMQ_SUCCESS;
}

int check_and_set_param(umq_ub_ctx_t *dev_ctx, umq_create_option_t *option, ub_queue_t *queue)
{
    if (umq_create_flag_validate(option->create_flag) != UMQ_SUCCESS) {
        return -UMQ_ERR_EINVAL;
    }

    if ((option->create_flag & UMQ_CREATE_FLAG_SHARE_RQ) != 0) {
        if (umq_share_rq_validate(dev_ctx, option) != UMQ_SUCCESS) {
            return -UMQ_ERR_EINVAL;
        }

        queue->share_rq_umqh = option->share_rq_umqh;
    }

    if ((option->create_flag & UMQ_CREATE_FLAG_UMQ_CTX) != 0) {
        queue->umq_ctx = option->umq_ctx;
    }

    queue->create_flag = option->create_flag;
    queue->mode = option->trans_mode;

    if (is_umq_ub_logic_queue(option->create_flag)) {
        // logic umq borrows share_rq's cfg; dev_ctx is already there, do not write
        queue->remote_rx_buf_size = max_msg_size_get(queue);
        return UMQ_SUCCESS;
    }

    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    qcfg->dev_ctx = dev_ctx;
    if (option->create_flag & UMQ_CREATE_FLAG_TP_TYPE) {
        qcfg->tp_type = umq_tp_type_convert_to_urma(option->tp_type);
    } else {
        qcfg->tp_type = umq_tp_type_convert_to_urma(UMQ_TP_TYPE_CTP);
    }
    if (qcfg->tp_type == URMA_CTP && umq_buf_size_pow_small() != UMQ_QBUF_SIZE_POW_4K) {
        UMQ_VLOG_ERR(VLOG_UMQ, "ctp type only support 4K block size, current block size is %u\n", umq_buf_size_small());
        return -UMQ_ERR_EINVAL;
    }

    uint32_t max_msg_size = max_msg_size_get(queue);
    queue->remote_rx_buf_size = max_msg_size;
    if (option->create_flag & UMQ_CREATE_FLAG_RX_BUF_SIZE) {
        if (option->rx_buf_size > max_msg_size) {
            UMQ_VLOG_ERR(VLOG_UMQ, "rx buf size [%u] exceed max buf size [%u]\n", option->rx_buf_size, max_msg_size);
            return -UMQ_ERR_EINVAL;
        }
        qcfg->rx_buf_size = option->rx_buf_size;
    } else {
        qcfg->rx_buf_size = max_msg_size < UMQ_DEFAULT_BUF_SIZE ? max_msg_size : UMQ_DEFAULT_BUF_SIZE;
    }
    if (option->create_flag & UMQ_CREATE_FLAG_TX_BUF_SIZE) {
        if (option->tx_buf_size > max_msg_size) {
            UMQ_VLOG_ERR(VLOG_UMQ, "tx buf size [%u] exceed max buf size [%u]\n", option->tx_buf_size, max_msg_size);
            return -UMQ_ERR_EINVAL;
        }
        qcfg->tx_buf_size = option->tx_buf_size;
    } else {
        qcfg->tx_buf_size = max_msg_size < UMQ_DEFAULT_BUF_SIZE ? max_msg_size : UMQ_DEFAULT_BUF_SIZE;
    }

    uint32_t min_dev_rx = dev_ctx->dev_attr.dev_cap.max_jfr_depth < dev_ctx->dev_attr.dev_cap.max_jfc_depth ?
        dev_ctx->dev_attr.dev_cap.max_jfr_depth : dev_ctx->dev_attr.dev_cap.max_jfc_depth;
    if (option->create_flag & UMQ_CREATE_FLAG_RX_DEPTH) {
        if (option->rx_depth > min_dev_rx) {
            UMQ_VLOG_ERR(VLOG_UMQ, "rx depth [%u] exceed max depth [%u]\n", option->rx_depth, min_dev_rx);
            return -UMQ_ERR_EINVAL;
        }
        qcfg->rx_depth = option->rx_depth;
    } else {
        qcfg->rx_depth = min_dev_rx < UMQ_DEFAULT_RX_DEPTH ? min_dev_rx : UMQ_DEFAULT_RX_DEPTH;
    }

    if (UMQ_UB_ENABLE_SHARE_FC_JFR && is_umq_ub_main_queue(option->create_flag)) {
        qcfg->fc_rx_depth = min_dev_rx;
    } else {
        qcfg->fc_rx_depth = UMQ_UB_FLOW_CONTORL_JETTY_DEPTH;
    }

    // tx flush_done consumes one tx_cqe
    uint32_t min_dev_tx = dev_ctx->dev_attr.dev_cap.max_jfs_depth < dev_ctx->dev_attr.dev_cap.max_jfc_depth - 1 ?
        dev_ctx->dev_attr.dev_cap.max_jfs_depth : dev_ctx->dev_attr.dev_cap.max_jfc_depth - 1;
    if (option->create_flag & UMQ_CREATE_FLAG_TX_DEPTH) {
        if (option->tx_depth > min_dev_tx) {
            UMQ_VLOG_ERR(VLOG_UMQ, "tx depth [%u] exceed max depth [%u]\n", option->tx_depth, min_dev_tx);
            return -UMQ_ERR_EINVAL;
        }
        qcfg->tx_depth = option->tx_depth;
    } else {
        qcfg->tx_depth = min_dev_tx < UMQ_DEFAULT_TX_DEPTH ? min_dev_tx : UMQ_DEFAULT_TX_DEPTH;
    }

    // Jetty pool is process-wide and shared by all main+share_transport umqs; each main umq feeds jetty pool
    // nodes whose jfs depth derives from queue->tx_depth. To keep shared nodes consistent across main umqs,
    // tx_depth and tx_buf_size must match the baseline set by the first such umq; mismatch is a hard error.
    if (is_umq_ub_main_queue(option->create_flag) && is_umq_ub_share_transport(option->create_flag) &&
        umq_ub_jetty_pool_align_tx(qcfg->tx_depth, qcfg->tx_buf_size) != UMQ_SUCCESS) {
            return -UMQ_ERR_EINVAL;
    }

    if ((dev_ctx->feature & UMQ_FEATURE_ENABLE_FLOW_CONTROL) != 0 &&
        (qcfg->tx_depth > UINT16_MAX || (qcfg->rx_depth > UINT16_MAX))) {
        UMQ_VLOG_ERR(VLOG_UMQ, "queue tx depth %u, rx depth %u exceed %u\n", qcfg->tx_depth,
            qcfg->rx_depth, UINT16_MAX);
        return -UMQ_ERR_EINVAL;
    }
    if (option->create_flag & UMQ_CREATE_FLAG_QUEUE_MODE) {
        if (option->mode < 0 || option->mode >= UMQ_MODE_MAX) {
            UMQ_VLOG_ERR(VLOG_UMQ, "queue mode[%u] is invalid\n", option->mode);
            return -UMQ_ERR_EINVAL;
        }
        qcfg->mode = option->mode;
    }

    if (option->create_flag & UMQ_CREATE_FLAG_TP_MODE) {
        if (option->tp_mode > UMQ_TM_RM) {
            UMQ_VLOG_ERR(VLOG_UMQ, "tp_mode[%u] is invalid\n", option->tp_mode);
            return -UMQ_ERR_EINVAL;
        }
        qcfg->tp_mode = umq_tp_mode_convert_to_urma(option->tp_mode);
    } else {
        qcfg->tp_mode = umq_tp_mode_convert_to_urma(UMQ_TM_RM);
    }
    if (qcfg->tp_mode == URMA_TM_RC && qcfg->tp_type == URMA_CTP) {
        UMQ_VLOG_ERR(VLOG_UMQ, "the combination of tp_mode rc and tp_type ctp is not supported\n");
        return -UMQ_ERR_EINVAL;
    }

    if (is_umq_ub_share_transport(option->create_flag) && qcfg->tp_mode != URMA_TM_RM) {
        UMQ_VLOG_ERR(VLOG_UMQ, "queue create_flag[%u] is invalid, SHARED_TRANSPORT requires tp_mode RM\n",
                     option->create_flag);
        return -UMQ_ERR_EINVAL;
    }

    umq_tp_type_t actual_tp_type = (option->create_flag & UMQ_CREATE_FLAG_TP_TYPE) != 0 ?
        option->tp_type : UMQ_TP_TYPE_CTP;
    if (option->create_flag & UMQ_CREATE_FLAG_PRIORITY) {
        if (option->priority > URMA_MAX_PRIORITY) {
            UMQ_VLOG_ERR(VLOG_UMQ, "priority[%u] is invalid\n", option->priority);
            return -UMQ_ERR_EINVAL;
        }
        umq_tp_type_t tp_type = umq_tp_type_get(dev_ctx->dev_attr.dev_cap.priority_info[option->priority].tp_type);
        if (tp_type != actual_tp_type) {
            UMQ_VLOG_ERR(VLOG_UMQ, "priority[%u] is invalid, associated tp_type is %s, actual tp_type is %s\n",
                option->priority, g_umq_ub_tp_type_str[tp_type], g_umq_ub_tp_type_str[actual_tp_type]);
            return -UMQ_ERR_EINVAL;
        }
        qcfg->priority = option->priority;
    } else {
        int ret = umq_default_priority_get(dev_ctx, actual_tp_type);
        if (ret < 0) {
            UMQ_VLOG_ERR(VLOG_UMQ, "there is no priority for tp_type %s\n", g_umq_ub_tp_type_str[actual_tp_type]);
            return -UMQ_ERR_EINVAL;
        }
        qcfg->priority = (uint8_t)ret;
    }

    if ((option->create_flag & UMQ_CREATE_FLAG_USED_PORTS) != 0) {
        if (option->used_ports.num == 0 || option->used_ports.port == NULL) {
            UMQ_VLOG_ERR(VLOG_UMQ, "queue used ports param is invalid, used_ports num %d\n",
                         option->used_ports.num);
            return -UMQ_ERR_EINVAL;
        }
        // used_ports only support bonding_dev
        if (!is_umq_ub_bonding_dev(dev_ctx->urma_ctx->dev->name)) {
            UMQ_VLOG_ERR(VLOG_UMQ, "queue used ports only support bonding device, %s not support\n",
                         dev_ctx->urma_ctx->dev->name);
            return -UMQ_ERR_EINVAL;
        }

        qcfg->used_port_num = option->used_ports.num;
        qcfg->used_port = calloc(option->used_ports.num, sizeof(bondp_port_id_t));
        if (qcfg->used_port == NULL) {
            UMQ_VLOG_ERR(VLOG_UMQ, "queue used ports malloc failed, used_ports num %d\n",
                         option->used_ports.num);
            return -UMQ_ERR_ENOMEM;
        }

        if (umq_bondp_port_id_set(&option->used_ports, qcfg->used_port, qcfg->used_port_num) != UMQ_SUCCESS) {
            free(qcfg->used_port);
            qcfg->used_port = NULL;
            return -UMQ_ERR_EINVAL;
        }
    } else if (is_umq_ub_bonding_dev(dev_ctx->urma_ctx->dev->name)) {
        UMQ_VLOG_ERR(VLOG_UMQ, "bonding device must set UMQ_CREATE_FLAG_USED_PORTS flag\n");
        return -UMQ_ERR_EINVAL;
    }

    qcfg->max_rx_sge = dev_ctx->dev_attr.dev_cap.max_jfr_sge < UMQ_MAX_SGE_NUM ?
                       dev_ctx->dev_attr.dev_cap.max_jfr_sge : UMQ_MAX_SGE_NUM;
    qcfg->max_tx_sge = dev_ctx->dev_attr.dev_cap.max_jfs_sge < UMQ_MAX_SGE_NUM ?
                       dev_ctx->dev_attr.dev_cap.max_jfs_sge : UMQ_MAX_SGE_NUM;
    qcfg->err_timeout = DEFAULT_ERR_TIMEOUT;
    qcfg->rnr_retry = DEFAULT_RNR_RETRY;
    qcfg->min_rnr_timer = DEFAULT_MIN_RNR_TIMER;
    qcfg->order_type = URMA_DEF_ORDER;

    if ((option->create_flag & UMQ_CREATE_FLAG_SHARE_RQ) != 0) {
        ub_queue_t *share_rq = (ub_queue_t *)(uintptr_t)option->share_rq_umqh;
        if (share_rq_param_reset(queue, share_rq) != UMQ_SUCCESS) {
            goto FREE_USED_PORT;
        }
    }

    return UMQ_SUCCESS;

FREE_USED_PORT:
    if (qcfg->used_port != NULL) {
        free(qcfg->used_port);
        qcfg->used_port = NULL;
    }

    return -UMQ_ERR_EINVAL;
}

int share_rq_param_reset(ub_queue_t *queue, ub_queue_t *share_rq)
{
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    ub_queue_cfg_t *share_qcfg = share_rq->cfg;
    if (queue->create_flag & UMQ_CREATE_FLAG_RX_BUF_SIZE) {
        if (share_qcfg->rx_buf_size != qcfg->rx_buf_size) {
            UMQ_VLOG_ERR(VLOG_UMQ, "share_rq rx_buf_size %u and creating_queue rx_buf_size %u is different\n",
                share_qcfg->rx_buf_size, qcfg->rx_buf_size);
            goto ERR;
        }
    } else {
        qcfg->rx_buf_size = share_qcfg->rx_buf_size;
    }
    if (queue->create_flag & UMQ_CREATE_FLAG_TX_BUF_SIZE) {
        if (share_qcfg->tx_buf_size != qcfg->tx_buf_size) {
            UMQ_VLOG_ERR(VLOG_UMQ, "share_rq tx_buf_size %u and creating_queue tx_buf_size %u is different\n",
                share_qcfg->tx_buf_size, qcfg->tx_buf_size);
            goto ERR;
        }
    } else {
        qcfg->tx_buf_size = share_qcfg->tx_buf_size;
    }
    if (queue->create_flag & UMQ_CREATE_FLAG_RX_DEPTH) {
        if (share_qcfg->rx_depth != qcfg->rx_depth) {
            UMQ_VLOG_ERR(VLOG_UMQ, "share_rq rx_depth %u and creating_queue rx_depth %u is different\n",
                share_qcfg->rx_depth, qcfg->rx_depth);
            goto ERR;
        }
    } else {
        qcfg->rx_depth = share_qcfg->rx_depth;
    }
    if (queue->create_flag & UMQ_CREATE_FLAG_TX_DEPTH) {
        if (share_qcfg->tx_depth != qcfg->tx_depth) {
            UMQ_VLOG_ERR(VLOG_UMQ, "share_rq tx_depth %u and creating_queue tx_depth %u is different\n",
                share_qcfg->tx_depth, qcfg->tx_depth);
            goto ERR;
        }
    } else {
        qcfg->tx_depth = share_qcfg->tx_depth;
    }
    if (queue->create_flag & UMQ_CREATE_FLAG_QUEUE_MODE) {
        if (share_qcfg->mode != qcfg->mode) {
            UMQ_VLOG_ERR(VLOG_UMQ, "share_rq mode %u and creating_queue mode %u is different\n",
                         share_qcfg->mode, qcfg->mode);
            goto ERR;
        }
    } else {
        qcfg->mode = share_qcfg->mode;
    }
    qcfg->rqe_post_factor = share_qcfg->rqe_post_factor;
    return UMQ_SUCCESS;
ERR:
    errno = UMQ_ERR_EINVAL;
    return -UMQ_ERR_EINVAL;
}

int umq_ub_jfr_ctx_destroy(ub_queue_t *queue, ub_queue_jetty_index_t jetty_idx)
{
    int ret = UMQ_SUCCESS;
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    UMQ_VLOG_INFO(VLOG_UMQ, "eid: " EID_FMT ", jfr_id: %u, destroy jfr_ctx\n",
                  EID_ARGS(qcfg->jfr_ctx[jetty_idx]->jfr->jfr_id.eid), qcfg->jfr_ctx[jetty_idx]->jfr->jfr_id.id);
    uint64_t start_timestamp = umq_perf_get_start_timestamp();
    urma_status_t status = umq_symbol_urma()->urma_delete_jfr(qcfg->jfr_ctx[jetty_idx]->jfr);
    umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_DESTROY_JFR, start_timestamp);
    if (status != URMA_SUCCESS) {
        UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "urma_delete_jfr failed, status: %d\n", (int)status);
        ret = -UMQ_ERR_ETEARDOWN_FATAL;
    }

    start_timestamp = umq_perf_get_start_timestamp();
    status = umq_symbol_urma()->urma_delete_jfc(qcfg->jfr_ctx[jetty_idx]->jfr_jfc);
    umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_DESTROY_JFC, start_timestamp);
    if (status != URMA_SUCCESS) {
        UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "urma_delete_jfc failed, status: %d\n", (int)status);
        ret = -UMQ_ERR_ETEARDOWN_FATAL;
    }

    // only delete the jfce of io and the jfce of sub_umq flow control
    if (qcfg->mode == UMQ_MODE_INTERRUPT &&
        (jetty_idx == UB_QUEUE_JETTY_IO || (queue->create_flag & UMQ_CREATE_FLAG_SUB_UMQ) != 0)) {
        start_timestamp = umq_perf_get_start_timestamp();
        status = umq_symbol_urma()->urma_delete_jfce(qcfg->jfr_ctx[jetty_idx]->jfr_jfce);
        umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_DESTROY_JFCE, start_timestamp);
        if (status != URMA_SUCCESS) {
            UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "urma_delete_jfce failed, status: %d\n", (int)status);
            ret = -UMQ_ERR_ETEARDOWN_FATAL;
        }
    }
    if (jetty_idx == UB_QUEUE_JETTY_IO && qcfg->dev_ctx != NULL &&
        (qcfg->dev_ctx->feature & UMQ_FEATURE_ENABLE_FLOW_CONTROL) != 0 &&
        (queue->create_flag & UMQ_CREATE_FLAG_SHARE_RQ) == 0) {
        umq_ub_credit_pending_queue_uninit(&qcfg->jfr_ctx[jetty_idx]->credit.pending_queue);
    }
    rx_buf_ctx_list_uninit(&qcfg->jfr_ctx[jetty_idx]->rx_buf_ctx_list);
    free(qcfg->jfr_ctx[jetty_idx]);
    qcfg->jfr_ctx[jetty_idx] = NULL;
    return ret;
}

int umq_ub_jfr_ctx_put(ub_queue_t *queue, ub_queue_jetty_index_t jetty_idx)
{
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    uint32_t new_value = __atomic_sub_fetch(&qcfg->jfr_ctx[jetty_idx]->ref_cnt, 1, __ATOMIC_ACQ_REL);
    UMQ_VLOG_DEBUG(VLOG_UMQ, "jfr_ctx ref_cnt %u\n", new_value);
    if (new_value > 0) {
        return UMQ_SUCCESS;
    }
    return umq_ub_jfr_ctx_destroy(queue, jetty_idx);
}

static int umq_ub_rqe_post_factor_query(ub_queue_t *queue, umq_ub_ctx_t *dev_ctx, urma_jfr_t *jfr)
{
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    // sub queue is assigned the main queue's rqe_post_factor in function share_rq_param_reset
    if (is_umq_ub_sub_queue(queue->create_flag)) {
        return UMQ_SUCCESS;
    }
    if ((queue->create_flag & UMQ_CREATE_FLAG_USED_PORTS) == 0) {
        qcfg->rqe_post_factor = 1;
        return UMQ_SUCCESS;
    }

    if (!is_umq_ub_main_queue(queue->create_flag)) {
        qcfg->rqe_post_factor = qcfg->used_port_num;
        return UMQ_SUCCESS;
    }

    bondp_query_port_in_t bond_in = {.jfr = jfr};
    bondp_query_port_out_t bond_out;
    urma_user_ctl_in_t in = {
        .addr = (uint64_t)(uintptr_t)&bond_in,
        .len = sizeof(bond_in),
        .opcode = BONDP_USER_CTL_QUERY_PORT,
    };
    urma_user_ctl_out_t out = {.addr = (uint64_t)(uintptr_t)&bond_out, .len = sizeof(bond_out)};
    urma_status_t status = umq_symbol_urma()->urma_user_ctl(dev_ctx->urma_ctx, &in, &out);
    if (status != URMA_SUCCESS) {
        errno = status;
        UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "urma_user_ctl query port for device %s failed, status: %d\n",
                     dev_ctx->urma_ctx->dev->name, (int)status);
        return UMQ_FAIL;
    }

    if (bond_out.active_count > UINT8_MAX) {
        errno = UMQ_ERR_EINVAL;
        UMQ_VLOG_ERR(VLOG_UMQ, "urma_user_ctl query port for device %s failed, active count %u exceed UINT8_MAX\n",
                     dev_ctx->urma_ctx->dev->name, bond_out.active_count);
        return UMQ_FAIL;
    }

    qcfg->rqe_post_factor = bond_out.active_count;
    return UMQ_SUCCESS;
}

jfr_ctx_t *umq_ub_jfr_ctx_create(ub_queue_t *queue, umq_ub_ctx_t *dev_ctx, ub_queue_jetty_index_t jetty_idx)
{
    uint64_t start_timestamp;
    bool enable_token = (dev_ctx->feature & UMQ_FEATURE_ENABLE_TOKEN_POLICY) != 0;
    uint32_t jetty_token = 0;
    int ret = umq_ub_token_generate(enable_token, &jetty_token);
    if (ret != UMQ_SUCCESS) {
        UMQ_VLOG_ERR(VLOG_UMQ, "generate jetty token failed, status: %d\n", ret);
        return NULL;
    }

    jfr_ctx_t *jfr_ctx = calloc(1, sizeof(jfr_ctx_t));
    if (jfr_ctx == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "calloc jfr_ctx failed\n");
        return NULL;
    }
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    // create jfce
    if (qcfg->mode == UMQ_MODE_INTERRUPT) {
        if (jetty_idx == UB_QUEUE_JETTY_IO || (queue->create_flag & UMQ_CREATE_FLAG_SUB_UMQ) != 0) {
            start_timestamp = umq_perf_get_start_timestamp();
            jfr_ctx->jfr_jfce = umq_symbol_urma()->urma_create_jfce(dev_ctx->urma_ctx);
            umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_CREATE_JFCE, start_timestamp);
        } else {
            jfr_ctx->jfr_jfce = qcfg->jfr_ctx[UB_QUEUE_JETTY_IO]->jfr_jfce;
        }
        if (jfr_ctx->jfr_jfce == NULL) {
            UMQ_VLOG_ERR(VLOG_UMQ, "create jfr_jfce failed\n");
            goto FREE_JFR_CTX;
        }
    }
    // create jfr_jfc
    // jfr_jfc of the main umq needs to be used by the sub-queues of all ports, so it needs to be created on all ports.
    uint32_t jfr_depth = jetty_idx == UB_QUEUE_JETTY_IO ? qcfg->rx_depth : qcfg->fc_rx_depth;

    bondp_jfc_cfg_t bondp_jfc_cfg = {
        .base = {
            .depth = jfr_depth,
            .jfce = jfr_ctx->jfr_jfce,
            .flag.bs.lock_free = dev_ctx->rq_lock_free,
            .flag.bs.has_drv_ext = ((queue->create_flag & UMQ_CREATE_FLAG_USED_PORTS) != 0) &&
                ((queue->create_flag & UMQ_CREATE_FLAG_MAIN_UMQ) == 0)
        },
        .port_ids = qcfg->used_port,
        .port_count = qcfg->used_port_num,
    };
    start_timestamp = umq_perf_get_start_timestamp();
    jfr_ctx->jfr_jfc = umq_symbol_urma()->urma_create_jfc(dev_ctx->urma_ctx, &bondp_jfc_cfg.base);
    umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_CREATE_JFC, start_timestamp);
    if (jfr_ctx->jfr_jfc == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "urma_create_jfc failed, errno: %d\n", errno);
        goto DELETE_JFR_JFCE;
    }
    // create jfr
    // jfr of the main umq needs to be used by the sub-queues of all ports, so it needs to be created on all ports.
    bondp_jfr_cfg_t bondp_jfr_cfg = {
        .base = {
            .flag.bs.token_policy = token_policy_get(enable_token),
            .trans_mode = qcfg->tp_mode,
            .depth = jfr_depth,
            .max_sge = qcfg->max_rx_sge,
            .min_rnr_timer = qcfg->min_rnr_timer,
            .jfc = jfr_ctx->jfr_jfc,
            .token_value = {.token = jetty_token},
            .flag.bs.lock_free = dev_ctx->rq_lock_free,
            .flag.bs.has_drv_ext = ((queue->create_flag & UMQ_CREATE_FLAG_USED_PORTS) != 0) &&
                ((queue->create_flag & UMQ_CREATE_FLAG_MAIN_UMQ) == 0)
        },
        .port_ids = qcfg->used_port,
        .port_count = qcfg->used_port_num,
    };

    bondp_jfr_cfg.base.flag.bs.order_type = qcfg->order_type;
    start_timestamp = umq_perf_get_start_timestamp();
    jfr_ctx->jfr = umq_symbol_urma()->urma_create_jfr(dev_ctx->urma_ctx, &bondp_jfr_cfg.base);
    umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_CREATE_JFR, start_timestamp);
    if (jfr_ctx->jfr == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "urma_create_jfr failed, errno: %d\n", errno);
        goto DELETE_JFR_JFC;
    }

    if (umq_ub_rqe_post_factor_query(queue, dev_ctx, jfr_ctx->jfr) != UMQ_SUCCESS) {
        goto DELETE_JFR_JFC;
    }

    // fc not use rx buf list
    if (jetty_idx == UB_QUEUE_JETTY_IO &&
        rx_buf_ctx_list_init(&jfr_ctx->rx_buf_ctx_list, umq_ub_pjfr_depth(queue)) != UMQ_SUCCESS) {
        UMQ_VLOG_ERR(VLOG_UMQ, "rx buf ctx list init failed\n");
        goto DELETE_JFR;
    }

    if (!is_umq_ub_share_rq(queue->create_flag)) {
        umq_qbuf_set_tls_expand_qbuf_pool_depth(umq_ub_pjfr_depth(queue));
    }

    jfr_ctx->ref_cnt = 1;
    return jfr_ctx;

DELETE_JFR:
    (void)umq_symbol_urma()->urma_delete_jfr(jfr_ctx->jfr);

DELETE_JFR_JFC:
    (void)umq_symbol_urma()->urma_delete_jfc(jfr_ctx->jfr_jfc);

DELETE_JFR_JFCE:
    if (qcfg->mode == UMQ_MODE_INTERRUPT &&
        (jetty_idx == UB_QUEUE_JETTY_IO || (queue->create_flag & UMQ_CREATE_FLAG_SUB_UMQ) != 0)) {
        (void)umq_symbol_urma()->urma_delete_jfce(jfr_ctx->jfr_jfce);
    }

FREE_JFR_CTX:
    free(jfr_ctx);
    return NULL;
}

int umq_ub_jfr_ctx_get(ub_queue_t *queue, umq_ub_ctx_t *dev_ctx, umq_create_option_t *option,
                       ub_queue_t *share_queue, ub_queue_jetty_index_t jetty_idx)
{
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    if (is_umq_ub_share_rq(option->create_flag) && (jetty_idx == UB_QUEUE_JETTY_IO || UMQ_UB_ENABLE_SHARE_FC_JFR)) {
        ub_queue_cfg_t *share_qcfg = umq_ub_queue_cfg_get(share_queue);
        uint32_t ref_cnt = __atomic_add_fetch(&share_qcfg->jfr_ctx[jetty_idx]->ref_cnt, 1, __ATOMIC_ACQ_REL);
        if (jetty_idx == UB_QUEUE_JETTY_FLOW_CONTROL &&
            ref_cnt * UMQ_UB_FLOW_CONTORL_JETTY_DEPTH > share_qcfg->fc_rx_depth) {
            UMQ_VLOG_ERR(VLOG_UMQ, "number of shared flow control JFRs has reached the upper limit %u\n",
                share_qcfg->fc_rx_depth / UMQ_UB_FLOW_CONTORL_JETTY_DEPTH);
            (void)__atomic_sub_fetch(&share_qcfg->jfr_ctx[jetty_idx]->ref_cnt, 1, __ATOMIC_ACQ_REL);
            return UMQ_FAIL;
        }
        // Only sub queue (not logic queue) owns its own cfg; sync fc_rx_depth from share_rq and borrow
        // its jfr_ctx pointer into the local cfg. Logic queue's cfg IS share_rq->cfg, so both the
        // fc_rx_depth and jfr_ctx assignments would be self-assignment — skip them.
        if (!is_umq_ub_logic_queue(queue->create_flag)) {
            qcfg->fc_rx_depth = share_qcfg->fc_rx_depth;
            qcfg->jfr_ctx[jetty_idx] = share_qcfg->jfr_ctx[jetty_idx];
        }
        return UMQ_SUCCESS;
    }

    qcfg->jfr_ctx[jetty_idx] = umq_ub_jfr_ctx_create(queue, dev_ctx, jetty_idx);
    if (qcfg->jfr_ctx[jetty_idx] == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "umq create jfr ctx failed\n");
        return UMQ_FAIL;
    }
    return UMQ_SUCCESS;
}

uint32_t token_policy_get(bool enable)
{
    return enable ? URMA_TOKEN_PLAIN_TEXT : URMA_TOKEN_NONE;
}

int umq_ub_token_generate(bool enable_token, uint32_t *token)
{
    if (!enable_token) {
        return 0;
    }

    return urpc_rand_generate((uint8_t *)token, sizeof(uint32_t));
}

int umq_ub_register_seg(umq_ub_ctx_t *ctx, uint16_t mempool_id, void *addr, uint64_t size)
{
    if (ctx->tseg_list[mempool_id] != NULL) {
        UMQ_VLOG_WARN(VLOG_UMQ, "seg already registered, mempool_id: %u\n", mempool_id);
        return UMQ_SUCCESS;
    }
    bool enable_token = (ctx->feature & UMQ_FEATURE_ENABLE_TOKEN_POLICY) != 0;
    uint32_t mem_token = 0;
    int ret = umq_ub_token_generate(enable_token, &mem_token);
    if (ret != UMQ_SUCCESS) {
        UMQ_VLOG_ERR(VLOG_UMQ, "generate memory token failed, status: %d\n", ret);
        return ret;
    }

    urma_reg_seg_flag_t flag = {
        .bs.token_policy = token_policy_get(enable_token),
        .bs.cacheable = URMA_NON_CACHEABLE,
        .bs.token_id_valid = URMA_TOKEN_ID_VALID,
        .bs.reserved = 0,
        .bs.access = URMA_ACCESS_READ | URMA_ACCESS_WRITE | URMA_ACCESS_ATOMIC
    };
    urma_token_t token = { .token = mem_token };
    urma_seg_cfg_t seg_cfg = {
        .va = (uint64_t)(uintptr_t)addr,
        .len = size,
        .token_id = ctx->token_id,
        .token_value = token,
        .flag = flag,
        .user_ctx = token.token,
        .iova = 0
    };

    urma_target_seg_t *new_tseg = umq_symbol_urma()->urma_register_seg(ctx->urma_ctx, &seg_cfg);
    if (new_tseg == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "urma_register_seg failed, errno: %d\n", errno);
        return -UMQ_ERR_ENODEV;
    }

    /* Publish the new tseg and bump the per-mempool version under
     * tseg_list_lock. umq_ub_mempool_info_get_impl reads both fields under the
     * same lock; without it, a reader could observe a new tseg with a stale
     * version (or a torn read of mempool_version) — a data race. */
    (void)pthread_spin_lock(&ctx->tseg_list_lock);
    ctx->tseg_list[mempool_id] = new_tseg;
    ctx->mempool_version[mempool_id]++;
    (void)pthread_spin_unlock(&ctx->tseg_list_lock);
    return UMQ_SUCCESS;
}

void umq_ub_unregister_seg(umq_ub_ctx_t *ctx_list, uint32_t ctx_cnt, uint16_t mempool_id)
{
    urma_target_seg_t *tseg;
    for (uint32_t i = 0; i < ctx_cnt; i++) {
        pthread_spin_lock(&ctx_list[i].tseg_list_lock);
        if (ctx_list[i].tseg_list[mempool_id] == NULL) {
            pthread_spin_unlock(&ctx_list[i].tseg_list_lock);
            continue;
        }
        tseg = ctx_list[i].tseg_list[mempool_id];
        ctx_list[i].tseg_list[mempool_id] = NULL;
        pthread_spin_unlock(&ctx_list[i].tseg_list_lock);

        urma_status_t status = umq_symbol_urma()->urma_unregister_seg(tseg);
        if (status != URMA_SUCCESS) {
            UMQ_VLOG_ERR(VLOG_UMQ_URMA_API, "urma_unregister_seg for ub ctx[%u] failed, status: %d\n", i, status);
        }
    }
}

void handle_async_event_jfc_err(urma_async_event_t *urma_event, umq_async_event_t *umq_event)
{
    bool find = false;
    ub_queue_t *local = NULL;
    umq_event->event_type = UMQ_EVENT_QH_ERR;
    umq_event->element.umqh = UMQ_INVALID_HANDLE;

    (void)util_rwlock_rdlock(g_umq_ub_queue_ctx_list.lock);
    URPC_LIST_FOR_EACH(local, qctx_node, &g_umq_ub_queue_ctx_list.queue_list) {
        if (local->jfs_jfc[UB_QUEUE_JETTY_IO] == urma_event->element.jfc || (local->flow_control != NULL &&
            local->jfs_jfc[UB_QUEUE_JETTY_FLOW_CONTROL] == urma_event->element.jfc)) {
            find = true;
            umq_event->event_type = UMQ_EVENT_QH_SQ_CQ_ERR;
            umq_event->element.umqh = (uint64_t)(uintptr_t)local;
            break;
        }

        ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(local);
        if (qcfg->jfr_ctx[UB_QUEUE_JETTY_IO]->jfr_jfc == urma_event->element.jfc ||
            (local->flow_control != NULL &&
             qcfg->jfr_ctx[UB_QUEUE_JETTY_FLOW_CONTROL]->jfr_jfc == urma_event->element.jfc)) {
            find = true;
            umq_event->event_type = UMQ_EVENT_QH_RQ_CQ_ERR;
            /* sub umq submit main_qh to user */
            if (local->create_flag & UMQ_CREATE_FLAG_SUB_UMQ) {
                umq_event->element.umqh = local->share_rq_umqh;
                break;
            }
            umq_event->element.umqh = (uint64_t)(uintptr_t)local;
            break;
        }
    }
    (void)util_rwlock_unlock(g_umq_ub_queue_ctx_list.lock);

    if (!find) {
        UMQ_VLOG_WARN(VLOG_UMQ_URMA_AE, "find jfc id %u in all umq failed\n", urma_event->element.jfc->jfc_id.id);
    } else {
        UMQ_VLOG_INFO(VLOG_UMQ_URMA_AE, "find jfc id %u success, urma event_type %d, umq event_type %d\n",
            urma_event->element.jfc->jfc_id.id, urma_event->event_type, umq_event->event_type);
    }
}

void handle_async_event_jfr_err(urma_async_event_t *urma_event, umq_async_event_t *umq_event)
{
    bool find = false;
    ub_queue_t *local = NULL;
    umq_event->event_type = UMQ_EVENT_QH_RQ_ERR;
    umq_event->element.umqh = UMQ_INVALID_HANDLE;

    (void)util_rwlock_rdlock(g_umq_ub_queue_ctx_list.lock);
    URPC_LIST_FOR_EACH(local, qctx_node, &g_umq_ub_queue_ctx_list.queue_list) {
        ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(local);
        if (qcfg->jfr_ctx[UB_QUEUE_JETTY_IO]->jfr == urma_event->element.jfr ||
            (local->flow_control != NULL &&
             qcfg->jfr_ctx[UB_QUEUE_JETTY_FLOW_CONTROL]->jfr == urma_event->element.jfr)) {
            find = true;
            /* sub umq submit main_qh to user */
            if (local->create_flag & UMQ_CREATE_FLAG_SUB_UMQ) {
                umq_event->element.umqh = local->share_rq_umqh;
                break;
            }
            umq_event->element.umqh = (uint64_t)(uintptr_t)local;
            break;
        }
    }
    (void)util_rwlock_unlock(g_umq_ub_queue_ctx_list.lock);

    if (!find) {
        UMQ_VLOG_WARN(VLOG_UMQ_URMA_AE, "find jfr id %u in all umq failed\n", urma_event->element.jfr->jfr_id.id);
    } else {
        UMQ_VLOG_INFO(VLOG_UMQ_URMA_AE, "find jfr id %u success, urma event_type %d, umq event_type %d\n",
            urma_event->element.jfr->jfr_id.id, urma_event->event_type, umq_event->event_type);
    }
}

void handle_async_event_jfr_limit(urma_async_event_t *urma_event, umq_async_event_t *umq_event)
{
    bool find = false;
    ub_queue_t *local = NULL;
    umq_event->event_type = UMQ_EVENT_QH_RQ_LIMIT;
    umq_event->element.umqh = UMQ_INVALID_HANDLE;

    (void)util_rwlock_rdlock(g_umq_ub_queue_ctx_list.lock);
    URPC_LIST_FOR_EACH(local, qctx_node, &g_umq_ub_queue_ctx_list.queue_list) {
        ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(local);
        if (qcfg->jfr_ctx[UB_QUEUE_JETTY_IO]->jfr == urma_event->element.jfr ||
            (local->flow_control != NULL &&
             qcfg->jfr_ctx[UB_QUEUE_JETTY_FLOW_CONTROL]->jfr == urma_event->element.jfr)) {
            find = true;
            if (local->create_flag & UMQ_CREATE_FLAG_SUB_UMQ) {
                umq_event->element.umqh = local->share_rq_umqh;
                break;
            }
            umq_event->element.umqh = (uint64_t)(uintptr_t)local;
            break;
        }
    }
    (void)util_rwlock_unlock(g_umq_ub_queue_ctx_list.lock);

    if (!find) {
        UMQ_VLOG_WARN(VLOG_UMQ_URMA_AE, "find jfr id %u in all umq failed\n", urma_event->element.jfr->jfr_id.id);
    } else {
        UMQ_VLOG_INFO(VLOG_UMQ_URMA_AE, "find jfr id %u success, urma event_type %d, umq event_type %d\n",
            urma_event->element.jfr->jfr_id.id, urma_event->event_type, umq_event->event_type);
    }
}

void handle_async_event_jetty_err(urma_async_event_t *urma_event, umq_async_event_t *umq_event)
{
    bool find = false;
    ub_queue_t *local = NULL;
    umq_event->event_type = UMQ_EVENT_QH_ERR;
    umq_event->element.umqh = UMQ_INVALID_HANDLE;

    (void)util_rwlock_rdlock(g_umq_ub_queue_ctx_list.lock);
    URPC_LIST_FOR_EACH(local, qctx_node, &g_umq_ub_queue_ctx_list.queue_list) {
        if (local->jetty[UB_QUEUE_JETTY_IO] == urma_event->element.jetty || (local->flow_control != NULL &&
            local->jetty[UB_QUEUE_JETTY_FLOW_CONTROL] == urma_event->element.jetty)) {
            find = true;
            umq_event->element.umqh = (uint64_t)(uintptr_t)local;
            break;
        }
    }
    (void)util_rwlock_unlock(g_umq_ub_queue_ctx_list.lock);

    if (!find) {
        UMQ_VLOG_WARN(VLOG_UMQ_URMA_AE, "find jetty id %u in all umq failed\n",
            urma_event->element.jetty->jetty_id.id);
    } else {
        UMQ_VLOG_INFO(VLOG_UMQ_URMA_AE, "find jetty id %u success, urma event_type %d, umq event_type %d\n",
            urma_event->element.jetty->jetty_id.id, urma_event->event_type, umq_event->event_type);
    }
}

void handle_async_event_jetty_limit(urma_async_event_t *urma_event, umq_async_event_t *umq_event)
{
    bool find = false;
    ub_queue_t *local = NULL;
    umq_event->event_type = UMQ_EVENT_QH_LIMIT;
    umq_event->element.umqh = UMQ_INVALID_HANDLE;

    (void)util_rwlock_rdlock(g_umq_ub_queue_ctx_list.lock);
    URPC_LIST_FOR_EACH(local, qctx_node, &g_umq_ub_queue_ctx_list.queue_list) {
        if (local->jetty[UB_QUEUE_JETTY_IO] == urma_event->element.jetty || (local->flow_control != NULL &&
            local->jetty[UB_QUEUE_JETTY_FLOW_CONTROL] == urma_event->element.jetty)) {
            find = true;
            umq_event->element.umqh = (uint64_t)(uintptr_t)local;
            break;
        }
    }
    (void)util_rwlock_unlock(g_umq_ub_queue_ctx_list.lock);

    if (!find) {
        UMQ_VLOG_WARN(VLOG_UMQ_URMA_AE, "find jetty id %u in all umq failed\n",
            urma_event->element.jetty->jetty_id.id);
    } else {
        UMQ_VLOG_INFO(VLOG_UMQ_URMA_AE, "find jetty id %u success, urma event_type %d, umq event_type %d\n",
            urma_event->element.jetty->jetty_id.id, urma_event->event_type, umq_event->event_type);
    }
}

int umq_ub_queue_ctx_list_init(void)
{
    urpc_list_init(&g_umq_ub_queue_ctx_list.queue_list);
    g_umq_ub_queue_ctx_list.lock = util_rwlock_create();
    if (g_umq_ub_queue_ctx_list.lock == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "ub queue ctx list lock create failed\n");
        return -UMQ_ERR_ENOMEM;
    }
    return UMQ_SUCCESS;
}

void umq_ub_queue_ctx_list_uninit(void)
{
    ub_queue_t *cur_node, *next_node;
    URPC_LIST_FOR_EACH_SAFE(cur_node, next_node, qctx_node, &g_umq_ub_queue_ctx_list.queue_list) {
        urpc_list_remove(&cur_node->qctx_node);
    }
    (void)util_rwlock_destroy(g_umq_ub_queue_ctx_list.lock);
    g_umq_ub_queue_ctx_list.lock = NULL;
}

void umq_ub_queue_ctx_list_push(urpc_list_t *qctx_node)
{
    (void)util_rwlock_wrlock(g_umq_ub_queue_ctx_list.lock);
    urpc_list_push_back(&g_umq_ub_queue_ctx_list.queue_list, qctx_node);
    (void)util_rwlock_unlock(g_umq_ub_queue_ctx_list.lock);
}

void umq_ub_queue_ctx_list_remove(urpc_list_t *qctx_node)
{
    (void)util_rwlock_wrlock(g_umq_ub_queue_ctx_list.lock);
    urpc_list_remove(qctx_node);
    (void)util_rwlock_unlock(g_umq_ub_queue_ctx_list.lock);
}

int umq_ub_id_allocator_init(void)
{
    return util_id_allocator_init(&g_umq_ub_id_allocator, UMQ_MAX_MSG_ID_NUM, 1);
}

void umq_ub_id_allocator_uninit(void)
{
    util_id_allocator_uninit(&g_umq_ub_id_allocator);
}

util_id_allocator_t *umq_ub_id_allocator_get(void)
{
    return &g_umq_ub_id_allocator;
}

static uint32_t umq_read_alloc_mem_size(umq_size_interval_t size_interval)
{
    if (size_interval >= UMQ_SIZE_INTERVAL_MAX || size_interval < 0) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "size_interval: %d is invalid\n", size_interval);
        return UINT32_MAX;
    }
    if (size_interval == UMQ_SIZE_0K_SMALL_INTERVAL) {
        return umq_buf_size_small();
    }
    return umq_huge_qbuf_get_size_by_type(size_interval - 1);
}

static ALWAYS_INLINE uint32_t umq_ub_get_read_pre_allocate_max_total_size(
    umq_size_interval_t size_interval, uint16_t buf_num)
{
    uint32_t read_alloc_mem_size = umq_read_alloc_mem_size(size_interval);
    if (read_alloc_mem_size == UINT32_MAX) {
        return UINT32_MAX;
    }

    umq_buf_mode_t buf_mode = umq_qbuf_mode_get();
    uint64_t temp_size = read_alloc_mem_size * buf_num;
    if (temp_size >= UINT32_MAX || temp_size < umq_qbuf_headroom_get()) {
        return UINT32_MAX;
    }
    if (buf_mode == UMQ_BUF_SPLIT) {
        return temp_size - umq_qbuf_headroom_get();
    } else if (buf_mode == UMQ_BUF_COMBINE) {
        return temp_size - sizeof(umq_buf_t) * buf_num - umq_qbuf_headroom_get();
    }

    UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "buf mode: %u is invalid\n", buf_mode);
    return UINT32_MAX;
}

umq_buf_t *umq_ub_read_ctx_create(ub_queue_t *queue, umq_imm_head_t *umq_imm_head, uint16_t buf_num, uint16_t msg_id)
{
    umq_buf_t *ctx_buf = umq_buf_alloc(sizeof(user_ctx_t), 1, UMQ_INVALID_HANDLE, NULL);
    urma_eid_t *eid = &queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid;
    uint32_t id = queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id;
    if (ctx_buf == NULL) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, ctx_buf malloc failed\n", EID_ARGS(*eid), id);
        return NULL;
    }
    umq_buf_pro_t *buf_pro = (umq_buf_pro_t *)ctx_buf->qbuf_ext;
    umq_ub_imm_t imm_temp = {.ub_plus = {
        .type = IMM_TYPE_CONTROL_MSG,
        .umq_id = queue->remote_umq_id,
        .extend_type = IMM_TYPE_EXTEND_PULL_MEM_DONE,
    }};
    buf_pro->imm_data = imm_temp.value;
    user_ctx_t *user_ctx = (user_ctx_t *)ctx_buf->buf_data;

    uint32_t total_size = umq_ub_get_read_pre_allocate_max_total_size(umq_imm_head->mem_interval, buf_num);
    if (total_size == UINT32_MAX) {
        umq_buf_free(ctx_buf);
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, get total data size failed\n",
            EID_ARGS(*eid), id);
        return NULL;
    }

    user_ctx->dst_buf = umq_buf_alloc(total_size, 1, UMQ_INVALID_HANDLE, NULL);
    if (user_ctx->dst_buf == NULL) {
        umq_buf_free(ctx_buf);
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, dst_buf malloc failed\n", EID_ARGS(*eid), id);
        return NULL;
    }

    user_ctx->wr_total = buf_num;
    user_ctx->msg_id = msg_id;
    user_ctx->wr_cnt = 0;
    return ctx_buf;
}

static ALWAYS_INLINE int umq_ub_import_mem_done(ub_queue_t *queue, uint16_t mempool_id)
{
    umq_ub_imm_t imm = { .mem_import = {
        .type = IMM_TYPE_CONTROL_MSG,
        .umq_id = queue->remote_umq_id,
        .extend_type = IMM_TYPE_EXTEND_MEM_IMPORT_DONE,
        .mempool_id = mempool_id
    } };
    uint16_t max_tx = umq_ub_window_dec(queue->flow_control, queue, 1);
    if (max_tx == 0) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, flow control window lack\n",
            EID_ARGS(queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid),
            queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id);
        return -UMQ_ERR_EAGAIN;
    }
    int ret = umq_ub_send_imm(queue, imm.value, NULL, 0);
    if (ret != UMQ_SUCCESS) {
        umq_ub_window_inc(queue->flow_control, max_tx);
    }
    return ret;
}

/*
 * wait_ack_import.lock 惰性创建：与 wait_ack_pool_id 数组同策略，仅在队列首次
 * 需要缓存导入确认时创建（多数队列终生不会走到这里，省去每队列一把读写锁）。
 * 并发首次创建以 CAS 发布，竞争失败方销毁自己创建的实例。
 */
static ALWAYS_INLINE bool umq_ub_wait_ack_lock_ensure(ub_queue_t *queue)
{
    wait_ack_import_t *wait_ack_import = umq_ub_queue_wait_ack_import_get(queue);
    if (__atomic_load_n(&wait_ack_import->lock, __ATOMIC_ACQUIRE) != NULL) {
        return true;
    }
    util_external_rwlock *lock = util_rwlock_create();
    if (lock == NULL) {
        return false;
    }
    util_external_rwlock *expected = NULL;
    if (!__atomic_compare_exchange_n(&wait_ack_import->lock, &expected, lock, false,
        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        (void)util_rwlock_destroy(lock);
    }
    return true;
}

static ALWAYS_INLINE void umq_ub_return_import_result(ub_queue_t *queue, uint16_t mempool_id,
    umq_ub_ack_import_type_t ack_type)
{
    if (ack_type == UMQ_UB_ACK_IMPORT_TYPE_NO_ACK) {
        return;
    }
    urma_eid_t dummy_eid = {{0}};
    urma_eid_t *eid = &dummy_eid;
    uint32_t id = 0;
    if (queue->jetty[UB_QUEUE_JETTY_IO] != NULL) {
        eid = &queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid;
        id = queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id;
    }
    wait_ack_import_t *wait_ack_import = umq_ub_queue_wait_ack_import_get(queue);
    if (ack_type == UMQ_UB_ACK_IMPORT_TYPE_ACK_IMM) {
        if (umq_ub_import_mem_done(queue, mempool_id) != UMQ_SUCCESS) {
            // send import mem done failed not cause the data plane to be unavailable
            UMQ_LIMIT_VLOG_WARN(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, send import mem done imm failed\n",
                EID_ARGS(*eid), id);
        }
        return;
    }
    if (!umq_ub_wait_ack_lock_ensure(queue)) {
        UMQ_LIMIT_VLOG_WARN(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, create wait ack lock failed\n",
            EID_ARGS(*eid), id);
        return;
    }
    (void)util_rwlock_wrlock(wait_ack_import->lock);
    if (wait_ack_import->wait_ack_idx != UMQ_MAX_TSEG_NUM) {
        if (wait_ack_import->wait_ack_pool_id == NULL) {
            wait_ack_import->wait_ack_pool_id = (uint16_t *)(uintptr_t)calloc(UMQ_MAX_TSEG_NUM, sizeof(uint16_t));
            if (wait_ack_import->wait_ack_pool_id == NULL) {
                (void)util_rwlock_unlock(wait_ack_import->lock);
                UMQ_LIMIT_VLOG_WARN(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, calloc wait ack pool id failed\n",
                    EID_ARGS(*eid), id);
                return;
            }
        }
        wait_ack_import->wait_ack_pool_id[wait_ack_import->wait_ack_idx++] = mempool_id;
        (void)util_rwlock_unlock(wait_ack_import->lock);
    } else {
        (void)util_rwlock_unlock(wait_ack_import->lock);
        UMQ_LIMIT_VLOG_WARN(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, wait ack import table is full\n",
            EID_ARGS(*eid), id);
    }
}

// The rx buf contains metadata including the IMM header, reference SGE and import memory details.
int umq_ub_data_plan_import_mem(uint64_t umqh_tp, umq_buf_t *rx_buf, uint32_t ref_seg_num,
    umq_ub_ack_import_type_t ack_type)
{
    umq_imm_head_t *umq_imm_head = (umq_imm_head_t *)rx_buf->buf_data;
    if (umq_imm_head->type == IMM_PROTOCAL_TYPE_NONE) {
        return UMQ_SUCCESS;
    }

    if (umq_imm_head->version != UMQ_IMM_VERSION) {
        UMQ_LIMIT_VLOG_INFO(VLOG_UMQ, "imm version mismatch, got %u, expected %u\n",
                            umq_imm_head->version, UMQ_IMM_VERSION);
        return -UMQ_ERR_EINVAL;
    }

    size_t temp_size = sizeof(umq_imm_head_t) + ref_seg_num * sizeof(ub_ref_sge_t);
    if (umq_imm_head->mempool_num >= UMQ_MAX_TSEG_NUM) {
        UMQ_LIMIT_VLOG_INFO(VLOG_UMQ, "mempool num invalid, mempool_num %u\n", umq_imm_head->mempool_num);
        return -UMQ_ERR_EINVAL;
    }

    /*
     * mempool info entries are now variable-length (each carries a
     * urma_get_seg_ctx blob of entry->hdr.seg_size bytes, which exceeds
     * sizeof(urma_seg_t) on bonding devices). The per-entry minimum is the
     * fixed header + a plain urma_seg_t; the trailing blob is bounded against
     * the buffer end inside the loop once seg_size is known.
     */
    if (rx_buf->data_size < temp_size +
            umq_imm_head->mempool_num * (UB_IMPORT_MEMPOOL_INFO_HDR_SIZE + sizeof(urma_seg_t))) {
        UMQ_LIMIT_VLOG_INFO(VLOG_UMQ, "rx_buf data size invalid, size %u\n", rx_buf->data_size);
        return -UMQ_ERR_EINVAL;
    }
    ub_queue_t *queue = (ub_queue_t *)(uintptr_t)umqh_tp;
    if (queue == NULL) {
        UMQ_LIMIT_VLOG_INFO(VLOG_UMQ, "umq has been destroyed\n");
        return -UMQ_ERR_EINVAL;
    }

    urma_eid_t dummy_eid = {{0}};
    urma_eid_t *eid = &dummy_eid;
    uint32_t id = 0;
    if (queue->jetty[UB_QUEUE_JETTY_IO] != NULL) {
        eid = &queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid;
        id = queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id;
    }

    /* Lock-protected bind_ctx access: umq_ub_unbind_impl sets bind_ctx=NULL
     * under the same lock before freeing, so we either see a valid bind_ctx
     * or NULL — never a freed pointer. */
    remote_imported_tseg_info_t *remote_info = umq_ub_queue_cfg_get(queue)->dev_ctx->remote_imported_info;
    if (remote_info == NULL) {
        UMQ_LIMIT_VLOG_INFO(VLOG_UMQ, "remote_imported_info is NULL, skip import\n");
        return -UMQ_ERR_EINVAL;
    }
    (void)util_mutex_lock(remote_info->remote_eid_table_lock);
    if (queue->bind_ctx == NULL) {
        (void)util_mutex_unlock(remote_info->remote_eid_table_lock);
        UMQ_LIMIT_VLOG_INFO(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, the queue has been unbind\n",
            EID_ARGS(*eid), id);
        return -UMQ_ERR_EINVAL;
    }

    import_tseg_table_t *tseg_table = queue->bind_ctx->tseg_table;
    uint8_t *rx_end = (uint8_t *)rx_buf->buf_data + rx_buf->data_size;
    ub_import_mempool_info_t *entry = (ub_import_mempool_info_t *)(rx_buf->buf_data + temp_size);
    for (uint32_t i = 0; i < umq_imm_head->mempool_num; i++) {
        /* Variable-length step. Bounds check, in order:
         *  1. the fixed header must be fully inside the buffer (only then is
         *     entry->hdr.seg_size a safe read);
         *  2. seg_size must be sane (>= a plain urma_seg_t, and not so large
         *     that HDR + seg_size overflows the rx_buf region);
         *  3. the seg blob (&entry->seg, seg_size bytes) must fit in the buffer.
         * Ordering matters: do not dereference &entry->seg before (1)+(2).
         */
        if ((uint8_t *)entry + UB_IMPORT_MEMPOOL_INFO_HDR_SIZE > rx_end) {
            UMQ_LIMIT_VLOG_INFO(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, mempool info %u truncated header\n",
                EID_ARGS(*eid), id, i);
            (void)util_mutex_unlock(remote_info->remote_eid_table_lock);
            return -UMQ_ERR_EINVAL;
        }
        if (entry->hdr.seg_size < sizeof(urma_seg_t) ||
            entry->hdr.seg_size > (uint32_t)(rx_end - (uint8_t *)&entry->seg)) {
            UMQ_LIMIT_VLOG_INFO(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, mempool info %u bad seg_size %u\n",
                EID_ARGS(*eid), id, i, entry->hdr.seg_size);
            (void)util_mutex_unlock(remote_info->remote_eid_table_lock);
            return -UMQ_ERR_EINVAL;
        }

        if (entry->hdr.mempool_id >= UMQ_MAX_TSEG_NUM) {
            UMQ_LIMIT_VLOG_INFO(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, mempool id %u invalid\n", EID_ARGS(*eid),
                id, entry->hdr.mempool_id);
            (void)util_mutex_unlock(remote_info->remote_eid_table_lock);
            return -UMQ_ERR_EINVAL;
        }

        if (umq_ub_tseg_lookup(tseg_table, entry->hdr.mempool_id) != NULL) {
            UMQ_LIMIT_VLOG_INFO(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, mempool %u has been imported\n",
                EID_ARGS(*eid), id, entry->hdr.mempool_id);
            umq_ub_return_import_result(queue, entry->hdr.mempool_id, ack_type);
            entry = (ub_import_mempool_info_t *)((uint8_t *)entry +
                                                 UB_IMPORT_MEMPOOL_INFO_HDR_SIZE + entry->hdr.seg_size);
            continue;
        }

        imported_tseg_node_t *new_node = (imported_tseg_node_t *)calloc(1, sizeof(imported_tseg_node_t));
        if (new_node == NULL) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, calloc tseg node failed\n",
                EID_ARGS(*eid), id);
            (void)util_mutex_unlock(remote_info->remote_eid_table_lock);
            return UMQ_FAIL;
        }

        /* Forward the peer's seg blob verbatim to urma_import_seg. */
        urma_target_seg_t *imported_tseg = import_mem(umq_ub_queue_cfg_get(queue)->dev_ctx->urma_ctx, &entry->seg,
                                                      entry->hdr.seg_size, entry->hdr.mempool_token_value);
        if (imported_tseg == NULL) {
            free(new_node);
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, import memory failed\n", EID_ARGS(*eid), id);
            (void)util_mutex_unlock(remote_info->remote_eid_table_lock);
            return UMQ_FAIL;
        }

        new_node->mempool_id = entry->hdr.mempool_id;
        new_node->tseg = imported_tseg;
        new_node->version = entry->hdr.version;
        (void)util_rwlock_wrlock(tseg_table->tseg_hmap_lock);
        urpc_hmap_insert(&tseg_table->tseg_hmap, &new_node->node,
            umq_ub_tseg_hash_get(entry->hdr.mempool_id));
        (void)util_rwlock_unlock(tseg_table->tseg_hmap_lock);
        umq_ub_return_import_result(queue, entry->hdr.mempool_id, ack_type);
        entry = (ub_import_mempool_info_t *)((uint8_t *)entry + UB_IMPORT_MEMPOOL_INFO_HDR_SIZE + entry->hdr.seg_size);
    }
    (void)util_mutex_unlock(remote_info->remote_eid_table_lock);
    return UMQ_SUCCESS;
}

static ALWAYS_INLINE urma_status_t umq_ub_read_post_send(
    ub_queue_t *queue, urma_sge_t *src_sge, urma_sge_t *dst_sge, umq_buf_t *ctx_buf)
{
    urma_jfs_wr_t urma_wr = {.rw = {.src = {.sge = src_sge, .num_sge = 1},
        .dst = {.sge = dst_sge, .num_sge = 1}},
        .user_ctx = (uint64_t)(uintptr_t)ctx_buf,
        .opcode = URMA_OPC_READ,
        .flag = {.bs = {.complete_enable = 1, .inline_flag = 0}},
        .tjetty = queue->bind_ctx->tjetty[UB_QUEUE_JETTY_IO]};

    urma_jfs_wr_t *bad_wr = NULL;
    uint64_t start_timestamp = umq_perf_get_start_timestamp();
    urma_status_t status = umq_symbol_urma()->urma_post_jetty_send_wr(queue->jetty[UB_QUEUE_JETTY_IO],
        &urma_wr, &bad_wr);
    umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_POST_SEND, start_timestamp);
    if (status == URMA_SUCCESS) {
        umq_ub_io_packet_stats(queue, UB_PACKET_STATS_TYPE_SEND, 1, umq_ub_queue_cfg_get(queue)->dev_ctx->io_lock_free);
    }
    return status;
}

static inline void umq_ub_read_ctx_destroy(umq_buf_t *ctx_buf)
{
    user_ctx_t *user_ctx = (user_ctx_t *)ctx_buf->buf_data;
    if (user_ctx->dst_buf != NULL) {
        umq_buf_free(user_ctx->dst_buf);
    }
    umq_buf_free(ctx_buf);
}

int umq_ub_read(uint64_t umqh_tp, umq_buf_t *rx_buf, umq_ub_imm_t imm)
{
    ub_queue_t *queue = (ub_queue_t *)(uintptr_t)umqh_tp;
    urma_eid_t *eid = &queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid;
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    uint32_t id = queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id;
    if (!umq_ub_enable_import_remote_mem(qcfg->dev_ctx->feature)) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, "
            "UMQ_FEATURE_ENABLE_REMOTE_MEM_ACCESS is not enabled, read is not supported\n",
            EID_ARGS(*eid), id);
        return -UMQ_ERR_EPERM;
    }
    if (queue->bind_ctx == NULL) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, umq has not been binded\n", EID_ARGS(*eid), id);
        return -UMQ_ERR_ENODEV;
    }

    uint16_t buf_num = imm.ub_plus.msg_num;
    uint16_t msg_id = imm.ub_plus.msg_id;
    umq_imm_head_t *umq_imm_head = (umq_imm_head_t *)(uintptr_t)rx_buf->buf_data;
    ub_ref_sge_t *ref_sge = (ub_ref_sge_t *)(uintptr_t)(umq_imm_head + 1);
    umq_buf_t *ctx_buf = umq_ub_read_ctx_create(queue, umq_imm_head, buf_num, msg_id);
    if (ctx_buf == NULL) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, create ctx buf failed\n", EID_ARGS(*eid), id);
        return -UMQ_ERR_ENOMEM;
    }

    urma_target_seg_t **tseg_list = qcfg->dev_ctx->tseg_list;
    user_ctx_t *user_ctx = (user_ctx_t *)ctx_buf->buf_data;
    umq_buf_t *dst_buf = user_ctx->dst_buf;
    umq_buf_t *tmp_buf = dst_buf;
    urma_sge_t src_sge[buf_num];
    urma_sge_t dst_sge[buf_num];
    uint32_t total_data_size = 0;
    uint32_t buf_offset = 0;
    uint32_t src_buf_length = 0;
    umq_buf_t *real_buf = NULL;
    int ret = UMQ_FAIL;
    for (uint32_t i = 0; i < buf_num; i++) {
        src_buf_length = ref_sge[i].length;
        if (ref_sge[i].mempool_id >= UMQ_MAX_TSEG_NUM) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, mempool id: %u invalid\n",
                EID_ARGS(*eid), id, ref_sge[i].mempool_id);
            goto FREE_CTX_BUF;
        }
        // To read a whole qbuf at once, jump to the next tmp-buf instead of filling tm_buf.
        if (buf_offset + src_buf_length > tmp_buf->data_size) {
            tmp_buf->data_size = buf_offset;
            tmp_buf = QBUF_LIST_NEXT(tmp_buf);
            buf_offset = 0;
            if (tmp_buf == NULL || src_buf_length > tmp_buf->data_size) {
                UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, tmp_buf or src_buf_length: %u invalid\n",
                    EID_ARGS(*eid), id, src_buf_length);
                goto FREE_CTX_BUF;
            }
        }
        dst_sge[i].addr = (uint64_t)(uintptr_t)(tmp_buf->buf_data + buf_offset);
        dst_sge[i].len = src_buf_length;
        dst_sge[i].user_tseg = NULL;
        if (tmp_buf->mempool_without_data == 1) {
            real_buf = umq_data_to_head(tmp_buf->buf_data);
            if (real_buf == NULL) {
                UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, get real buf failed\n",
                    EID_ARGS(*eid), id);
                goto FREE_CTX_BUF;
            }
        } else {
            real_buf = tmp_buf;
        }

        if (real_buf->mempool_id == QBUF_POOL_MEMPOOL_ID_MAX) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, ub only supports using pooled memory\n",
                EID_ARGS(*eid), id);
            ret = -UMQ_ERR_EFAULT;
            goto FREE_CTX_BUF;
        }

        dst_sge[i].tseg = tseg_list[tmp_buf->mempool_id];
        if (dst_sge[i].tseg == NULL) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, mempool %u tseg not exist\n",
                EID_ARGS(*eid), id, real_buf->mempool_id);
            goto FREE_CTX_BUF;
        }

        src_sge[i].addr = ref_sge[i].addr;
        src_sge[i].len = src_buf_length;
        if (umq_ub_enable_user_tseg(qcfg->dev_ctx->feature)) {
            /* user_tseg path: this legacy ub-plus ref-sge read is not used for
             * the bigdata READ (that goes through umq_pro_ub.c's UMQ_OPC_READ).
             * There is no imported tseg table to look up. */
            ret = -UMQ_ERR_ENODEV;
            goto FREE_CTX_BUF;
        }
        src_sge[i].tseg = umq_ub_tseg_lookup(queue->bind_ctx->tseg_table, ref_sge[i].mempool_id);
        if (src_sge[i].tseg == NULL) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, imported memory handle not exist\n",
                EID_ARGS(*eid), id);
            goto FREE_CTX_BUF;
        }
        buf_offset += src_buf_length;
        total_data_size += src_buf_length;

        urma_status_t status = umq_ub_read_post_send(queue, src_sge + i, dst_sge + i, ctx_buf);
        if (status != URMA_SUCCESS) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ_URMA_API, "local eid: " EID_FMT ", local jetty_id: %u, remote eid: " EID_FMT ""
                ", remote jetty_id: %u, urma_post_jetty_send_wr failed, status: %d\n", EID_ARGS(*eid), id,
                EID_ARGS(queue->bind_ctx->tjetty[UB_QUEUE_JETTY_IO]->id.eid),
                queue->bind_ctx->tjetty[UB_QUEUE_JETTY_IO]->id.id, (int)status);
            if (i == 0) {
                goto FREE_CTX_BUF;
            } else {
                return umq_status_convert(status);
            }
        }
    }
    tmp_buf->data_size = buf_offset;
    dst_buf->total_data_size = total_data_size;
    umq_inc_ref(qcfg->dev_ctx->io_lock_free, &queue->tx_outstanding, buf_num);
    return UMQ_SUCCESS;

FREE_CTX_BUF:
    umq_ub_read_ctx_destroy(ctx_buf);
    return ret;
}

static int process_send_imm(umq_buf_t *rx_buf, umq_ub_imm_t imm, uint64_t umqh)
{
    int ret = UMQ_SUCCESS;
    ub_queue_t *queue = (ub_queue_t *)(uintptr_t)umqh;
    if (imm.bs.type == IMM_TYPE_USER) {
        umq_buf_pro_t *buf_pro = (umq_buf_pro_t *)rx_buf->qbuf_ext;
        buf_pro->imm_data = imm.value;
        return UMQ_SUCCESS;
    }
    if (imm.bs_ext.type != IMM_TYPE_CONTROL_MSG) {
        return UMQ_SUCCESS;
    }

    if (imm.bs_ext.extend_type == IMM_TYPE_EXTEND_PULL_MEM) {
        if (umq_ub_data_plan_import_mem(umqh, rx_buf, imm.ub_plus.msg_num,
            UMQ_UB_ACK_IMPORT_TYPE_ACK_IMM) != UMQ_SUCCESS) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "import mem failed\n");
            umq_buf_free(rx_buf); // release rx
            return UMQ_CONTINUE_FLAG;
        }

        ret = umq_ub_read(umqh, rx_buf, imm);
        if (ret != UMQ_SUCCESS) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "umq ub send read failed, status: %d\n", ret);
        }
        umq_buf_free(rx_buf); // release rx
        ret = UMQ_CONTINUE_FLAG;
    } else if (imm.bs_ext.extend_type == IMM_TYPE_EXTEND_PULL_MEM_FREE) {
        uint16_t msg_id = (uint16_t)(imm.ub_plus.msg_id);
        umq_buf_t *addr_list = umq_ub_queue_addr_list_get(queue);
        if (msg_id >= UMQ_MAX_MSG_ID_NUM) {
            /* peer-controlled index: never index addr_list out of bounds */
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, invalid msg id: %u\n",
                EID_ARGS(queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid),
                queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id, msg_id);
            umq_buf_free(rx_buf);
            return UMQ_CONTINUE_FLAG;
        } else if (msg_id != 0 && addr_list != NULL) {
            umq_buf_t *buffer = umq_ub_queue_addr_list_remove(addr_list, msg_id);
            /*
             * break qbuf list for many batches connected, only release the first batch,
             * can't break qbuf list when send, because all qbufs of 128 wr are connected,
             * and the address of the first qbuf is placed in the user_ctx of the 128th wr, then released
             */
            if (buffer != NULL) {
                (void)umq_buf_break_and_free(buffer);
                util_id_allocator_release(&g_umq_ub_id_allocator, msg_id);
            }
        }
        umq_buf_free(rx_buf); // release rx
        ret = UMQ_CONTINUE_FLAG;
    } else if (imm.bs_ext.extend_type == IMM_TYPE_EXTEND_MEM_IMPORT_DONE) {
        if (imm.mem_import.mempool_id >= UMQ_MAX_TSEG_NUM) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "umq ub mempool_id: %u invalid\n", imm.mem_import.mempool_id);
        } else if (queue->bind_ctx->tseg_imported != NULL) {
            urpc_bitmap_set1(queue->bind_ctx->tseg_imported, imm.mem_import.mempool_id);
        }
        umq_buf_free(rx_buf);
        ret = UMQ_CONTINUE_FLAG;
    }
    return ret;
}

static int process_write_imm(umq_buf_t *rx_buf, umq_ub_imm_t imm, uint64_t umqh)
{
    int ret = UMQ_SUCCESS;
    if (imm.bs.type == IMM_TYPE_USER) {
        umq_buf_pro_t *buf_pro = (umq_buf_pro_t *)(uintptr_t)rx_buf->qbuf_ext;
        buf_pro->imm_data = imm.value;
    } else if (imm.bs_ext.type == IMM_TYPE_CONTROL_MSG && imm.bs_ext.extend_type == IMM_TYPE_EXTEND_NOTIFY) {
        ret = UMQ_CONTINUE_FLAG;
        umq_buf_free(rx_buf);
    }
    return ret;
}

static inline int process_imm_msg(uint64_t umqh_tp, umq_buf_t *buf, urma_cr_t *cr)
{
    umq_ub_imm_t imm = {.value = cr->imm_data};
    if (cr->opcode == URMA_CR_OPC_SEND_WITH_IMM) {
        return process_send_imm(buf, imm, umqh_tp);
    } else if (cr->opcode == URMA_CR_OPC_WRITE_WITH_IMM) {
        return process_write_imm(buf, imm, umqh_tp);
    }
    return UMQ_SUCCESS;
}

static int umq_ub_read_done(ub_queue_t *queue, uint16_t msg_id)
{
    umq_ub_imm_t imm = {.ub_plus = {
        .type = IMM_TYPE_CONTROL_MSG,
        .umq_id = queue->remote_umq_id,
        .msg_id = msg_id,
        .extend_type = IMM_TYPE_EXTEND_PULL_MEM_FREE,
    }};
    return umq_ub_send_imm(queue, imm.value, NULL, 0);
}

static void umq_ub_rev_pull_tx_cqe(
    ub_queue_t *queue, umq_buf_t *cur_tx_buf, umq_buf_t **buf, int *qbuf_cnt, int *return_rx_cnt)
{
    user_ctx_t *user_ctx = (user_ctx_t *)cur_tx_buf->buf_data;
    user_ctx->wr_cnt++;
    if (user_ctx->wr_cnt == user_ctx->wr_total) {
        int ret = umq_ub_read_done(queue, user_ctx->msg_id);
        if (ret != UMQ_SUCCESS) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, umq ub send imm failed, status: %d\n",
                EID_ARGS(queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid), queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id,
                ret);
        }
        umq_buf_t *tmp = cur_tx_buf;
        if (user_ctx->dst_buf) {
            cur_tx_buf = user_ctx->dst_buf;
            cur_tx_buf->io_direction = UMQ_IO_RX;
            if (*return_rx_cnt == 0) {
                buf[*return_rx_cnt] = cur_tx_buf;
            } else {
                buf[*return_rx_cnt] = cur_tx_buf;
                buf[*return_rx_cnt - 1]->qbuf_next = cur_tx_buf;
            }
            (*return_rx_cnt)++;
            ++(*qbuf_cnt);
        }
        umq_buf_free(tmp);
    }
}

static void umq_ub_non_rev_pull_tx_cqe(ub_queue_t *queue, umq_buf_t *cur_tx_buf, int *qbuf_cnt)
{
    (void)umq_buf_break_and_free(cur_tx_buf);
    ++(*qbuf_cnt);
}

int umq_ub_dequeue_plus_with_poll_tx(ub_queue_t *queue, urma_cr_t *cr, umq_buf_t **buf, int return_rx_cnt)
{
    umq_buf_t *tx_buf[UMQ_BATCH_SIZE - return_rx_cnt];
    urma_eid_t *eid = &queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid;
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    uint32_t id = queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id;
    int tx_cr_cnt = umq_symbol_urma()->urma_poll_jfc(queue->jfs_jfc[UB_QUEUE_JETTY_IO], UMQ_BATCH_SIZE - return_rx_cnt,
        cr);
    if (tx_cr_cnt < 0) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ_URMA_API, "eid: " EID_FMT ", jetty_id: %u, urma_poll_jfc reports tx_cr_cnt[%d]\n",
            EID_ARGS(*eid), id, tx_cr_cnt);
        return return_rx_cnt;
    }
    int qbuf_cnt = 0;
    uint32_t success_cnt = 0;
    uint32_t failed_cnt = 0;
    for (int i = 0; i < tx_cr_cnt; i++) {
        if (cr[i].status != URMA_CR_SUCCESS) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ_URMA_CQE, "eid: " EID_FMT ", jetty_id: %u, urma_poll_jfc reports tx cr[%d] "
                "status: %d\n", EID_ARGS(*eid), id, i, cr[i].status);
            if (cr[i].status == URMA_CR_WR_FLUSH_ERR_DONE) {
                if (queue->state == QUEUE_STATE_ERR) {
                    queue->tx_flush_done = true;
                }
                continue;
            }
            if (cr[i].status == URMA_CR_WR_SUSPEND_DONE) {
                continue;
            }
            failed_cnt++;
        } else {
            success_cnt++;
        }
        /* After the read operation is complete, send_imm request with user_ctx equal to 0 will be sent.
         * This tx_cqe request does't need to be reported. */
        if (cr[i].user_ctx == 0) {
            umq_dec_ref(qcfg->dev_ctx->io_lock_free, &queue->tx_outstanding, 1);
            continue;
        }
        umq_dec_ref(qcfg->dev_ctx->io_lock_free, &queue->tx_outstanding, 1);
        tx_buf[qbuf_cnt] = (umq_buf_t *)(uintptr_t)cr[i].user_ctx;
        umq_buf_pro_t *buf_pro = (umq_buf_pro_t *)(tx_buf[qbuf_cnt])->qbuf_ext;
        umq_ub_imm_t imm = {.value = buf_pro->imm_data};
        if (imm.bs_ext.type == IMM_TYPE_CONTROL_MSG && imm.ub_plus.extend_type == IMM_TYPE_EXTEND_PULL_MEM_DONE) {
            umq_ub_rev_pull_tx_cqe(queue, tx_buf[qbuf_cnt], buf, &qbuf_cnt, &return_rx_cnt);
            continue;
        }
        umq_ub_non_rev_pull_tx_cqe(queue, tx_buf[qbuf_cnt], &qbuf_cnt);
    }

    if (success_cnt > 0) {
        umq_ub_io_packet_stats(queue, UB_PACKET_STATS_TYPE_SEND_SUCCESS, success_cnt, qcfg->dev_ctx->io_lock_free);
    }

    if (failed_cnt > 0) {
        umq_ub_io_packet_stats(queue, UB_PACKET_STATS_TYPE_SEND_ERROR, failed_cnt, qcfg->dev_ctx->io_lock_free);
    }

    return return_rx_cnt;
}

static uint32_t get_mem_interval(uint32_t used_mem_size)
{
    uint32_t i = 0;
    uint32_t buf_size;

    if (used_mem_size <= umq_buf_size_small()) {
        return i;
    }

    for (i = UMQ_SIZE_SMALL_MID_INTERVAL; i < UMQ_SIZE_INTERVAL_MAX; i++) {
        buf_size = umq_huge_qbuf_get_size_by_type(i - 1);
        if (used_mem_size <= buf_size) {
            break;
        }
    }
    if (i == UMQ_SIZE_INTERVAL_MAX) {
        return i - 1;
    }
    return i;
}

void ub_fill_umq_imm_head(umq_imm_head_t *umq_imm_head, umq_buf_t *buffer)
{
    umq_imm_head->version = UMQ_IMM_VERSION;
    umq_imm_head->type = IMM_PROTOCAL_TYPE_NONE;
    umq_imm_head->mempool_num = 0;
    umq_imm_head->mem_interval = get_mem_interval(buffer->data_size);
}

int fill_big_data_ref_sge(ub_queue_t *queue, ub_ref_sge_t *ref_sge, umq_buf_t *buffer, mempool_info_ctx_t *ctx,
                          uint32_t *written)
{
    *written = 0;
    if (buffer->mempool_id >= UMQ_MAX_TSEG_NUM) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "the buf mempool id [%u] invalid\n", buffer->mempool_id);
        return UMQ_FAIL;
    }
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    urma_target_seg_t *tseg = qcfg->dev_ctx->tseg_list[buffer->mempool_id];
    if (tseg == NULL) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "the buf mempool id [%u] tseg not exist\n", buffer->mempool_id);
        return UMQ_FAIL;
    }
    urma_seg_t *seg = &tseg->seg;

    bool use_user_tseg = umq_ub_enable_user_tseg(qcfg->dev_ctx->feature);
    /* In user_tseg mode tseg_imported is NULL (no import registration); the
     * blob is always generated via urma_get_user_tseg. */
    if ((use_user_tseg || urpc_bitmap_is_set(queue->bind_ctx->tseg_imported, buffer->mempool_id)) &&
        !ctx->mempool_info_record[buffer->mempool_id]) {
        ctx->umq_imm_head->type = IMM_PROTOCAL_TYPE_IMPORT_MEM;
        uint32_t ver = qcfg->dev_ctx->mempool_version[buffer->mempool_id];
        uint32_t bytes = umq_ub_fill_seg_ctx(tseg, buffer->mempool_id, (uint32_t)tseg->user_ctx, ver,
                                             ctx->mempool_info, ctx->mempool_info_cap, use_user_tseg);
        if (bytes == 0) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "fill_seg_ctx failed for mempool %u\n", buffer->mempool_id);
            return UMQ_FAIL;
        }
        *written = bytes;
        ctx->umq_imm_head->mempool_num++;
        ctx->mempool_info_record[buffer->mempool_id] = true;
    }

    ref_sge->addr = (uint64_t)(uintptr_t)buffer->buf_data;
    ref_sge->length = buffer->data_size;
    ref_sge->token_id = seg->token_id;
    ref_sge->mempool_id = buffer->mempool_id;
    ref_sge->token_value = tseg->user_ctx;
    return UMQ_SUCCESS;
}

uint32_t umq_ub_ref_sge_cnt(umq_buf_t *buffer)
{
    uint32_t ref_sge_cnt = 0;
    umq_buf_t *tmp_buf = buffer;
    uint32_t rest_size = tmp_buf->total_data_size;
    while (tmp_buf != NULL && rest_size != 0) {
        if (rest_size < tmp_buf->data_size) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "remaining size[%u] is smaller than data_size[%u]\n",
                rest_size, tmp_buf->data_size);
            return 0;
        }
        rest_size -= tmp_buf->data_size;
        tmp_buf = tmp_buf->qbuf_next;
        ref_sge_cnt++;
    }
    return ref_sge_cnt;
}

static void umq_ub_big_data_id_release(ub_queue_t *queue, uint16_t msg_id)
{
    (void)umq_ub_queue_addr_list_remove(umq_ub_queue_addr_list_get(queue), msg_id);
    util_id_allocator_release(&g_umq_ub_id_allocator, msg_id);
}

static int umq_ub_send_big_data(ub_queue_t *queue, umq_buf_t **buffer)
{
    if (umq_ub_queue_addr_list_alloc(queue) != UMQ_SUCCESS) {
        return -UMQ_ERR_ENOMEM;
    }
    // apply for one to avoid memory leak
    urma_eid_t *eid = &queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid;
    uint32_t id = queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id;
    uint32_t msg_id_alloc = UTIL_ID_INVALID;
    uint16_t msg_id = 0;
    umq_buf_t *send_buf = umq_buf_alloc(umq_buf_size_small(), UMQ_MAX_QBUF_NUM, UMQ_INVALID_HANDLE, NULL);
    if (send_buf == NULL) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, umq malloc failed\n", EID_ARGS(*eid), id);
        return -UMQ_ERR_ENOMEM;
    }

    if (send_buf->mempool_id >= QBUF_POOL_MEMPOOL_ID_MAX) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, send_buf is not a pooled memory\n",
            EID_ARGS(*eid), id);
        errno = UMQ_ERR_EFAULT;
        goto FREE_BUF;
    }

    // In the tx direction, user_ctx needs to initialize imm data ub_plus type
    umq_buf_pro_t *buf_pro = (umq_buf_pro_t *)send_buf->qbuf_ext;
    umq_ub_imm_t imm_temp = {
        .ub_plus = {
            .type = IMM_TYPE_CONTROL_MSG,
            .umq_id = queue->remote_umq_id,
            .extend_type = IMM_TYPE_EXTEND_UB_PLUS_DEFAULT
        }
    };
    buf_pro->imm_data = imm_temp.value;
    msg_id_alloc = util_id_allocator_get(&g_umq_ub_id_allocator);
    if (msg_id_alloc == UTIL_ID_INVALID) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, msg id exhausted\n", EID_ARGS(*eid), id);
        errno = UMQ_ERR_ENOBUFS;
        goto FREE_BUF;
    }
    msg_id = (uint16_t)msg_id_alloc;
    umq_ub_queue_addr_list_record(umq_ub_queue_addr_list_get(queue), msg_id, *buffer);

    umq_imm_head_t *umq_imm_head = (umq_imm_head_t *)(uintptr_t)send_buf->buf_data;
    ub_fill_umq_imm_head(umq_imm_head, *buffer);

    ub_ref_sge_t *ref_sge = (ub_ref_sge_t *)(uintptr_t)(umq_imm_head + 1);
    uint32_t ref_sge_cnt = umq_ub_ref_sge_cnt(*buffer);
    if (ref_sge_cnt == 0) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, get ref sge cnt failed\n", EID_ARGS(*eid), id);
        goto FREE_BUF;
    }

    uint32_t ref_sge_size = ref_sge_cnt * sizeof(ub_ref_sge_t);
    if (ref_sge_size + (uint32_t)sizeof(umq_imm_head_t) > umq_buf_size_small()) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, the buf num [%u] exceeds the maximum limit\n",
            EID_ARGS(*eid), id, ref_sge_cnt);
        goto FREE_BUF;
    }

    uint32_t mempool_info_size = umq_buf_size_small() - ref_sge_size - (uint32_t)sizeof(umq_imm_head_t);
    char *mempool_info_base = send_buf->buf_data + (uint32_t)sizeof(umq_imm_head_t) +
        ref_sge_cnt * (uint32_t)sizeof(ub_ref_sge_t);

    uint32_t rest_size = (*buffer)->total_data_size;
    uint32_t buf_index = 0;
    urma_sge_t sge;
    uint32_t max_data_size = 0;
    uint32_t used_mempool_info_size = 0;
    mempool_info_ctx_t mempool_info_ctx = {
        .umq_imm_head = umq_imm_head,
    };
    mempool_info_ctx.mempool_info = (ub_mempool_info_t *)(uintptr_t)mempool_info_base;
    mempool_info_ctx.mempool_info_cap = mempool_info_size;
    while ((*buffer) && rest_size != 0) {
        /* Variable-length entries: require at least one header + a plain
         * urma_seg_t before attempting to append; the helper re-checks the
         * exact (possibly larger) seg_size against the remaining cap. */
        if (mempool_info_size - used_mempool_info_size <
                UB_IMPORT_MEMPOOL_INFO_HDR_SIZE + sizeof(urma_seg_t)) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, the buf num [%u] mempool info num [%u] "
                "exceeds the maximum limit\n", EID_ARGS(*eid), id, ref_sge_cnt, umq_imm_head->mempool_num);
            goto FREE_BUF;
        }

        uint32_t written = 0;
        if (fill_big_data_ref_sge(queue, &ref_sge[buf_index], *buffer, &mempool_info_ctx,
                                  &written) != UMQ_SUCCESS) {
            goto FREE_BUF;
        }
        /* Advance the cursor for the next entry; entries that didn't append
         * (mempool already recorded) report written = 0 and leave the cursor untouched. */
        mempool_info_ctx.mempool_info =
            (ub_mempool_info_t *)((uint8_t *)mempool_info_ctx.mempool_info + written);
        used_mempool_info_size += written;
        mempool_info_ctx.mempool_info_cap -= written;

        max_data_size =  (*buffer)->data_size > max_data_size ? (*buffer)->data_size : max_data_size;
        rest_size -= (*buffer)->data_size;
        (*buffer) = QBUF_LIST_NEXT((*buffer));
        ++buf_index;
    }
    if (buf_index >= UMQ_MAX_MSG_ID_NUM) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, the buf index [%u] "
            "exceeds the maximum limit\n", EID_ARGS(*eid), id, buf_index);
    }
    umq_imm_head->mem_interval = get_mem_interval(max_data_size);

    uint64_t user_ctx = (uint64_t)(uintptr_t)send_buf;
    sge.addr = (uint64_t)(uintptr_t)send_buf->buf_data;
    sge.len = sizeof(umq_imm_head_t) +
        buf_index * sizeof(ub_ref_sge_t) + used_mempool_info_size;
    sge.tseg = umq_ub_queue_cfg_get(queue)->dev_ctx->tseg_list[send_buf->mempool_id];
    umq_ub_imm_t imm = {.ub_plus = {
        .type = IMM_TYPE_CONTROL_MSG,
        .umq_id = queue->remote_umq_id,
        .msg_id = msg_id,
        .msg_num = (uint16_t)buf_index,
        .extend_type = IMM_TYPE_EXTEND_PULL_MEM
    }};
    int ret = umq_ub_send_imm(queue, imm.value, &sge, user_ctx);
    if (ret != UMQ_SUCCESS) {
        umq_ub_big_data_id_release(queue, msg_id);
        umq_buf_free(send_buf);
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, umq_ub_send_imm failed, status: %d\n",
            EID_ARGS(*eid), id, ret);
        return ret;
    }
    return UMQ_SUCCESS;

FREE_BUF:
    if (msg_id_alloc != UTIL_ID_INVALID) {
        umq_ub_big_data_id_release(queue, msg_id);
    }
    umq_buf_free(send_buf);
    return UMQ_FAIL;
}

int umq_ub_plus_fill_wr_impl(umq_buf_t *qbuf, ub_queue_t *queue, urma_jfs_wr_t *urma_wr_ptr,
                             urma_sge_t *sges, uint32_t remain_tx)
{
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    uint32_t max_sge_num = qcfg->max_tx_sge;
    urma_target_jetty_t *tjetty = queue->bind_ctx->tjetty[UB_QUEUE_JETTY_IO];
    urma_sge_t *sges_ptr;
    umq_buf_t *buffer = qbuf;
    uint32_t wr_index = 0;
    uint32_t sge_index = 0;
    urma_target_seg_t **tseg_list = qcfg->dev_ctx->tseg_list;
    uint32_t remote_rx_buf_size = queue->remote_rx_buf_size;
    uint32_t sge_num = 0;
    urma_eid_t *eid = &queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid;
    uint32_t id = queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id;

    umq_buf_t *real_buf = NULL;
    while (buffer != NULL) {
        umq_buf_pro_t *buf_pro = (umq_buf_pro_t *)buffer->qbuf_ext;
        buf_pro->flag.value = 0;
        buf_pro->flag.bs.complete_enable = 1;
        buf_pro->flag.bs.solicited_enable = 1;
        buf_pro->opcode = UMQ_OPC_SEND_IMM;
        uint32_t rest_size = buffer->total_data_size;
        if (rest_size > remote_rx_buf_size) {
            int ret = umq_ub_send_big_data(queue, &buffer);
            if (ret != UMQ_SUCCESS) {
                UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, send big data failed, status: %d\n",
                    EID_ARGS(*eid), id, ret);
                return ret;
            }
            if (buffer) {
                continue;
            } else if (buffer == NULL && wr_index != 0) {
                break;
            }
            return 0;
        }
        if (rest_size > qcfg->tx_buf_size) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, total data size[%u] exceed "
                "max tx size[%u]\n", EID_ARGS(*eid), id, rest_size, qcfg->tx_buf_size);
            return -UMQ_ERR_EINVAL;
        }
        /* sges is defined as two-dimensional array, cast to a one-dimensional array for passing, and within the
         * `umq_ub_plus_fill_wr_impl`, it is assigned by jumping in groups of max_sge_num. */
        sge_index = wr_index * max_sge_num;
        sges_ptr = &sges[sge_index];
        sge_num = 0;
        uint64_t user_ctx = (uint64_t)(uintptr_t)buffer;
        while (buffer && rest_size > 0) { // try to add up to total_size
            if (sge_num++ >= max_sge_num) {
                UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, sge num exceed max sge num[%u]\n",
                    EID_ARGS(*eid), id, max_sge_num);
                return -UMQ_ERR_EINVAL;
            }
            sges_ptr->addr = (uint64_t)(uintptr_t)buffer->buf_data;
            sges_ptr->len = buffer->data_size;
            sges_ptr->user_tseg = NULL;
            if (buffer->mempool_without_data == 1) {
                real_buf = umq_data_to_head(buffer->buf_data);
                if (real_buf == NULL) {
                    UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, get real buf failed\n",
                        EID_ARGS(*eid), id);
                    return -UMQ_ERR_EINVAL;
                }
            } else {
                real_buf = buffer;
            }

            if (real_buf->mempool_id == QBUF_POOL_MEMPOOL_ID_MAX) {
                UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, ub only supports using pooled memory\n",
                    EID_ARGS(*eid), id);
                return -UMQ_ERR_EFAULT;
            }
            sges_ptr->tseg = tseg_list[buffer->mempool_id];
            if (sges_ptr->tseg == NULL) {
                UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, mempool %u tseg not exist\n",
                    EID_ARGS(*eid), id, real_buf->mempool_id);
                return -UMQ_ERR_EINVAL;
            }
            sges_ptr++;

            if (rest_size < buffer->data_size) { // if cannot add up to total_size, return fail
                UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, cannot put together tx buffer, rest size"
                    " is negative\n", EID_ARGS(*eid), id);
                return -UMQ_ERR_EINVAL;
            }

            rest_size -= buffer->data_size;
            buffer = QBUF_LIST_NEXT(buffer);
        }
        if (rest_size != 0) { // if cannot add up to total_size, return fail
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, cannot put together enough tx buffer\n",
                EID_ARGS(*eid), id);
            return -UMQ_ERR_ENOMEM;
        }

        urma_wr_ptr->user_ctx = user_ctx;
        urma_wr_ptr->send.src.sge = &sges[sge_index];
        urma_wr_ptr->send.src.num_sge = sge_num;
        urma_wr_ptr->send.imm_data = buf_pro->imm_data;
        urma_wr_ptr->opcode = URMA_OPC_SEND_IMM;
        urma_wr_ptr->flag.value = buf_pro->flag.value;
        urma_wr_ptr->tjetty = tjetty;
        urma_wr_ptr++;
        (urma_wr_ptr - 1)->next = urma_wr_ptr;
        wr_index++;
        if ((wr_index == remain_tx || wr_index == UMQ_BATCH_SIZE) && buffer != NULL) {
            // wr count exceed remain_tx or UMQ_BATCH_SIZE
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, wr count %u exceeds remain_tx %u or "
                "max_post_size %d, not supported\n", EID_ARGS(*eid), id, wr_index, remain_tx, UMQ_BATCH_SIZE);
            return -UMQ_ERR_EINVAL;
        }
    }
    (urma_wr_ptr - 1)->next = NULL;
    return wr_index;
}

static void umq_ub_merge_rx_buffer(umq_buf_t *cur_buf, umq_buf_t **previous_last)
{
    umq_buf_t *tmp_buf = cur_buf;
    if (*previous_last != NULL) {
        (*previous_last)->qbuf_next = tmp_buf;
    }
    uint32_t rest_data_size = tmp_buf->total_data_size;
    while (tmp_buf && rest_data_size > 0) {
        if (rest_data_size <= tmp_buf->data_size) {
            tmp_buf->qbuf_next = NULL;
            *previous_last = tmp_buf;
            break;
        }
        rest_data_size -= tmp_buf->data_size;
        tmp_buf = tmp_buf->qbuf_next;
    }
}

static int umq_report_incomplete_and_merge_rx(
    ub_queue_t *queue, int max_rx_ctx, umq_buf_t **buf, umq_buf_t **previous_last)
{
    int buf_cnt = 0;
    if (!queue->tx_flush_done || queue->rx_flush_done || queue->state != QUEUE_STATE_ERR) {
        return buf_cnt;
    }
    rx_buf_ctx_t *rx_buf_ctx;
    for (; buf_cnt < max_rx_ctx; buf_cnt++) {
        rx_buf_ctx = queue_rx_buf_ctx_flush(&umq_ub_queue_cfg_get(queue)->jfr_ctx[UB_QUEUE_JETTY_IO]->rx_buf_ctx_list);
        if (rx_buf_ctx == NULL) {
            break;
        }
        buf[buf_cnt] = rx_buf_ctx->buffer;
        buf[buf_cnt]->buf_data = 0;
        buf[buf_cnt]->io_direction = UMQ_IO_RX;
        buf[buf_cnt]->status = UMQ_BUF_WR_FLUSH_ERR;
        umq_ub_merge_rx_buffer(buf[buf_cnt], previous_last);
    }

    if (buf_cnt == 0) {
        queue->rx_flush_done = true;
    }
    return buf_cnt;
}

void umq_ub_fill_rx_buffer(ub_queue_t *queue, int rx_cnt)
{
    urma_eid_t *eid = &queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid;
    uint32_t id = queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id;
    uint32_t headroom_size = umq_qbuf_headroom_get();
    uint32_t factor = (umq_qbuf_mode_get() == UMQ_BUF_SPLIT) ? 0 : sizeof(umq_buf_t);
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    if (qcfg->rx_buf_size <= headroom_size + factor) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, post rx failed, rx_buf_size(%u) <= "
            "headroom_size(%u) + factor(%u)\n", EID_ARGS(*eid), id, qcfg->rx_buf_size, headroom_size, factor);
        return;
    }
    __atomic_fetch_add(&qcfg->require_rx_count, rx_cnt, __ATOMIC_ACQ_REL);
    uint32_t require_rx_count = umq_get_post_rx_num(qcfg->rx_depth, &qcfg->require_rx_count);
    umq_io_option_t option = {0};
    if (require_rx_count > 0) {
        uint32_t cur_batch_count = 0;
        int ret = UMQ_SUCCESS;
        umq_alloc_option_t rx_option = {UMQ_ALLOC_FLAG_POOL_TYPE, 0, UMQ_ALLOC_POOL_RX};
        do {
            cur_batch_count = require_rx_count > UMQ_BATCH_SIZE ? UMQ_BATCH_SIZE : require_rx_count;
            umq_buf_t *qbuf = umq_buf_alloc(qcfg->rx_buf_size - headroom_size - factor, cur_batch_count,
                UMQ_INVALID_HANDLE, &rx_option);
            if (qbuf == NULL) {
                __atomic_fetch_add(&qcfg->require_rx_count, cur_batch_count, __ATOMIC_ACQ_REL);
                UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, alloc rx failed\n", EID_ARGS(*eid), id);
                break;
            }
            umq_buf_t *bad_buf = NULL;
            ret = umq_ub_post_rx_inner_impl(queue, qbuf, &bad_buf, &option);
            if (ret != UMQ_SUCCESS) {
                UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, post rx failed, status: %d\n",
                    EID_ARGS(*eid), id, ret);
                uint32_t fail_count = 0;
                umq_buf_t *tmp_buf = bad_buf;
                while (tmp_buf) {
                    fail_count++;
                    tmp_buf = tmp_buf->qbuf_next;
                }
                umq_buf_free(bad_buf);
                __atomic_fetch_add(&qcfg->require_rx_count, fail_count, __ATOMIC_ACQ_REL);
                break;
            }
            require_rx_count -= cur_batch_count;
        } while (require_rx_count > 0);
    }
}

int umq_ub_dequeue_with_poll_rx(ub_queue_t *queue, urma_cr_t *cr, umq_buf_t **buf)
{
    int qbuf_cnt = 0;
    // merge rx buffer
    umq_buf_t *previous_last = NULL;
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    if (queue->state == QUEUE_STATE_ERR) {
        return umq_report_incomplete_and_merge_rx(queue, UMQ_BATCH_SIZE, buf, &previous_last);
    }

    int rx_cr_cnt =
        umq_symbol_urma()->urma_poll_jfc(qcfg->jfr_ctx[UB_QUEUE_JETTY_IO]->jfr_jfc, UMQ_BATCH_SIZE, cr);
    if (rx_cr_cnt < 0) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ_URMA_API, "eid: " EID_FMT ", jetty_id: %u, urma_poll_jfc reports rx_cr_cnt[%d]\n",
            EID_ARGS(queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid), queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id,
            rx_cr_cnt);
        return rx_cr_cnt;
    }

    uint32_t success_cnt = 0;
    for (int i = 0; i < rx_cr_cnt; i++) {
        buf[i] = umq_get_buf_by_user_ctx(queue, cr[i].user_ctx, UB_QUEUE_JETTY_IO);
        buf[i]->io_direction = UMQ_IO_RX;
        buf[i]->status = (umq_buf_status_t)cr[i].status;
        if (cr[i].status != URMA_CR_SUCCESS) {
            umq_ub_io_packet_stats(queue, UB_PACKET_STATS_TYPE_RECV_ERROR, 1, qcfg->dev_ctx->io_lock_free);
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ_URMA_CQE, "eid: " EID_FMT ", jetty_id: %u, urma_poll_jfc reports rx cr[%d] "
                "status: %d\n", EID_ARGS(queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid),
                queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id, i, cr[i].status);
        } else {
            umq_buf_t *tmp_buf = buf[i];
            uint32_t total_data_size = cr[i].completion_len;
            tmp_buf->total_data_size = total_data_size;
            while (tmp_buf != NULL && total_data_size > 0) {
                tmp_buf->data_size = total_data_size > tmp_buf->data_size ? tmp_buf->data_size : total_data_size;
                total_data_size -= tmp_buf->data_size;
                tmp_buf = tmp_buf->qbuf_next;
            }
            success_cnt++;
        }
        umq_ub_merge_rx_buffer(buf[i], &previous_last);
        qbuf_cnt++;
    }

    if (qbuf_cnt > 0) {
        umq_ub_io_packet_stats(queue, UB_PACKET_STATS_TYPE_RECV, success_cnt, qcfg->dev_ctx->io_lock_free);
    }

    return qbuf_cnt;
}

int umq_ub_dequeue_plus_with_poll_rx(uint64_t umqh_tp, urma_cr_t *cr, umq_buf_t **buf)
{
    ub_queue_t *queue = (ub_queue_t *)(uintptr_t)umqh_tp;
    // merge rx buffer
    umq_buf_t *previous_last = NULL;
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    if (queue->state == QUEUE_STATE_ERR) {
        return umq_report_incomplete_and_merge_rx(queue, UMQ_BATCH_SIZE, buf, &previous_last);
    }

    int qbuf_cnt = 0;
    urma_eid_t *eid = &queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid;
    uint32_t id = queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id;
    int rx_cr_cnt =
        umq_symbol_urma()->urma_poll_jfc(qcfg->jfr_ctx[UB_QUEUE_JETTY_IO]->jfr_jfc, UMQ_BATCH_SIZE, cr);
    if (rx_cr_cnt < 0) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ_URMA_API, "eid: " EID_FMT ", jetty_id: %u, urma_poll_jfc reports rx_cr_cnt[%d]\n",
            EID_ARGS(*eid), id, rx_cr_cnt);
        return rx_cr_cnt;
    }

    uint32_t success_cnt = 0;
    for (int i = 0; i < rx_cr_cnt; i++) {
        buf[qbuf_cnt] = umq_get_buf_by_user_ctx(queue, cr[i].user_ctx, UB_QUEUE_JETTY_IO);
        if (process_imm_msg(umqh_tp, buf[qbuf_cnt], cr + i) == UMQ_CONTINUE_FLAG) {
            continue;
        }
        buf[qbuf_cnt]->io_direction = UMQ_IO_RX;
        buf[qbuf_cnt]->status = (umq_buf_status_t)cr[i].status;
        if (cr[i].status != URMA_CR_SUCCESS) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ_URMA_CQE, "eid: " EID_FMT ", jetty_id: %u, urma_poll_jfc reports rx cr[%d] "
                "status: %d\n", EID_ARGS(*eid), id, i, cr[i].status);
        } else {
            umq_buf_t *tmp_buf = buf[qbuf_cnt];
            uint32_t total_data_size = cr[i].completion_len;
            tmp_buf->total_data_size = total_data_size;
            while (tmp_buf != NULL && total_data_size > 0) {
                tmp_buf->data_size = total_data_size > tmp_buf->data_size ? tmp_buf->data_size : total_data_size;
                total_data_size -= tmp_buf->data_size;
                tmp_buf = tmp_buf->qbuf_next;
            }
            success_cnt++;
        }
        umq_ub_merge_rx_buffer(buf[qbuf_cnt], &previous_last);
        ++qbuf_cnt;
    }

    if (success_cnt > 0) {
        umq_ub_io_packet_stats(queue, UB_PACKET_STATS_TYPE_RECV, success_cnt, qcfg->dev_ctx->io_lock_free);
    }

    if (rx_cr_cnt != 0) {
        umq_ub_fill_rx_buffer(queue, rx_cr_cnt);
    }
    return qbuf_cnt;
}

void process_bad_qbuf(umq_buf_t *bad_qbuf, umq_buf_t *qbuf, ub_queue_t *queue)
{
    umq_buf_t *tmp_qbuf = qbuf;
    uint32_t count = 0;
    umq_buf_t *previous = NULL;
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    while (tmp_qbuf != NULL && tmp_qbuf != bad_qbuf) {
        count++;
        uint32_t rest_data_size = tmp_qbuf->total_data_size;
        if (rest_data_size == 0) {
            previous = tmp_qbuf;
            tmp_qbuf = tmp_qbuf->qbuf_next;
            continue;
        }
        while (tmp_qbuf && rest_data_size > 0) {
            if (rest_data_size < tmp_qbuf->data_size) {
                UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, cannot put together tx buffer, rest size"
                    " is negative\n", EID_ARGS(queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid),
                    queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id);
                return;
            }
            if (rest_data_size == tmp_qbuf->data_size) {
                previous = tmp_qbuf;
            }
            rest_data_size -= tmp_qbuf->data_size;
            tmp_qbuf = tmp_qbuf->qbuf_next;
        }
    }
    if (previous && tmp_qbuf == bad_qbuf) {
        // break chain of succeed qbuf and failed qbuf on tx
        previous->qbuf_next = NULL;
    }
    umq_ub_io_packet_stats(queue, UB_PACKET_STATS_TYPE_SEND, count, qcfg->dev_ctx->io_lock_free);
    umq_inc_ref(qcfg->dev_ctx->io_lock_free, &queue->tx_outstanding, count);
}

void umq_ub_enqueue_with_poll_tx(ub_queue_t *queue, umq_buf_t **buf)
{
    urma_cr_t cr[UMQ_BATCH_SIZE];
    urma_eid_t *eid = &queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid;
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    uint32_t id = queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id;
    int tx_cr_cnt = umq_symbol_urma()->urma_poll_jfc(queue->jfs_jfc[UB_QUEUE_JETTY_IO], UMQ_BATCH_SIZE, cr);
    if (tx_cr_cnt < 0) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ_URMA_API, "eid: " EID_FMT ", jetty_id: %u, urma_poll_jfc reports tx_cr_cnt[%d]\n",
            EID_ARGS(*eid), id, tx_cr_cnt);
        return;
    }

    int32_t qbuf_cnt = 0;
    uint32_t success_cnt = 0;
    uint32_t failed_cnt = 0;
    for (int i = 0; i < tx_cr_cnt; i++) {
        if (cr[i].status != URMA_CR_SUCCESS) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ_URMA_CQE, "eid: " EID_FMT ", jetty_id: %u, urma_poll_jfc reports tx cr[%d] "
                "status: %d\n", EID_ARGS(*eid), id, i, cr[i].status);
            if (cr[i].status == URMA_CR_WR_FLUSH_ERR_DONE) {
                if (queue->state == QUEUE_STATE_ERR) {
                    queue->tx_flush_done = true;
                }
                continue;
            }
            if (cr[i].status == URMA_CR_WR_SUSPEND_DONE) {
                continue;
            }
            failed_cnt++;
        } else {
            success_cnt++;
        }

        buf[qbuf_cnt] = (umq_buf_t *)(uintptr_t)cr[i].user_ctx;
        (void)umq_buf_break_and_free(buf[qbuf_cnt]);
        ++qbuf_cnt;
    }
    if (success_cnt > 0) {
        umq_ub_io_packet_stats(queue, UB_PACKET_STATS_TYPE_SEND_SUCCESS, success_cnt, qcfg->dev_ctx->io_lock_free);
    }

    if (failed_cnt > 0) {
        umq_ub_io_packet_stats(queue, UB_PACKET_STATS_TYPE_SEND_ERROR, success_cnt, qcfg->dev_ctx->io_lock_free);
    }
    umq_dec_ref(qcfg->dev_ctx->io_lock_free, &queue->tx_outstanding, qbuf_cnt);
}

void umq_ub_enqueue_plus_with_poll_tx(ub_queue_t *queue, umq_buf_t **buf)
{
    urma_cr_t cr[UMQ_BATCH_SIZE];
    urma_eid_t *eid = &queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid;
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    uint32_t id = queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id;
    int tx_cr_cnt = umq_symbol_urma()->urma_poll_jfc(queue->jfs_jfc[UB_QUEUE_JETTY_IO], UMQ_BATCH_SIZE, cr);
    if (tx_cr_cnt < 0) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ_URMA_API, "eid: " EID_FMT ", jetty_id: %u, urma_poll_jfc reports tx_cr_cnt[%d]\n",
            EID_ARGS(*eid), id, tx_cr_cnt);
        return;
    }

    int32_t qbuf_cnt = 0;
    uint32_t success_cnt = 0;
    uint32_t failed_cnt = 0;
    int ret = UMQ_SUCCESS;
    for (int i = 0; i < tx_cr_cnt; i++) {
        if (cr[i].status != URMA_CR_SUCCESS) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ_URMA_CQE, "eid: " EID_FMT ", jetty_id: %u, urma_poll_jfc reports tx cr[%d] "
                "status: %d\n", EID_ARGS(*eid), id, i, cr[i].status);
            if (cr[i].status == URMA_CR_WR_FLUSH_ERR_DONE) {
                if (queue->state == QUEUE_STATE_ERR) {
                    queue->tx_flush_done = true;
                }
                continue;
            }
            if (cr[i].status == URMA_CR_WR_SUSPEND_DONE) {
                continue;
            }
            failed_cnt++;
        } else {
            success_cnt++;
        }

        if (cr[i].user_ctx == 0) {
            umq_dec_ref(qcfg->dev_ctx->io_lock_free, &queue->tx_outstanding, 1);
            continue;
        }
        umq_dec_ref(qcfg->dev_ctx->io_lock_free, &queue->tx_outstanding, 1);
        buf[qbuf_cnt] = (umq_buf_t *)(uintptr_t)cr[i].user_ctx;
        buf[qbuf_cnt]->io_direction = UMQ_IO_TX;
        buf[qbuf_cnt]->status = (umq_buf_status_t)cr[i].status;
        umq_buf_pro_t *buf_pro = (umq_buf_pro_t *)buf[qbuf_cnt]->qbuf_ext;
        umq_ub_imm_t imm = {.value = buf_pro->imm_data};
        if (imm.ub_plus.type == IMM_TYPE_CONTROL_MSG &&
            imm.ub_plus.extend_type == IMM_TYPE_EXTEND_PULL_MEM_DONE) {
            user_ctx_t *user_ctx = (user_ctx_t *)buf[qbuf_cnt]->buf_data;
            user_ctx->wr_cnt++;
            if (user_ctx->wr_cnt == user_ctx->wr_total) {
                ret = umq_ub_read_done(queue, user_ctx->msg_id);
                if (ret != UMQ_SUCCESS) {
                    UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, umq ub send imm failed, "
                        "status: %d\n", EID_ARGS(*eid), id, ret);
                }
                umq_buf_t *tmp = buf[qbuf_cnt];
                if (user_ctx->dst_buf) {
                    buf[qbuf_cnt] = user_ctx->dst_buf;
                    buf[qbuf_cnt]->io_direction = UMQ_IO_RX;
                    ++qbuf_cnt;
                }
                umq_buf_free(tmp);
            }
            continue;
        }
        (void)umq_buf_break_and_free(buf[qbuf_cnt]);
        ++qbuf_cnt;
    }

    if (success_cnt > 0) {
        umq_ub_io_packet_stats(queue, UB_PACKET_STATS_TYPE_SEND_SUCCESS, success_cnt, qcfg->dev_ctx->io_lock_free);
    }

    if (failed_cnt > 0) {
        umq_ub_io_packet_stats(queue, UB_PACKET_STATS_TYPE_SEND_ERROR, failed_cnt, qcfg->dev_ctx->io_lock_free);
    }
}

int umq_ub_send_imm(ub_queue_t *queue, uint64_t imm_value, urma_sge_t *sge, uint64_t user_ctx)
{
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    urma_eid_t *eid = &queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid;
    uint32_t id = queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id;
    if (queue->bind_ctx == NULL) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, umq has not been binded\n", EID_ARGS(*eid), id);
        return -UMQ_ERR_ENODEV;
    }

    urma_jfs_wr_t urma_wr = {
        .send = {.src = {.sge = sge, .num_sge = (sge == NULL) ? 0 : 1}, .imm_data = imm_value },
        .user_ctx = user_ctx,
        .flag = { .bs = { .complete_enable = 1, .inline_flag = 0, } },
        .tjetty = queue->bind_ctx->tjetty[UB_QUEUE_JETTY_IO],
        .opcode = URMA_OPC_SEND_IMM};
    urma_jfs_wr_t *bad_wr = NULL;
    uint64_t start_timestamp = umq_perf_get_start_timestamp();
    uint64_t tp_start = umq_trace_timestamp_get();
    urma_status_t status = umq_symbol_urma()->urma_post_jetty_send_wr(queue->jetty[UB_QUEUE_JETTY_IO],
        &urma_wr, &bad_wr);
    umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_POST_SEND, start_timestamp);
    uint64_t delta_ns = umq_trace_write_delta(tp_start);
    umq_trace_sub_record(UMQ_TRACE_TYPE_POST, UMQ_URMA_FUNC_FC_POST_TX, tp_start, delta_ns);
    if (status != URMA_SUCCESS) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ_URMA_API, "local eid: " EID_FMT ", local jetty_id: %u, remote eid: " EID_FMT ", "
            "remote jetty_id: %u, urma_post_jetty_send_wr failed, status: %d\n", EID_ARGS(*eid), id,
            EID_ARGS(queue->bind_ctx->tjetty[UB_QUEUE_JETTY_IO]->id.eid),
            queue->bind_ctx->tjetty[UB_QUEUE_JETTY_IO]->id.id, (int)status);
        return umq_status_convert(status);
    }
    umq_ub_io_packet_stats(queue, UB_PACKET_STATS_TYPE_SEND, 1, qcfg->dev_ctx->io_lock_free);
    umq_inc_ref(qcfg->dev_ctx->io_lock_free, &queue->tx_outstanding, 1);
    return UMQ_SUCCESS;
}

int umq_ub_write_imm(uint64_t umqh_tp, uint64_t target_addr, uint32_t len, uint64_t imm_value)
{
    ub_queue_t *queue = (ub_queue_t *)(uintptr_t)umqh_tp;
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    urma_eid_t *eid = &queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid;
    uint32_t id = queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id;
    if (queue->bind_ctx == NULL) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, umq has not been binded\n", EID_ARGS(*eid), id);
        return -UMQ_ERR_ENODEV;
    }

    /* Prepare src_sge. */
    uint8_t src = 1;
    urma_sge_t src_sge = {
        .addr = (uint64_t)(uintptr_t)&src,
        .len = 1,
        .tseg = qcfg->dev_ctx->tseg_list[UMQ_QBUF_DEFAULT_MEMPOOL_ID],
    };

    /* Prepare dst_sge. */
    urma_sge_t dst_sge = {
        .addr = target_addr,
        .len = len,
        .user_tseg = NULL,
        .tseg = (queue->bind_ctx->tseg_table != NULL)
                    ? umq_ub_tseg_lookup(queue->bind_ctx->tseg_table, UMQ_QBUF_DEFAULT_MEMPOOL_ID)
                    : NULL,
    };
    if (dst_sge.tseg == NULL) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, mempool id %u tseg does not exist\n",
            EID_ARGS(*eid), id, UMQ_QBUF_DEFAULT_MEMPOOL_ID);
        return -UMQ_ERR_ENOMEM;
    }

    /* WRITE to dst_sge. */
    urma_jfs_wr_t urma_wr = {
        .opcode = URMA_OPC_WRITE_IMM,
        .flag.bs.solicited_enable = URMA_SOLICITED_ENABLE,
        .flag.bs.inline_flag = URMA_INLINE_ENABLE,
        .tjetty = queue->bind_ctx->tjetty[UB_QUEUE_JETTY_IO],
        .user_ctx = UINT16_MAX,     // do not report TX events
        .rw = {
            .src = {.sge = &src_sge, .num_sge = 1},
            .dst = {.sge = &dst_sge, .num_sge = 1},
            .notify_data = imm_value, },
        .next = NULL
    };

    urma_jfs_wr_t *bad_wr = NULL;
    uint64_t start_timestamp = umq_perf_get_start_timestamp();
    urma_status_t status = umq_symbol_urma()->urma_post_jetty_send_wr(queue->jetty[UB_QUEUE_JETTY_IO],
        &urma_wr, &bad_wr);
    umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_POST_SEND, start_timestamp);
    if (status != URMA_SUCCESS) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ_URMA_API, "local eid: " EID_FMT ", local jetty_id: %u, remote eid: " EID_FMT ", "
            "remote jetty_id: %u, urma_post_jetty_send_wr failed, status: %d\n", EID_ARGS(*eid), id,
            EID_ARGS(queue->bind_ctx->tjetty[UB_QUEUE_JETTY_IO]->id.eid),
            queue->bind_ctx->tjetty[UB_QUEUE_JETTY_IO]->id.id, (int)status);
        return umq_status_convert(status);
    }
    umq_ub_io_packet_stats(queue, UB_PACKET_STATS_TYPE_SEND, 1, qcfg->dev_ctx->io_lock_free);
    return UMQ_SUCCESS;
}

int umq_ub_fill_wr_impl(umq_buf_t *qbuf, ub_queue_t *queue, urma_jfs_wr_t *urma_wr_ptr,
                        urma_sge_t *sges, uint32_t remain_tx)
{
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    uint32_t max_sge_num = qcfg->max_tx_sge;
    urma_target_jetty_t *tjetty = queue->bind_ctx->tjetty[UB_QUEUE_JETTY_IO];
    urma_sge_t *sges_ptr;
    umq_buf_t *buffer = qbuf;
    uint32_t wr_index = 0;
    uint32_t sge_index = 0;
    urma_target_seg_t **tseg_list = qcfg->dev_ctx->tseg_list;
    uint32_t max_send_size =
        (queue->remote_rx_buf_size > qcfg->tx_buf_size) ? qcfg->tx_buf_size : queue->remote_rx_buf_size;
    uint32_t sge_num = 0;
    urma_eid_t *eid = &queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.eid;
    uint32_t id = queue->jetty[UB_QUEUE_JETTY_IO]->jetty_id.id;
    umq_buf_t *real_buf = NULL;
    while (buffer != NULL) {
        umq_buf_pro_t *buf_pro = (umq_buf_pro_t *)buffer->qbuf_ext;
        buf_pro->flag.value = 0;
        buf_pro->flag.bs.complete_enable = 1;
        buf_pro->flag.bs.solicited_enable = 1;
        buf_pro->opcode = UMQ_OPC_SEND;

        uint32_t rest_size = buffer->total_data_size;
        if (rest_size > max_send_size) {
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, total data size[%u] exceed max_send_size[%u]"
                "\n", EID_ARGS(*eid), id, rest_size, max_send_size);
            return -UMQ_ERR_EINVAL;
        }
        /* sges is defined as two-dimensional array, cast to a one-dimensional array for passing, and within the
         * `umq_ub_fill_wr_impl`, it is assigned by jumping in groups of max_sge_num. */
        sge_index = wr_index * max_sge_num;
        sges_ptr = &sges[sge_index];
        uint64_t user_ctx = (uint64_t)(uintptr_t)buffer;
        sge_num = 0;
        while (buffer && rest_size > 0) { // try to add up to total_size
            if (sge_num++ >= max_sge_num) {
                UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, sge num exceed max sge num[%u]\n",
                    EID_ARGS(*eid), id, max_sge_num);
                return -UMQ_ERR_EINVAL;
            }
            sges_ptr->addr = (uint64_t)(uintptr_t)buffer->buf_data;
            sges_ptr->len = buffer->data_size;
            sges_ptr->user_tseg = NULL;
            if (buffer->mempool_without_data == 1) {
                real_buf = umq_data_to_head(buffer->buf_data);
                if (real_buf == NULL) {
                    UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, get real buf failed\n",
                        EID_ARGS(*eid), id);
                    return -UMQ_ERR_EINVAL;
                }
            } else {
                real_buf = buffer;
            }

            if (real_buf->mempool_id == QBUF_POOL_MEMPOOL_ID_MAX) {
                UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, ub only supports using pooled memory\n",
                    EID_ARGS(*eid), id);
                return -UMQ_ERR_EFAULT;
            }
            if (real_buf->mempool_id >= UMQ_MAX_TSEG_NUM) {
                UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "the buf mempool id [%u] exceeds max value [%u]\n",
                    real_buf->mempool_id, UMQ_MAX_TSEG_NUM);
                return -UMQ_ERR_EINVAL;
            }
            sges_ptr->tseg = tseg_list[real_buf->mempool_id];
            if (sges_ptr->tseg == NULL) {
                UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, mempool %u tseg not exist\n",
                    EID_ARGS(*eid), id, real_buf->mempool_id);
                return -UMQ_ERR_EINVAL;
            }
            sges_ptr++;

            if (rest_size < buffer->data_size) { // if cannot add up to total_size, return fail
                UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, cannot put together tx buffer, rest size"
                    " is negative\n", EID_ARGS(*eid), id);
                return -UMQ_ERR_EINVAL;
            }

            rest_size -= buffer->data_size;
            buffer = QBUF_LIST_NEXT(buffer);
        }
        if (rest_size != 0) { // if cannot add up to total_size, return fail
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, cannot put together enough tx buffer\n",
                EID_ARGS(*eid), id);
            return -UMQ_ERR_ENOMEM;
        }

        urma_wr_ptr->user_ctx = user_ctx;
        urma_wr_ptr->send.src.sge = &sges[sge_index];
        urma_wr_ptr->send.src.num_sge = sge_num;
        urma_wr_ptr->opcode = URMA_OPC_SEND;
        urma_wr_ptr->flag.value = buf_pro->flag.value;
        urma_wr_ptr->tjetty = tjetty;
        urma_wr_ptr++;
        (urma_wr_ptr - 1)->next = urma_wr_ptr;
        wr_index++;
        if ((wr_index == remain_tx || wr_index == UMQ_BATCH_SIZE) && buffer != NULL) {
            // wr count exceed remain_tx or UMQ_BATCH_SIZE
            UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "eid: " EID_FMT ", jetty_id: %u, wr count %u exceeds remain_tx %u or "
                "max_post_size %d, not supported\n", EID_ARGS(*eid), id, wr_index, remain_tx, UMQ_BATCH_SIZE);
            return -UMQ_ERR_EINVAL;
        }
    }
    (urma_wr_ptr - 1)->next = NULL;
    return wr_index;
}

void umq_flush_rx(ub_queue_t *queue, uint32_t max_retry_times)
{
    int rx_cnt = 0;
    uint32_t retry_times = 0;
    umq_buf_t *buf[UMQ_BATCH_SIZE];
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    uint32_t remain = umq_ub_pjfr_depth(queue) - __atomic_load_n(&qcfg->require_rx_count, __ATOMIC_ACQUIRE);
    while (remain > 0 && retry_times < max_retry_times) {
        rx_cnt = umq_ub_poll_rx((uint64_t)(uintptr_t)queue, buf, UMQ_BATCH_SIZE, NULL);
        if (rx_cnt < 0) {
            return;
        }
        for (int i = 0; i < rx_cnt; i++) {
            umq_buf_free(buf[i]);
        }
        remain -= (uint32_t)rx_cnt;
        retry_times++;
    }
}

void umq_flush_tx(ub_queue_t *queue, uint32_t max_retry_times)
{
    int tx_cnt = 0;
    uint32_t retry_times = 0;
    umq_buf_t *buf[UMQ_BATCH_SIZE];
    umq_io_option_t option = {0};
    while (!queue->tx_flush_done && retry_times < max_retry_times) {
        tx_cnt = umq_ub_poll_tx((uint64_t)(uintptr_t)queue, buf, UMQ_BATCH_SIZE, &option);
        if (tx_cnt < 0) {
            return;
        }
        for (int i = 0; i < tx_cnt; i++) {
            (void)umq_buf_break_and_free(buf[i]);
        }
        retry_times++;
    }
}

/**
 * fc enable && is main umq: jfc cnt = 2, use io jfr jfce
 * fc disable && is main umq: jfc cnt = 1, use io jfr jfce
 * fc enable && is sub umq: jfc cnt = 1, use fc jfr jfce
 * fc disable && is sub umq: jfc cnt = 0, return 0
 */
int umq_ub_wait_rx_interrupt(ub_queue_t *queue, int time_out, urma_jfc_t *jfc[])
{
    uint32_t jfc_cnt = 0;
    urma_jfce_t *jfr_jfce = NULL;
    bool share_fc_jfr = (UMQ_UB_ENABLE_SHARE_FC_JFR && is_umq_ub_sub_queue(queue->create_flag));
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    if (queue->flow_control != NULL && !share_fc_jfr) {
        jfc_cnt++;
        jfr_jfce = qcfg->jfr_ctx[UB_QUEUE_JETTY_FLOW_CONTROL]->jfr_jfce;
    }

    if (!is_umq_ub_sub_queue(queue->create_flag)) {
        jfc_cnt++;
        jfr_jfce = qcfg->jfr_ctx[UB_QUEUE_JETTY_IO]->jfr_jfce;
    }

    if (jfr_jfce == NULL) {
        return 0;
    }

    urma_jfc_t *temp_jfc[jfc_cnt];
    uint64_t tp_wait_start = umq_trace_timestamp_get();
    uint64_t start_timestamp = umq_perf_get_start_timestamp();
    int p_num = umq_symbol_urma()->urma_wait_jfc(jfr_jfce, jfc_cnt, time_out, temp_jfc);
    umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_WAIT_RX, start_timestamp);
    uint64_t wait_delta = umq_trace_write_delta(tp_wait_start);
    umq_trace_sub_record(UMQ_TRACE_TYPE_WAIT, UMQ_URMA_FUNC_WAIT_RX_JFC, tp_wait_start, wait_delta);
    if (p_num <= 0) {
        return p_num;
    }
    uint32_t nevents[p_num];
    for (int i = 0; i < p_num; i++) {
        nevents[i] = 1;
        jfc[i] = temp_jfc[i];
        if (queue->flow_control != NULL && !share_fc_jfr &&
            temp_jfc[i] == qcfg->jfr_ctx[UB_QUEUE_JETTY_FLOW_CONTROL]->jfr_jfc) {
            queue->flow_control->rx_fc_interrupt = true;
        }
    }
    uint64_t tp_ack_start = umq_trace_timestamp_get();
    start_timestamp = umq_perf_get_start_timestamp();
    umq_symbol_urma()->urma_ack_jfc(temp_jfc, nevents, p_num);
    umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_ACK_RX, start_timestamp);
    uint64_t ack_delta = umq_trace_write_delta(tp_ack_start);
    umq_trace_sub_record(UMQ_TRACE_TYPE_WAIT, UMQ_URMA_FUNC_ACK_RX_JFC, tp_ack_start, ack_delta);
    return p_num;
}

int umq_ub_wait_tx_interrupt(ub_queue_t *queue, int time_out, urma_jfc_t *jfc[])
{
    ub_queue_cfg_t *qcfg = umq_ub_queue_cfg_get(queue);
    uint32_t jfc_cnt = 1;
    if (queue->flow_control != NULL) {
        jfc_cnt++;
    }

    urma_jfc_t *temp_jfc[jfc_cnt];
    uint64_t tp_wait_start = umq_trace_timestamp_get();
    uint64_t start_timestamp = umq_perf_get_start_timestamp();
    int p_num = umq_symbol_urma()->urma_wait_jfc(qcfg->jfs_jfce, jfc_cnt, time_out, temp_jfc);
    umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_WAIT_TX, start_timestamp);
    uint64_t wait_delta = umq_trace_write_delta(tp_wait_start);
    umq_trace_sub_record(UMQ_TRACE_TYPE_WAIT, UMQ_URMA_FUNC_WAIT_TX_JFC, tp_wait_start, wait_delta);
    if (p_num <= 0) {
        return p_num;
    }
    uint32_t nevents[p_num];
    for (int i = 0; i < p_num; i++) {
        nevents[i] = 1;
        jfc[i] = temp_jfc[i];
        if (queue->flow_control != NULL && temp_jfc[i] == queue->jfs_jfc[UB_QUEUE_JETTY_FLOW_CONTROL]) {
            queue->flow_control->tx_fc_interrupt = true;
        }
    }
    uint64_t tp_ack_start = umq_trace_timestamp_get();
    start_timestamp = umq_perf_get_start_timestamp();
    umq_symbol_urma()->urma_ack_jfc(temp_jfc, nevents, p_num);
    umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_ACK_TX, start_timestamp);
    uint64_t ack_delta = umq_trace_write_delta(tp_ack_start);
    umq_trace_sub_record(UMQ_TRACE_TYPE_WAIT, UMQ_URMA_FUNC_ACK_TX_JFC, tp_ack_start, ack_delta);
    return p_num;
}

int umq_ub_wait_tp_handle_tx_interrupt(urma_jfce_t *jfs_jfce, int time_out, urma_jfc_t *jfc[], bool fc_enable)
{
    uint32_t jfc_cnt = 1;
    if (fc_enable) {
        jfc_cnt++;
    }

    urma_jfc_t *temp_jfc[jfc_cnt];
    uint64_t tp_wait_start = umq_trace_timestamp_get();
    uint64_t start_timestamp = umq_perf_get_start_timestamp();
    int p_num = umq_symbol_urma()->urma_wait_jfc(jfs_jfce, jfc_cnt, time_out, temp_jfc);
    umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_WAIT_TX, start_timestamp);
    uint64_t wait_delta = umq_trace_write_delta(tp_wait_start);
    umq_trace_sub_record(UMQ_TRACE_TYPE_WAIT, UMQ_URMA_FUNC_WAIT_TX_JFC, tp_wait_start, wait_delta);
    if (p_num <= 0) {
        return p_num;
    }
    uint32_t nevents[p_num];
    for (int i = 0; i < p_num; i++) {
        nevents[i] = 1;
        jfc[i] = temp_jfc[i];
    }
    uint64_t tp_ack_start = umq_trace_timestamp_get();
    start_timestamp = umq_perf_get_start_timestamp();
    umq_symbol_urma()->urma_ack_jfc(temp_jfc, nevents, p_num);
    umq_perf_record_write(UMQ_PERF_RECORD_TRANSPORT_ACK_TX, start_timestamp);
    uint64_t ack_delta = umq_trace_write_delta(tp_ack_start);
    umq_trace_sub_record(UMQ_TRACE_TYPE_WAIT, UMQ_URMA_FUNC_ACK_TX_JFC, tp_ack_start, ack_delta);
    return p_num;
}

int umq_flow_control_stats_get(uint64_t umqh_tp, umq_flow_control_stats_t *flow_control_stats)
{
    ub_queue_t *queue = (ub_queue_t *)(uintptr_t)umqh_tp;
    if (queue->flow_control == NULL) {
        UMQ_VLOG_ERR(VLOG_UMQ, "flow control disabled\n");
        return -UMQ_ERR_EINVAL;
    }

    ub_credit_pool_t *pool = &umq_ub_queue_cfg_get(queue)->jfr_ctx[UB_QUEUE_JETTY_IO]->credit;
    pool->ops.stats_query(pool, &flow_control_stats->pool_credit);
    queue->flow_control->ops.stats_query(queue->flow_control, queue, flow_control_stats);
    return UMQ_SUCCESS;
}

void umq_ub_ack_import_tseg(ub_queue_t *queue)
{
    wait_ack_import_t *wait_ack_import = umq_ub_queue_wait_ack_import_get(queue);
    if (wait_ack_import->wait_ack_pool_id == NULL) {
        return;
    }

    if (queue->bind_ctx == NULL) {
        UMQ_LIMIT_VLOG_ERR(VLOG_UMQ, "umq has not been binded\n");
        return;
    }

    uint16_t mempool_id = 0;
    while (wait_ack_import->wait_ack_idx > 0) {
        mempool_id = wait_ack_import->wait_ack_pool_id[--wait_ack_import->wait_ack_idx];
        if (umq_ub_import_mem_done(queue, mempool_id) != UMQ_SUCCESS) {
            UMQ_LIMIT_VLOG_WARN(VLOG_UMQ, "send import mem done imm failed, pool id %u\n", mempool_id);
        }
    }
}

int umq_status_convert(urma_status_t urma_status)
{
    switch (urma_status) {
        case URMA_SUCCESS:
            return UMQ_SUCCESS;
        case URMA_FAIL:
            return UMQ_FAIL;
        case URMA_EAGAIN:
            return -UMQ_ERR_EAGAIN;
        case URMA_ENOMEM:
            return -UMQ_ERR_ENOMEM;
        case URMA_ENOPERM:
            return -UMQ_ERR_EPERM;
        case URMA_ETIMEOUT:
            return -UMQ_ERR_ETIMEOUT;
        case URMA_EINVAL:
            return -UMQ_ERR_EINVAL;
        case URMA_EEXIST:
            return -UMQ_ERR_EEXIST;
        case EINPROGRESS:
            return -UMQ_ERR_EINPROGRESS;
        default:
            UMQ_LIMIT_VLOG_WARN(VLOG_UMQ, "unrecognized urma status: %d\n", (int)urma_status);
            return UMQ_FAIL;
    };
}
