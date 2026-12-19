/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 * Description: URMA ubagg provider private API header
 * Author: Ma Chuan
 * Create: 2025-02-05
 * Note:
 * History: 2025-02-05   Create File
 */
#ifndef URMA_UBAGG_H
#define URMA_UBAGG_H

#include "urma_types.h"
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BOND_CR_FLOW_CONTROL_NOTIFY 99

/* For version compatibility */
#define BONDP_USER_CTL_BONDING     BONDP_USER_CTL_BONDING
#define BONDP_USER_CTL_SET_CTX_CFG BONDP_USER_CTL_SET_CTX_CFG
#define BONDP_HAS_DATAPATH_QUERY   BONDP_HAS_DATAPATH_QUERY
#define BONDP_HAS_AUTO_SKIP_FAULTY BONDP_HAS_AUTO_SKIP_FAULTY

#define URMA_UBAGG_DEV_MAX_NUM        (20)
#define URMA_UBAGG_MAX_CONNECTION     (URMA_UBAGG_DEV_MAX_NUM * URMA_UBAGG_DEV_MAX_NUM)
#define URMA_UBAGG_WR_BUF_SIZE        (3)
#define URMA_UBAGG_MAX_CR_CNT_PER_DEV (32)
#define URMA_UBAGG_CHIP_LINK_NUM      (4)
#define URMA_ACTIVE_PORT_PER_DIE      (2)
#define URMA_ACTIVE_PORT_MIN          (4)
#define URMA_ACTIVE_PORT_MAX          (5)

#define URMA_FAILOVER_LINK_NUM (IODIE_NUM * URMA_ACTIVE_PORT_PER_DIE)

#define BONDP_WR_HINT_VERSION_V0          0
#define BONDP_HAS_POST_JETTY_SEND_WR_HINT BONDP_HAS_POST_JETTY_SEND_WR_HINT

typedef enum bondp_wr_hint_mask {
    BONDP_WR_HINT_MASK_SRC_CHIP_ID = 1ULL << 0,
    BONDP_WR_HINT_MASK_SRC_DIE_ID = 1ULL << 1,
    BONDP_WR_HINT_MASK_SRC_PORT_ID = 1ULL << 2,
    BONDP_WR_HINT_MASK_DST_CHIP_ID = 1ULL << 3,
    BONDP_WR_HINT_MASK_DST_DIE_ID = 1ULL << 4,
    BONDP_WR_HINT_MASK_DST_PORT_ID = 1ULL << 5,
} bondp_wr_hint_mask_t;

#define BONDP_WR_HINT_MASK_ALL                                         \
    (BONDP_WR_HINT_MASK_SRC_CHIP_ID | BONDP_WR_HINT_MASK_SRC_DIE_ID |  \
     BONDP_WR_HINT_MASK_SRC_PORT_ID | BONDP_WR_HINT_MASK_DST_CHIP_ID | \
     BONDP_WR_HINT_MASK_DST_DIE_ID | BONDP_WR_HINT_MASK_DST_PORT_ID)

#define BONDP_WR_HINT_MASK_SRC_ALL                                    \
    (BONDP_WR_HINT_MASK_SRC_CHIP_ID | BONDP_WR_HINT_MASK_SRC_DIE_ID | \
     BONDP_WR_HINT_MASK_SRC_PORT_ID)
#define BONDP_WR_HINT_MASK_DST_ALL                                    \
    (BONDP_WR_HINT_MASK_DST_CHIP_ID | BONDP_WR_HINT_MASK_DST_DIE_ID | \
     BONDP_WR_HINT_MASK_DST_PORT_ID)

typedef enum bondp_user_ctl_opcode {
    BONDP_USER_CTL_SET_BONDING_MODE_LEGACY = 4,
    BONDP_USER_CTL_ENABLE_SEG_CACHE,
    BONDP_USER_CTL_QUERY_PORT,
    BONDP_USER_CTL_SET_BONDING_MODE,
    BONDP_USER_CTL_GET_JFCE_FD_LIST,
    BONDP_USER_CTL_OPCODE_GET_RJETTY,
    BONDP_USER_CTL_OPCODE_GET_SEG_CTX,
    BONDP_USER_CTL_DISABLE_MSN,
    /* port_ids config for this opcode should be the same as the port_ids
       config when creating jetty */
    BONDP_USER_CTL_SET_BONDING_PORT,
    BONDP_USER_CTL_SET_CTX_CFG,
    /* Export import-free user_tseg context (with per-slave token id ext).
     * Semantically grouped with GET_SEG_CTX; appended at the tail to keep the
     * numbering of the existing opcodes stable. */
    BONDP_USER_CTL_OPCODE_GET_USER_TSEG,
    /* Query per-port health status (GOOD/BAD). in: addr=0, len=0;
     * out: bondp_query_port_status_out_t. Only enabled ports are filled. */
    BONDP_USER_CTL_QUERY_PORT_STATUS,
    /* Fill the import-free user_tseg context (with per-slave token id ext)
     * into the caller-provided buffer, no allocation inside the provider:
     * in: addr = urma_target_seg_t*, len = sizeof(urma_target_seg_t);
     * out: addr = buffer, len = buffer capacity in / blob size out.
     * Returns -ENOSPC and out->len = required size when the capacity is too
     * small (a capacity of 0 is allowed for size probing). Appended at the
     * tail to keep the numbering of the existing opcodes stable. */
    BONDP_USER_CTL_OPCODE_FILL_USER_TSEG,
    /* One-shot, irreversible: enable context-scoped auto-skip of faulty local
     * ports for balance-mode RM Jetty send scheduling.
     * in: addr=0, len=0; requires balance mode and health-check context. */
    BONDP_USER_CTL_AUTO_SKIP_FAULTY,
    /* One-shot, irreversible: enable context-scoped cold/hot standby pjetty
     * management. in: addr=0, len=0; requires active_backup mode and must be
     * called before creating Jettys on this context. The per-jetty HOT count is
     * provided at creation time through bondp_jetty_cfg.hot_pjetty_cnt. */
    BONDP_USER_CTL_ENABLE_COLDHOT,
} bondp_user_ctl_opcode_t;

typedef enum bondp_port_status_state {
    BONDP_PORT_STATUS_GOOD = 0,
    BONDP_PORT_STATUS_BAD = 1,
} bondp_port_status_state_t;

typedef struct bondp_port_status {
    uint32_t chip_id;  /* [1, CHIP_NUM] */
    uint32_t die_id;   /* always 1 while IODIE_NUM_PER_CHIP == 1 */
    uint32_t port_idx; /* [0, PORT_NUM], or UINT8_MAX for primary EID */
    uint32_t status;   /* bondp_port_status_state_t */
    uint64_t reserved; /* always 0 */
} bondp_port_status_t;

typedef struct bondp_query_port_status_out {
    uint32_t port_count;
    bondp_port_status_t port_status[URMA_UBAGG_DEV_MAX_NUM];
} bondp_query_port_status_out_t;

typedef enum bondp_ctx_cfg_mask {
    BONDP_CTX_CFG_ENABLE_FAILOVER = 1ULL << 0,
    BONDP_CTX_CFG_ENABLE_FAILBACK = 1ULL << 1,
    BONDP_CTX_CFG_ENABLE_HEALTH_CHECK = 1ULL << 2,
    BONDP_CTX_CFG_HEALTH_CHECK_INTERVAL = 1ULL << 3,
    BONDP_CTX_CFG_HEALTH_CHECK_BATCH_NUM = 1ULL << 4,
    BONDP_CTX_CFG_ENABLE_RNR_RETRY = 1ULL << 5,
    BONDP_CTX_CFG_RNR_SLEEP = 1ULL << 6,
    BONDP_CTX_CFG_RNR_MAX = 1ULL << 7,
    BONDP_CTX_CFG_RNR_JITTER_RATIO = 1ULL << 8,
} bondp_ctx_cfg_mask_t;

#define BONDP_CTX_CFG_MASK_ALL ((1ULL << 9) - 1)

typedef struct bondp_set_ctx_cfg_in {
    uint64_t mask;
    bool enable_failover;
    bool enable_failback;
    bool enable_health_check;
    uint64_t health_check_interval_ms;
    uint32_t health_check_batch_node_num;
    bool enable_rnr_retry;
    uint64_t rnr_retry_sleep_ms;
    uint64_t rnr_retry_max;
    uint32_t rnr_retry_jitter_ratio;
} bondp_set_ctx_cfg_in_t;

// URMA_USER_CTL_BOND_SET_BONDING_MODE,
typedef enum bondp_bonding_mode {
    BONDP_BONDING_MODE_STANDALONE,
    BONDP_BONDING_MODE_ACTIVE_BACKUP,
    BONDP_BONDING_MODE_BALANCE,
    BONDP_BONDING_MODE_MAX,
} bondp_bonding_mode_t;

typedef enum bondp_bonding_level {
    BONDP_BONDING_LEVEL_IODIE,
    BONDP_BONDING_LEVEL_PORT,
    BONDP_BONDING_LEVEL_MAX,
} bondp_bonding_level_t;

/*
 * Base segment info without the user-space-only ext field.
 * Layout-compatible with kernel struct ubagg_seg_info.
 */
typedef struct urma_seg_base {
    urma_ubva_t ubva;
    uint64_t len;
    urma_seg_attr_t attr;
    uint32_t token_id;
} urma_seg_base_t;

typedef struct bondp_set_bonding_mode_in {
    bondp_bonding_mode_t bonding_mode;
    bondp_bonding_level_t bonding_level;
} bondp_set_bonding_mode_in_t;

// BONDP_USER_CTL_QUERY_PORT
typedef struct bondp_query_port_in {
    union {
        urma_jfr_t *jfr;
        urma_jetty_t *jetty;
    };
} bondp_query_port_in_t;

typedef struct bondp_query_port_out {
    uint32_t enabled_indices[URMA_UBAGG_DEV_MAX_NUM];
    /*
     * Number of unique local ports configured for the queried JFR or Jetty.
     * With has_drv_ext set, count distinct local indices mapped from the
     * port_count validated entries in port_ids. Otherwise, use the context's
     * enabled port count.
     */
    uint32_t enabled_count;
    uint32_t active_indices[URMA_UBAGG_DEV_MAX_NUM];
    /* Number of local scheduling candidates; currently equals enabled_count. */
    uint32_t active_count;
} bondp_query_port_out_t;

typedef struct bondp_get_jfce_fd_list_in {
    urma_jfce_t *jfce;
} bondp_get_jfce_fd_list_in_t;

typedef struct bondp_get_jfce_fd_list_out {
    int fd_list[URMA_UBAGG_DEV_MAX_NUM];
    uint32_t count;
} bondp_get_jfce_fd_list_out_t;

typedef union bondp_port_id {
    struct {
        uint16_t chip_id  : 4;
        uint16_t die_id   : 4;
        uint16_t port_idx : 8; /* portEID: 0~8; primaryEID: UINT8_MAX. */
    } bs;
    uint16_t value;
} bondp_port_id_t;

typedef struct bondp_wr_hint {
    uint32_t version;          /* must be BONDP_WR_HINT_VERSION_V0 */
    uint32_t size;             /* must match the bondp_wr_hint_t size expected by the loaded liburma */
    uint64_t mask;             /* 0 means no port is pinned and the bond scheduler picks the path */
    bondp_port_id_t local_id;  /* chip/die/port coordinates; sub-fields are selected by the SRC_* bits */
    bondp_port_id_t remote_id; /* chip/die/port coordinates; sub-fields are selected by the DST_* bits */
    uint64_t reserved[4];      /* reserved for future extension; not validated in this version */
} bondp_wr_hint_t;

// BONDP_USER_CTL_SET_BONDING_PORT
// The port_ids config for this opcode should be the same as the port_ids
// config when creating jetty. liburma copies the port_ids array internally,
// so the caller's buffer may be released after the call returns.
typedef struct bondp_set_bonding_port_in {
    const bondp_port_id_t *port_ids;
    uint32_t port_count;
} bondp_set_bonding_port_in_t;

typedef struct bondp_jfs_cfg {
    urma_jfs_cfg_t base;
    const bondp_port_id_t *port_ids;
    uint32_t port_count;
} bondp_jfs_cfg_t;

typedef struct bondp_jfc_cfg {
    urma_jfc_cfg_t base;
    const bondp_port_id_t *port_ids;
    uint32_t port_count;
} bondp_jfc_cfg_t;

typedef struct bondp_jfr_cfg {
    urma_jfr_cfg_t base;
    const bondp_port_id_t *port_ids;
    uint32_t port_count;
} bondp_jfr_cfg_t;

typedef struct bondp_jetty_cfg {
    urma_jetty_cfg_t base;
    const bondp_port_id_t *port_ids;
    uint32_t port_count;
    /* Number of pjettys kept in service (HOT) when cold/hot standby is enabled
     * on the context. 0 means full-hot: every enabled pjetty is created and
     * kept in service. A value equal to the enabled port count is also
     * full-hot; a greater value is invalid. Captured at Jetty creation time. */
    uint32_t hot_pjetty_cnt;
} bondp_jetty_cfg_t;

typedef struct urma_bond_jetty_ext {
    uint8_t version;
    uint64_t mask;
    urma_jetty_id_t slave_id[URMA_UBAGG_DEV_MAX_NUM];
    bool is_multipath;
    uint8_t enable_indices[URMA_UBAGG_DEV_MAX_NUM];
    uint32_t enable_count;
    bool is_health_check_enable;
    struct {
        urma_seg_base_t slaves[URMA_UBAGG_DEV_MAX_NUM];
    } health_check_seg;
} urma_bond_jetty_ext_t;

typedef enum bondp_rjetty_ext_version {
    BONDP_RJETTY_EXT_VERSION_V0 = 0,
} bondp_rjetty_ext_version_t;

typedef enum bondp_rjetty_ext_mask {
    BONDP_RJETTY_EXT_MASK_MULTI_PATH = 1ULL << 0,
    BONDP_RJETTY_EXT_MASK_HEALTH_CHECK = 1ULL << 1,
    BONDP_RJETTY_EXT_MASK_LOCAL_CTX = 1ULL << 2,
    BONDP_RJETTY_EXT_MASK_TARGET_CTX = 1ULL << 3,
} bondp_rjetty_ext_mask_t;

/*
 * Compact packed target ctx:
 * - slave jetty: eid + id (uasid omitted, reuse outer rjetty->jetty_id.uasid)
 * - health probe: eid + va + token_id (uasid/len/attr omitted;
 *   len/attr shared in urma_bond_jetty_ext_v0 when HEALTH_CHECK is set)
 */
#pragma pack(push, 1)
typedef struct bondp_rjetty_target_ctx {
    uint8_t target_idx;
    urma_eid_t eid;
    uint32_t jetty_id;
    urma_eid_t health_eid;
    uint64_t health_va;
    uint32_t health_token_id;
} __attribute__((packed)) bondp_rjetty_target_ctx_t;

/*
 * Compact variable-length rjetty ext layout (version 0):
 *   data:
 *     uint8_t local_indices[local_ctx_cnt]
 *     bondp_rjetty_target_ctx_t target_ctx[target_ctx_cnt]
 */
typedef struct urma_bond_jetty_ext_v0 {
    uint8_t version;
    uint64_t mask;
    bool is_multipath;
    bool is_health_check_enable;
    /* Number of uint8_t local indices stored in the first variable-length region. */
    uint32_t local_ctx_cnt;
    /* Number of bondp_rjetty_target_ctx_t entries stored after local indices. */
    uint32_t target_ctx_cnt;
    /* Shared health seg fields (valid when HEALTH_CHECK mask is set). */
    uint64_t health_len;
    urma_seg_attr_t health_attr;
    char data[0];
} __attribute__((packed)) urma_bond_jetty_ext_v0_t;
#pragma pack(pop)

/*
 * Compact variable-length seg ext layout (version 0):
 *   data: bondp_seg_peer_ctx_t entries[peer_cnt]
 * Peer entries omit va/len/attr/uasid (reused from outer vseg); only eid+token_id differ.
 * Packed to drop alignment padding in the on-wire / user_info buffer.
 */
#pragma pack(push, 1)
typedef struct bondp_seg_peer_ctx {
    uint8_t peer_idx; /* absolute device index; import writes back to peer_p_seg[peer_idx] */
    urma_eid_t eid;
    uint32_t token_id;
} __attribute__((packed)) bondp_seg_peer_ctx_t;

typedef struct urma_bond_seg_ext_v0 {
    uint8_t version;
    uint64_t mask;
    uint32_t peer_cnt;
    char data[0];
} __attribute__((packed)) urma_bond_seg_ext_v0_t;
#pragma pack(pop)

/*
 * Compact variable-length user_tseg ext layout (version 0), appended after
 * urma_user_tseg_t + urma_user_info_ext_hdr_t on bonding devices:
 *   data: bondp_user_tseg_peer_ctx_t entries[peer_cnt]
 * Used by import-free (user_tseg) remote SGEs. The outer urma_user_tseg_t
 * only carries the shared attr/token_value plus a virtual token id (never
 * used for bare SQE); the per-slave token ids live only in the peer entries.
 * peer_idx shares the same absolute device index space as the schedule
 * target_idx / bondp_seg_peer_ctx_t.peer_idx.
 */
#pragma pack(push, 1)
typedef struct bondp_user_tseg_peer_ctx {
    uint8_t peer_idx;  /* absolute device index; must match schedule target_idx */
    uint32_t token_id; /* token_id of this slave device's p_tseg */
} __attribute__((packed)) bondp_user_tseg_peer_ctx_t;

typedef struct urma_bond_user_tseg_ext_v0 {
    uint8_t version;
    uint64_t mask;
    uint32_t peer_cnt;
    char data[0];
} __attribute__((packed)) urma_bond_user_tseg_ext_v0_t;
#pragma pack(pop)

typedef struct bondp_rjetty {
    urma_rjetty_t base;
    urma_bond_jetty_ext_t ext;
    union {
        urma_jfs_t *jfs;
        urma_jetty_t *jetty;
    };
} bondp_rjetty_t;

typedef struct bondp_rjfr {
    urma_rjfr_t base;
    union {
        urma_jfs_t *jfs;
        urma_jetty_t *jetty;
    };
} bondp_rjfr_t;

typedef struct bondp_jfs_wr {
    urma_jfs_wr_t base;
    uint32_t src_chip_id;
    uint32_t dst_chip_id;
} bondp_jfs_wr_t;

typedef struct bondp_path {
    uint32_t local_idx;
    uint32_t target_idx;
    uint32_t least_load;
} bondp_path_t;

/**
 * post a request to send data, consuming RQEs on the given target port. A WR
 * posted with a port hint is never rerouted to another target port: if the
 * specified port fails, the error CQE is returned instead of resending
 * through a backup path.
 * @param[in] jfs: the jfs created before, which is used to put command;
 * @param[in] hint: path hint; a zero mask follows the bond scheduling, and
 * only the remote member port can be specified (full DST_* mask with remote_id)
 * and must be reachable from the jfs; the hint takes precedence over the
 * WR's drv_ext chip affinity info;
 * @param[in] wr: the posting request all information, including sge, flag.
 * @param[out] bad_wr: the first of failure request.
 * Return: 0 on success, URMA_EINVAL when the remote_id coordinates are out of
 * range or the target jetty has no configured path to that port, URMA_EAGAIN
 * when the specified port is currently unreachable and the caller may retry,
 * other value on error
 */
urma_status_t bondp_post_jfs_wr(urma_jfs_t *jfs, bondp_wr_hint_t *hint,
                                urma_jfs_wr_t *wr, urma_jfs_wr_t **bad_wr);
/**
 * post a request to send data, consuming RQEs on the given target port. A WR
 * posted with a port hint is never rerouted to another target port: if the
 * specified port fails, the error CQE is returned instead of resending
 * through a backup path.
 * @param[in] jetty: the jetty created before, which is used to put command;
 * @param[in] hint: path hint; a zero mask follows the bond scheduling, and
 * only the remote member port can be specified (full DST_* mask with remote_id)
 * and must be reachable from the jetty; the hint takes precedence over the
 * WR's drv_ext chip affinity info;
 * @param[in] wr: the posting request all information, including sge, flag.
 * @param[out] bad_wr: the first of failure request.
 * Return: 0 on success, URMA_EINVAL when the remote_id coordinates are out of
 * range or the target jetty has no configured path to that port, URMA_EAGAIN
 * when the specified port is currently unreachable and the caller may retry,
 * other value on error
 */
urma_status_t bondp_post_jetty_send_wr(urma_jetty_t *jetty, bondp_wr_hint_t *hint,
                                       urma_jfs_wr_t *wr, urma_jfs_wr_t **bad_wr);
/**
 * post a request to recv data on the bond member port.
 * @param[in] jfr: the jfr created before, which is used to put command;
 * @param[in] hint: path hint; a zero mask follows the bond scheduling, and
 * only the local member port can be specified (full SRC_* mask with local_id)
 * and must be a member of the jfr;
 * @param[in] wr: the posting request all information, including sge, flag.
 * @param[out] bad_wr: the first of failure request.
 * Return: 0 on success, URMA_EAGAIN when the specified port path is already
 * invalid, other value on error
 */
urma_status_t bondp_post_jfr_wr(urma_jfr_t *jfr, bondp_wr_hint_t *hint,
                                urma_jfr_wr_t *wr, urma_jfr_wr_t **bad_wr);
/**
 * post a request to recv data on the bond member port.
 * @param[in] jetty: the jetty created before, which is used to put command;
 * @param[in] hint: path hint; a zero mask follows the bond scheduling, and
 * only the local member port can be specified (full SRC_* mask with local_id)
 * and must be a member of the jetty;
 * @param[in] wr: the posting request all information, including sge, flag.
 * @param[out] bad_wr: the first of failure request.
 * Return: 0 on success, URMA_EAGAIN when the specified port path is already
 * invalid, other value on error
 */
urma_status_t bondp_post_jetty_recv_wr(urma_jetty_t *jetty, bondp_wr_hint_t *hint,
                                       urma_jfr_wr_t *wr, urma_jfr_wr_t **bad_wr);

/**
 * Modify attributes of a bonding jfr. Only JFR_RX_THRESHOLD is supported for now.
 * @param[in] [Required] jfr: the bonding jfr created before;
 * @param[in] [Required] attr: attributes to modify, attr->mask must be JFR_RX_THRESHOLD;
 * @param[in] [Required] hint: routing hint. If hint->mask is 0, all member jfrs are modified;
 *      otherwise only the member jfr on the port specified by the hint is modified;
 * Return: 0 on success, other value on error. URMA_EINVAL if jfr is not a bonding jfr
 *      or attr->mask is unsupported; URMA_EAGAIN if the jfr is being deleted.
 */
urma_status_t bondp_modify_jfr(urma_jfr_t *jfr, urma_jfr_attr_t *attr,
                               bondp_wr_hint_t *hint);

/**
 * Get an asynchronous event from a bonding context (non-blocking, same semantics
 * as urma_get_async_event on the bond context).
 * Physical URMA_EVENT_EID_CHANGE events are consumed internally and are not reported.
 * URMA_EAGAIN is returned when no application-visible event is currently available,
 * including when a physical event was filtered or the event queue is empty. The caller
 * should wait for async_fd readiness without busy retrying.
 * @param[in] [Required] ctx: the bonding context created before;
 * @param[out] [Required] event: the asynchronous event, element is converted to
 *      the bonding virtual jetty/jfr; valid only when URMA_SUCCESS is returned;
 * @param[out] [Required] port_id: only valid when event->event_type is URMA_EVENT_JFR_LIMIT,
 *      identifies the local port of the member jfr that reported the limit event, so the
 *      caller can post RQEs to that port to avoid RNR; set to UINT16_MAX for other events;
 * Return: 0 on success; URMA_EAGAIN when no application-visible event is currently
 *      available, including when an internal event was consumed or no event was pending;
 *      URMA_EINVAL for invalid arguments, a non-bond context, or a physical event that
 *      cannot be mapped to a bonding object; URMA_FAIL for an epoll or event-channel error.
 */
urma_status_t bondp_get_async_event(urma_context_t *ctx, urma_async_event_t *event,
                                    bondp_port_id_t *port_id);

/* Return true when a bonding jetty has at least one valid physical jetty. */
bool bondp_jetty_is_available(const urma_jetty_t *jetty);

/* Get the local bond port ID for a TX or RX completion returned by polling a
 * bonding JFC or flushing a bonding jetty. Only pass CRs from bonding devices.
 * Return an ID with value UINT16_MAX if cr is NULL or its port ID is invalid. */
bondp_port_id_t bondp_get_cr_local_port_id(const urma_cr_t *cr);

urma_status_t urma_write_affinity(urma_jfs_t *jfs, urma_target_jetty_t *target_jfr,
                                  urma_target_seg_t *dst_tseg, urma_target_seg_t *src_tseg,
                                  uint64_t dst, uint64_t src, uint32_t len,
                                  urma_jfs_wr_flag_t flag, uint64_t user_ctx,
                                  uint32_t src_chip_id, uint32_t dst_chip_id);

#ifdef __cplusplus
}
#endif
#endif
