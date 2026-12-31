/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 * Description: urma_ping run implementation file
 * Author: Wang Hang
 * Create: 2026-02-03
 * Note:
 * History: 2026-02-03 Create file
 */

#include <errno.h>
#include <limits.h>
#include <malloc.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "urma_api.h"
#include "urma_provider.h"
#include "urma_types.h"

#include "ping_log.h"
#include "ping_netlink.h"
#include "ping_stat.h"

#include "ping_run.h"

const uint32_t PING_WK_JETTY_ID = 5;
const uint32_t PING_SEND_DEPTH = 1024;
const uint32_t PING_RECV_DEPTH = 1024;
const uint32_t EID_MAX_VALUE = (1 << 30);

typedef struct ping_urma_resource {
    urma_context_t *ctx;
    void *buf;
    urma_target_seg_t *seg;
    urma_jfc_t *send_jfc;
    urma_jfce_t *recv_jfce;
    urma_jfc_t *recv_jfc;
    urma_jfr_t *jfr;
    urma_jetty_t *jetty;
    urma_target_jetty_t *tjetty;
} ping_urma_resource_t;

static bool is_empty_eid(const char (*eid)[EID_LEN])
{
    const char empty_eid[EID_LEN] = {0};
    if (eid == NULL) {
        return false;
    }
    return memcmp(*eid, empty_eid, sizeof(*eid)) == 0;
}

static const struct urma_ping_ubcore_topo_ue *find_primary_ue(const urma_eid_t *eid,
    const struct urma_ping_ubcore_topo_node *node)
{
    for (int j = 0; j < DEV_NUM; j++) {
        for (int k = 0; k < IODIE_NUM; k++) {
            if (!is_empty_eid(&node->agg_devs[j].ues[k].primary_eid) &&
                memcmp(eid->raw, node->agg_devs[j].ues[k].primary_eid, EID_LEN) == 0) {
                return &node->agg_devs[j].ues[k];
            }
        }
    }
    return NULL;
}

static void get_main_primary_eid(const struct urma_ping_ubcore_topo_node *node,
    const struct urma_ping_ubcore_topo_ue *ue, urma_eid_t *primary_eid)
{
    memcpy(primary_eid->raw, ue->primary_eid, EID_LEN);
    for (int j = 0; j < DEV_NUM; j++) {
        for (int k = 0; k < IODIE_NUM; k++) {
            const struct urma_ping_ubcore_topo_ue *candidate = &node->agg_devs[j].ues[k];
            if (candidate->entity_id == ue->entity_id && candidate->chip_id == ue->chip_id &&
                !is_empty_eid(&candidate->primary_eid) &&
                memcmp(primary_eid->raw, candidate->primary_eid, EID_LEN) > 0) {
                memcpy(primary_eid->raw, candidate->primary_eid, EID_LEN);
            }
        }
    }
}

static int get_dst_eid_and_chip_id(const urma_eid_t *original_eid, urma_eid_t *primary_eid, uint32_t *chip_id)
{
    ping_core_cmd_topo_info_t *arg = malloc(sizeof(*arg));
    if (arg == NULL) {
        PING_LOG_ERROR("Failed to alloc topo query buffer\n");
        return -ENOMEM;
    }

    int ret;
    bool found_bonding = false;
    urma_eid_t bonding_primary_eid = {0};
    uint32_t bonding_chip_id = 0;
    uint32_t node_num = 1;
    for (uint32_t i = 0; i < node_num; i++) {
        ret = ping_get_topo_info(i, arg);
        if (ret != 0) {
            PING_LOG_ERROR("Failed to get destination ubagg topo, node_idx=%u, ret=%d\n", i, ret);
            goto free_topo;
        }
        node_num = arg->out.node_num;
        const struct urma_ping_ubcore_topo_node *node = &arg->out.topo_info;
        const struct urma_ping_ubcore_topo_ue *ue = find_primary_ue(original_eid, node);
        if (ue != NULL) {
            get_main_primary_eid(node, ue, primary_eid);
            *chip_id = ue->chip_id;
            ret = 0;
            goto free_topo;
        }

        /* Cache the normalized EID before reusing arg; primary EIDs still take priority across all nodes. */
        if (found_bonding) {
            continue;
        }
        for (int j = 0; j < DEV_NUM; j++) {
            if (is_empty_eid(&node->agg_devs[j].agg_eid) ||
                memcmp(node->agg_devs[j].agg_eid, original_eid->raw, EID_LEN) != 0) {
                continue;
            }
            for (int k = 0; k < IODIE_NUM; k++) {
                ue = &node->agg_devs[j].ues[k];
                if (is_empty_eid(&ue->primary_eid)) {
                    continue;
                }
                get_main_primary_eid(node, ue, &bonding_primary_eid);
                bonding_chip_id = ue->chip_id;
                found_bonding = true;
                break;
            }
            if (found_bonding) {
                break;
            }
        }
    }

    PING_LOG_VERBOSE("Destination bonding EID: " EID_FMT "\n", EID_ARGS(*original_eid));
    if (found_bonding) {
        *primary_eid = bonding_primary_eid;
        *chip_id = bonding_chip_id;
        ret = 0;
    } else {
        PING_LOG_ERROR("Failed to find the destination primary EID.\n");
        ret = -ENODEV;
    }

free_topo:
    free(arg);
    return ret;
}

static int get_source_eid_by_bonding_eid_and_chip_id(urma_eid_t *eid, uint32_t chip_id)
{
    ping_core_cmd_topo_info_t *arg = malloc(sizeof(*arg));
    if (arg == NULL) {
        PING_LOG_ERROR("Failed to alloc topo query buffer\n");
        return -ENOMEM;
    }

    int ret;
    uint32_t node_num = 1;
    PING_LOG_VERBOSE("Source bonding EID: " EID_FMT "\n", EID_ARGS(*eid));
    for (uint32_t i = 0; i < node_num; i++) {
        ret = ping_get_topo_info(i, arg);
        if (ret != 0) {
            PING_LOG_ERROR("Failed to get source ubagg topo, node_idx=%u, ret=%d\n", i, ret);
            goto free_topo;
        }
        node_num = arg->out.node_num;
        const struct urma_ping_ubcore_topo_node *node = &arg->out.topo_info;
        for (int j = 0; j < DEV_NUM; j++) {
            if (!is_empty_eid(&node->agg_devs[j].agg_eid) &&
                memcmp(node->agg_devs[j].agg_eid, eid->raw, EID_LEN) == 0) {
                for (int k = 0; k < IODIE_NUM; k++) {
                    if (node->agg_devs[j].ues[k].chip_id == chip_id &&
                        !is_empty_eid(&node->agg_devs[j].ues[k].primary_eid)) {
                        memcpy(eid->raw, node->agg_devs[j].ues[k].primary_eid, EID_LEN);
                        PING_LOG_VERBOSE("Source EID resolved to primary EID " EID_FMT "\n", EID_ARGS(*eid));
                        ret = 0;
                        goto free_topo;
                    }
                }
            }
        }
    }

    PING_LOG_ERROR("Failed to find the source primary EID.\n");
    ret = -ENODEV;
free_topo:
    free(arg);
    return ret;
}

static bool if_device_has_eid(urma_device_t *dev)
{
    uint32_t eid_cnt = 0;
    urma_eid_info_t *eid_list = urma_get_eid_list(dev, &eid_cnt);
    if (eid_list != NULL) {
        urma_free_eid_list(eid_list);
        return true;
    }
    return false;
}

static urma_device_t *find_first_bonding_device()
{
    int num_devices = 0;
    urma_device_t **devices = urma_get_device_list(&num_devices);
    urma_device_t *device_selected = NULL;

    for (int i = 0; i < num_devices; i++) {
        if (device_selected == NULL && devices[i]->type == URMA_TRANSPORT_UB &&
            strncmp(devices[i]->name, "bonding_dev_0", strlen("bonding_dev_0") + 1) == 0 &&
            if_device_has_eid(devices[i])) {
            device_selected = devices[i];
        }
    }

    for (int i = 0; i < num_devices; i++) {
        if (device_selected == NULL && devices[i]->type == URMA_TRANSPORT_UB &&
            strncmp(devices[i]->name, "bonding_dev", strlen("bonding_dev")) == 0 &&
            if_device_has_eid(devices[i])) {
            device_selected = devices[i];
        }
    }

    urma_free_device_list(devices);
    return device_selected;
}

static void urma_log_func(int level, char *message)
{
    PING_LOG_VVERBOSE("%s", message);
}

static inline bool priority_supports_tp(urma_device_attr_t *attr, uint8_t p, union urma_tp_type_en tp_type)
{
    if (p > URMA_MAX_PRIORITY) {
        return false;
    }
    return (attr->dev_cap.priority_info[p].tp_type.value & tp_type.value) != 0;
}

static int get_jetty_priority_by_tp_type(urma_device_attr_t *dev_attr, union urma_tp_type_en tp_type)
{
    for (int i = 0; i <= URMA_MAX_PRIORITY; i++) {
        if ((dev_attr->dev_cap.priority_info[i].tp_type.value & tp_type.value) != 0) {
            return i;
        }
    }
    PING_LOG_ERROR("Failed to get sl resources for tp_type=0x%x\n", tp_type.value);
    return PING_INVALID_PRIORITY;
}

static int resolve_priority(ping_cfg_t *cfg, urma_context_t *ctx, urma_device_attr_t *dev_attr)
{
    union urma_tp_type_en tp_type = {0};
    tp_type.bs.ctp = 1;

    if (cfg->priority == PING_INVALID_PRIORITY) {
        if (ctx->ops->import_jetty_ex == NULL) {
            cfg->priority = 0;
        } else {
            int pri = get_jetty_priority_by_tp_type(dev_attr, tp_type);
            if (pri > URMA_MAX_PRIORITY) {
                return -EINVAL;
            }
            cfg->priority = (uint8_t)pri;
        }
        PING_LOG_VERBOSE("Priority auto-selected to %hhu (ctp)\n", cfg->priority);
    } else {
        if (ctx->ops->import_jetty_ex != NULL) {
            if (!priority_supports_tp(dev_attr, cfg->priority, tp_type)) {
                PING_LOG_ERROR("Priority %hhu is not a valid CTP priority\n", cfg->priority);
                return -EINVAL;
            }
        }
    }
    return 0;
}

static int get_src_and_dst_eid(ping_cfg_t *cfg, urma_eid_t *src_eid, urma_eid_t *dst_eid)
{
    uint32_t chip_id = 0;
    int ret = get_dst_eid_and_chip_id(&cfg->dst_eid, dst_eid, &chip_id);
    if (ret != 0) {
        return ret;
    }

    PING_LOG_VERBOSE("Destination EID resolved to " EID_FMT " (chip_id=%u)\n",
                     EID_ARGS(*dst_eid), chip_id);

    if (cfg->has_src_eid) {
        *src_eid = cfg->src_eid;
        return 0;
    }

    urma_device_t *dev = find_first_bonding_device();
    if (dev == NULL) {
        PING_LOG_ERROR("Failed to find first bonding device.\n");
        return -ENODEV;
    }

    uint32_t eid_cnt = 1;
    urma_eid_info_t *eid_list = urma_get_eid_list(dev, &eid_cnt);
    if (eid_list == NULL) {
        PING_LOG_ERROR("Failed to get eid list.\n");
        return -ENODEV;
    }
    if (eid_cnt != 1) {
        PING_LOG_ERROR("Multiple EIDs found for bonding_dev.\n");
        urma_free_eid_list(eid_list);
        return -ENODEV;
    }

    *src_eid = eid_list[0].eid;
    urma_free_eid_list(eid_list);

    ret = get_source_eid_by_bonding_eid_and_chip_id(src_eid, chip_id);
    if (ret != 0) {
        return ret;
    }

    PING_LOG_VERBOSE("Source EID resolved to " EID_FMT " (chip_id=%u)\n",
                     EID_ARGS(*src_eid), chip_id);
    return 0;
}

static int init_urma_resource(ping_cfg_t *cfg, ping_urma_resource_t *res)
{
    int ret = 0;
    if ((ret = urma_register_log_func(urma_log_func)) != URMA_SUCCESS) {
        PING_LOG_ERROR("Failed to register urma log func, ret:%d\n", ret);
        return ret;
    }

    urma_init_attr_t conf = {0};
    if ((ret = urma_init(&conf)) != URMA_SUCCESS) {
        PING_LOG_ERROR("Failed to init urma, ret:%d\n", ret);
        return ret;
    }

    urma_eid_t src_eid, dst_eid;
    if ((ret = get_src_and_dst_eid(cfg, &src_eid, &dst_eid)) != 0) {
        PING_LOG_ERROR("Failed to get source and destination EIDs, ret:%d\n", ret);
        goto uninit_urma;
    }

    urma_device_t *dev = urma_get_device_by_eid(src_eid, URMA_TRANSPORT_UB);
    if (dev == NULL) {
        PING_LOG_ERROR("Failed to find primary urma device.\n");
        ret = -ENODEV;
        goto uninit_urma;
    }

    urma_device_attr_t dev_attr = {0};
    if ((ret = urma_query_device(dev, &dev_attr)) != URMA_SUCCESS) {
        PING_LOG_ERROR("Failed to query urma device attr, ret:%d\n", ret);
        goto uninit_urma;
    }
    if (cfg->size > dev_attr.dev_cap.max_msg_size) {
        PING_LOG_ERROR("Ping message size %u exceeds device max msg size %lu.\n",
                       cfg->size, dev_attr.dev_cap.max_msg_size);
        ret = -EINVAL;
        goto uninit_urma;
    }

    PING_LOG_VERBOSE("Selected device: %s\n", dev->name);

    uint32_t src_eid_idx = EID_MAX_VALUE;
    uint32_t eid_cnt;
    urma_eid_info_t *eid_list = urma_get_eid_list(dev, &eid_cnt);
    if (eid_list == NULL) {
        PING_LOG_ERROR("Failed to get source device EID list.\n");
        ret = -ENODEV;
        goto uninit_urma;
    }
    for (int i = 0; i < eid_cnt; i++) {
        if (memcmp(&src_eid, &(eid_list[i].eid), sizeof(urma_eid_t)) == 0) {
            src_eid_idx = eid_list[i].eid_index;
            break;
        }
    }
    urma_free_eid_list(eid_list);
    if (src_eid_idx == EID_MAX_VALUE) {
        PING_LOG_ERROR("Failed to find the source EID index.\n");
        ret = -ENODEV;
        goto uninit_urma;
    }

    PING_LOG_VERBOSE("Source EID index: %d\n", src_eid_idx);

    res->ctx = urma_create_context(dev, src_eid_idx);
    if (res->ctx == NULL) {
        PING_LOG_ERROR("Failed to create urma context.\n");
        ret = -EINVAL;
        goto uninit_urma;
    }

    ret = resolve_priority(cfg, res->ctx, &dev_attr);
    if (ret != 0) {
        goto delete_context;
    }

    res->buf = memalign(getpagesize(), cfg->size);
    if (res->buf == NULL) {
        PING_LOG_ERROR("Failed to alloc memory for ping buffer.\n");
        ret = -ENOMEM;
        goto delete_context;
    }

    urma_seg_cfg_t seg_cfg = {
        .va = (uint64_t)(uintptr_t)res->buf,
        .len = cfg->size,
        .flag.bs.access = URMA_ACCESS_LOCAL_ONLY,
    };
    res->seg = urma_register_seg(res->ctx, &seg_cfg);
    if (res->seg == NULL) {
        PING_LOG_ERROR("Failed to register urma segment.\n");
        ret = -EINVAL;
        goto free_buf;
    }

    urma_jfc_cfg_t send_jfc_cfg = {
        .depth = PING_SEND_DEPTH,
    };
    res->send_jfc = urma_create_jfc(res->ctx, &send_jfc_cfg);
    if (res->send_jfc == NULL) {
        PING_LOG_ERROR("Failed to create urma jfc for send.\n");
        ret = -EINVAL;
        goto unregister_seg;
    }

    res->recv_jfce = urma_create_jfce(res->ctx);
    if (res->recv_jfce == NULL) {
        PING_LOG_ERROR("Failed to create urma jfce for recv.\n");
        ret = -EINVAL;
        goto delete_send_jfc;
    }

    urma_jfc_cfg_t recv_jfc_cfg = {
        .depth = PING_RECV_DEPTH,
        .jfce = res->recv_jfce,
    };
    res->recv_jfc = urma_create_jfc(res->ctx, &recv_jfc_cfg);
    if (res->recv_jfc == NULL) {
        PING_LOG_ERROR("Failed to create urma jfc for recv.\n");
        ret = -EINVAL;
        goto delete_recv_jfce;
    }

    ret = urma_rearm_jfc(res->recv_jfc, false);
    if (ret != URMA_SUCCESS) {
        PING_LOG_ERROR("Failed to rearm recv jfc, ret:%d\n", ret);
        ret = -EINVAL;
        goto delete_recv_jfc;
    }

    urma_jfr_cfg_t jfr_cfg = {
        .depth = PING_RECV_DEPTH,
        .trans_mode = URMA_TM_RM,
        .max_sge = 1,
        .jfc = res->recv_jfc,
    };
    res->jfr = urma_create_jfr(res->ctx, &jfr_cfg);
    if (res->jfr == NULL) {
        PING_LOG_ERROR("Failed to create urma jfr.\n");
        ret = -EINVAL;
        goto delete_recv_jfc;
    }

    urma_jetty_cfg_t jetty_cfg = {
        .flag.bs.share_jfr = 1,
        .jfs_cfg = {
            .depth = PING_SEND_DEPTH,
            .trans_mode = URMA_TM_RM,
            .priority = cfg->priority,
            .max_sge = 1,
            .rnr_retry = URMA_TYPICAL_RNR_RETRY,
            .err_timeout = URMA_TYPICAL_ERR_TIMEOUT,
            .jfc = res->send_jfc,
        },
        .shared.jfr = res->jfr,
    };
    res->jetty = urma_create_jetty(res->ctx, &jetty_cfg);
    if (res->jetty == NULL) {
        PING_LOG_ERROR("Failed to create urma jetty.\n");
        ret = -EINVAL;
        goto delete_jfr;
    }

    urma_rjetty_t rjetty = {
        .jetty_id.eid = dst_eid,
        .jetty_id.id = PING_WK_JETTY_ID,
        .trans_mode = URMA_TM_RM,
        .type = URMA_JETTY,
        .tp_type = URMA_CTP,
    };
    urma_token_t token_value = {0};
    res->tjetty = urma_import_jetty(res->ctx, &rjetty, &token_value);
    if (res->tjetty == NULL) {
        PING_LOG_ERROR("Failed to import target urma jetty.\n");
        ret = -EINVAL;
        goto delete_jetty;
    }

    return 0;

delete_jetty:
    urma_delete_jetty(res->jetty);
delete_jfr:
    urma_delete_jfr(res->jfr);
delete_recv_jfc:
    urma_delete_jfc(res->recv_jfc);
delete_recv_jfce:
    urma_delete_jfce(res->recv_jfce);
delete_send_jfc:
    urma_delete_jfc(res->send_jfc);
unregister_seg:
    urma_unregister_seg(res->seg);
free_buf:
    free(res->buf);
    res->buf = NULL;
delete_context:
    urma_delete_context(res->ctx);
uninit_urma:
    urma_uninit();
    return ret;
}

static void uninit_urma_resource(ping_urma_resource_t *res)
{
    urma_unimport_jetty(res->tjetty);
    urma_delete_jetty(res->jetty);
    urma_delete_jfr(res->jfr);
    urma_delete_jfc(res->recv_jfc);
    urma_delete_jfce(res->recv_jfce);
    urma_delete_jfc(res->send_jfc);
    urma_unregister_seg(res->seg);
    free(res->buf);
    res->buf = NULL;
    urma_delete_context(res->ctx);
    urma_uninit();
}

typedef struct ping_per_seq_info {
    uint32_t seq;
    double start_time;
    double end_time;
    double rtt;
} ping_per_seq_info_t;

static int fill_recv_wr(ping_cfg_t *cfg, ping_urma_resource_t *res)
{
    urma_sge_t sge = {
        .addr = (uint64_t)(uintptr_t)res->buf,
        .len = cfg->size,
        .tseg = res->seg,
    };

    urma_jfr_wr_t wr = {
        .src = {
            .sge = &sge,
            .num_sge = 1,
        },
    };
    urma_jfr_wr_t *bad_wr_placeholder = NULL;
    return urma_post_jetty_recv_wr(res->jetty, &wr, &bad_wr_placeholder);
}

static int send_ping_msg(ping_cfg_t *cfg, ping_urma_resource_t *res, ping_per_seq_info_t *seq_info)
{
    update_stat_on_send();
    seq_info->start_time = get_time_in_ms();

    urma_sge_t sge = {
        .addr = (uint64_t)(uintptr_t)res->buf,
        .len = cfg->size,
        .tseg = res->seg,
    };
    urma_jfs_wr_t wr = {
        .opcode = URMA_OPC_SEND_IMM,
        .flag.bs.complete_enable = 0,
        .tjetty = res->tjetty,
        .send = {
            .src = {
                .sge = &sge,
                .num_sge = 1,
            },
            .imm_data = seq_info->seq,
        },
    };
    urma_jfs_wr_t *badwr = NULL;
    int ret = urma_post_jetty_send_wr(res->jetty, &wr, &badwr);
    if (ret != 0) {
        PING_LOG_ERROR("Failed to post jetty send wr, ret:%d\n", ret);
        return ret;
    }

    return 0;
}

static int get_wait_timeout_ms(const ping_cfg_t *cfg, const ping_per_seq_info_t *seq_info)
{
    if (cfg->timeout == 0) {
        return -1;
    }

    uint64_t timeout_ms = (uint64_t)cfg->timeout * 1000;
    double elapsed_ms = get_time_in_ms() - seq_info->start_time;
    if (elapsed_ms >= (double)timeout_ms) {
        return 0;
    }

    uint64_t remaining_ms = timeout_ms - (uint64_t)elapsed_ms;
    return remaining_ms > (uint64_t)INT_MAX ? INT_MAX : (int)remaining_ms;
}

static int wait_for_recv_jfc(ping_urma_resource_t *res, int wait_timeout_ms, urma_cr_t *cr)
{
    urma_jfc_t *event_jfc = NULL;
    int ret = urma_wait_jfc(res->recv_jfce, 1, wait_timeout_ms, &event_jfc);
    if (ret < 0) {
        PING_LOG_ERROR("Failed to wait recv jfc event, ret:%d\n", ret);
        return ret;
    }
    if (ret == 0) {
        return 0;
    }
    if (event_jfc != res->recv_jfc) {
        PING_LOG_ERROR("Unexpected recv jfc event.\n");
        return -EINVAL;
    }

    ret = urma_poll_jfc(res->recv_jfc, 1, cr);
    if (ret < 0) {
        PING_LOG_ERROR("Failed to poll recv jfc, ret:%d\n", ret);
        return ret;
    }
    if (ret == 0) {
        PING_LOG_ERROR("No CQE found after recv jfc event.\n");
        return -EIO;
    }

    uint32_t ack_cnt = 1;
    urma_ack_jfc(&event_jfc, &ack_cnt, 1);
    ret = urma_rearm_jfc(res->recv_jfc, false);
    if (ret != URMA_SUCCESS) {
        PING_LOG_ERROR("Failed to rearm recv jfc after event, ret:%d\n", ret);
        return -EINVAL;
    }

    return 1;
}

static int recv_ping_msg(ping_cfg_t *cfg, ping_urma_resource_t *res, ping_per_seq_info_t *seq_info)
{
    while (true) {
        int wait_timeout_ms = get_wait_timeout_ms(cfg, seq_info);
        if (wait_timeout_ms == 0) {
            seq_info->end_time = get_time_in_ms();
            seq_info->rtt = seq_info->end_time - seq_info->start_time;
            PING_LOG_INFO("Request timeout for seq=%u\n", seq_info->seq);
            return 0;
        }

        urma_cr_t cr = {0};
        int ret = wait_for_recv_jfc(res, wait_timeout_ms, &cr);
        if (ret == 0) {
            seq_info->end_time = get_time_in_ms();
            seq_info->rtt = seq_info->end_time - seq_info->start_time;
            PING_LOG_INFO("Request timeout for seq=%u\n", seq_info->seq);
            return 0;
        }
        if (ret < 0) {
            return ret;
        }

        ret = fill_recv_wr(cfg, res);
        if (ret != 0) {
            PING_LOG_ERROR("Failed to fill recv wr, ret:%d\n", ret);
            return ret;
        }

        if (cr.imm_data != seq_info->seq) {
            PING_LOG_ERROR("Unmatched reply received: expected seq=%u, got seq=%lu\n",
                           seq_info->seq, cr.imm_data);
            continue;
        }

        seq_info->end_time = get_time_in_ms();
        seq_info->rtt = seq_info->end_time - seq_info->start_time;

        if (cr.status == URMA_CR_SUCCESS) {
            update_stat_on_recv(seq_info->rtt);
            PING_LOG_INFO("%u bytes from " EID_FMT ": seq=%u time=%.3f ms\n",
                          cfg->size, EID_ARGS(cfg->dst_eid), seq_info->seq, seq_info->rtt);
        } else {
            PING_LOG_INFO("From " EID_FMT " seq=%u cr_status=%d\n",
                          EID_ARGS(cfg->dst_eid), seq_info->seq, cr.status);
        }

        return 0;
    }
}

static void signal_handler(int signum)
{
    PING_LOG_VERBOSE("Received signal %d\n", signum);
    print_stat();
    exit(0);
}

int start_ping(ping_cfg_t *cfg)
{
    verbose_set_level(cfg->verbose_level);

    int ret = 0;
    ping_urma_resource_t res = {0};

    if ((ret = init_urma_resource(cfg, &res)) != 0) {
        return ret;
    }

    if ((ret = fill_recv_wr(cfg, &res)) != 0) {
        PING_LOG_ERROR("Failed to prepare recv wr, ret:%d\n", ret);
        goto out;
    }

    PING_LOG_ALWAYS("URMA_PING " EID_FMT " %u bytes of data.\n", EID_ARGS(cfg->dst_eid), cfg->size);
    PING_LOG_VERBOSE("Count       : %u\n", cfg->count);
    PING_LOG_VERBOSE("Interval(s) : %u\n", cfg->interval);
    PING_LOG_VERBOSE("Size(bytes) : %u\n", cfg->size);
    PING_LOG_VERBOSE("Deadline(s) : %u\n", cfg->deadline);
    PING_LOG_VERBOSE("Timeout(s)  : %u\n", cfg->timeout);
    PING_LOG_VERBOSE("Priority    : %hhu\n", cfg->priority);

    init_stat();
    (void)signal(SIGINT, signal_handler);

    double ping_start_time = get_time_in_ms();

    for (uint32_t i = 0; i < cfg->count; i++) {
        ping_per_seq_info_t seq_info = {
            .seq = i + 1,
        };

        ret = send_ping_msg(cfg, &res, &seq_info);
        if (ret != 0) {
            PING_LOG_ERROR("Failed to send ping msg, ret:%d\n", ret);
            break;
        }

        ret = recv_ping_msg(cfg, &res, &seq_info);
        if (ret != 0) {
            PING_LOG_ERROR("Failed to receive ping msg, ret:%d\n", ret);
            break;
        }

        if (i + 1 < cfg->count) {
            sleep(cfg->interval);
        }

        double time_elapsed = get_time_in_ms() - ping_start_time;

        PING_LOG_VERBOSE("Time elapsed = %.3lfms\n", time_elapsed);
        if (cfg->deadline != 0 && time_elapsed > cfg->deadline * 1000.0) {
            PING_LOG_INFO("Deadline reached after %.3f ms, stopping.\n", time_elapsed);
            break;
        }
    }

out:
    uninit_urma_resource(&res);
    return ret;
}
