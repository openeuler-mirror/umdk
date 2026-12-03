/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 * Description: uvs ubagg ioctl header file
 * Author: Jiajun Liu
 * Create: 2025-06-05
 * Note:
 * History:
 */
#ifndef UVS_UBAGG_IOCTL_H
#define UVS_UBAGG_IOCTL_H
#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>

#include "tpsa_ioctl.h"
#include "uvs_api.h"
#include "uvs_types.h"

#define UVS_MAX_DEV_NAME_LEN 64
#define UVS_LEGACY_TOPO_NODE_CAPACITY \
    (sizeof(((urma_topo_map_t *)0)->topo_infos) / sizeof(struct urma_topo_node))

typedef enum uvs_ubagg_cmd {
    UVS_UBAGG_CMD_SET_TOPO_INFO = 1,
    UVS_UBAGG_CMD_GET_TOPO_INFO,
    UVS_UBAGG_CMD_CREATE_DEV,
    UVS_UBAGG_CMD_DELETE_DEV,
    UVS_UBAGG_CMD_GET_DEV_NAME,
} uvs_ubagg_cmd_t;

struct uvs_ubagg_cmd_hdr {
    uint32_t command;
    uint32_t args_len;
    uint64_t args_addr;
};

#define UVS_UBAGG_CMD_MAGIC 'B'
#define UVS_UBAGG_CMD       _IOWR(UVS_UBAGG_CMD_MAGIC, 1, struct uvs_ubagg_cmd_hdr)

struct uvs_ubagg_create_dev_arg {
    struct {
        uvs_eid_t agg_eid;
        char dev_name[UVS_MAX_DEV_NAME_LEN];
    } in;
};

struct uvs_ubagg_delete_dev_arg {
    struct {
        uvs_eid_t agg_eid;
    } in;
};

struct uvs_ubagg_get_dev_name_arg {
    struct {
        uvs_eid_t eid;
    } in;
    struct {
        char dev_name[UVS_MAX_DEV_NAME_LEN];
    } out;
};

struct uvs_ubagg_set_topo_info {
    struct {
        void *topo;
        uint32_t topo_num;
    } in;
};

struct uvs_ubagg_get_topo_info_arg {
    struct {
        void *topo;
        uint32_t topo_num;
    } out;
};

struct uvs_ubagg_get_topo_info_v2_arg {
    struct {
        uint32_t cap;
    } in;
    struct {
        void *topo;
        uint32_t topo_num;
    } out;
};

int uvs_ubagg_ioctl_create_agg_dev(uvs_eid_t *agg_eid, const char *dev_name);
int uvs_ubagg_ioctl_delete_agg_dev(uvs_eid_t *agg_eid);
int uvs_ubagg_ioctl_get_dev_name_by_eid(uvs_eid_t *eid, char *buf, size_t len);
int uvs_ubagg_ioctl_get_topo_info(urma_topo_map_t *topo_info);
/* nodes must hold at least UVS_LEGACY_TOPO_NODE_CAPACITY entries. */
int uvs_ubagg_ioctl_get_topo_info_legacy(struct urma_topo_node *nodes, uint32_t *node_num);
/* A count probe rejected with EINVAL returns -EOPNOTSUPP, unlike local validation errors. */
int uvs_ubagg_ioctl_get_topo_info_v2(struct urma_topo_node *nodes, uint32_t cap,
    uint32_t *node_num);
int uvs_ubagg_ioctl_set_topo(void *topo_info, int topo_num);
int uvs_ubcore_ioctl_set_topo(void *topo_info, int topo_num);
int uvs_ubcore_ioctl_insert_main_ue_eid(const uvs_main_ue_eid_entry_t *entry);
int uvs_ubcore_ioctl_delete_main_ue_eid(const uvs_eid_t *eid);
int uvs_ubcore_ioctl_lookup_main_ue_eid(const uvs_eid_t *eid,
    uvs_eid_t *main_ue_eid);
int uvs_ubcore_ioctl_flush_main_ue_eid(void);
int uvs_ubcore_ioctl_insert_main_ue_eid_batch(
    const uvs_main_ue_eid_batch_entry_t *entry);
int uvs_ubcore_ioctl_insert_host_eid_batch(
    const uvs_host_eid_batch_entry_t *entry);
int uvs_ubcore_ioctl_get_path_set(const uvs_eid_t *src_bondind_eid,
                                  const uvs_eid_t *dst_bonding_eid,
                                  enum uvs_tp_type tp_type, bool iodie_level,
                                  uvs_path_set_t *uvs_path_set);

#endif // UVS_UBAGG_IOCTL_H
