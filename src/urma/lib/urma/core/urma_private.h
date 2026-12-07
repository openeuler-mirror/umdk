/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2021-2025. All rights reserved.
 * Description: URMA common header file
 * Author: Ouyang Changchun, Bojie Li, Yan Fangfang, Qian Guoxin
 * Create: 2021-07-14
 * Note:
 * History: 2021-07-14   Create File
 */

#ifndef URMA_PRIVATE_H
#define URMA_PRIVATE_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "ub_list.h"
#include "urma_provider.h"
#include "urma_perf.h"

#ifdef __cplusplus
extern "C" {
#endif

#define URMA_UBAGG_DEV_PREFIX "bonding_dev"
#define URMA_JFCE_CNT_MAX_DEV_NUM 64

typedef struct urma_user_info_ext_hdr {
    uint32_t len;
    char data[0];
} urma_user_info_ext_hdr_t;

typedef struct urma_driver {
    struct urma_provider_ops *ops;
    struct ub_list node; /* Add to driver list */
} urma_driver_t;

typedef struct urma_sysfs_dev_internal {
    urma_sysfs_dev_t public_dev;
    uint16_t device_id;
    uint16_t vendor_id;
    struct ub_list node; /* Add to device list */
    uint32_t flag; /* bitwise OR of URMA_SYSFS_DEV_FLAG_* defined in urma_provider.h */
    struct timespec time_created;
} urma_sysfs_dev_internal_t;

static inline urma_sysfs_dev_internal_t *urma_sysfs_dev_to_internal(urma_sysfs_dev_t *dev)
{
    return CONTAINER_OF_FIELD(dev, urma_sysfs_dev_internal_t, public_dev);
}

static inline const urma_sysfs_dev_internal_t *urma_sysfs_dev_to_internal_const(
    const urma_sysfs_dev_t *dev)
{
    return (const urma_sysfs_dev_internal_t *)
        ((const char *)dev - offsetof(urma_sysfs_dev_internal_t, public_dev));
}

typedef struct urma_sysfs_dev_name {
    char dev_name[URMA_MAX_NAME];
    struct ub_list node; /* Add to dev_name_list */
    struct timespec time_created;
} urma_sysfs_dev_name_t;

int urma_init_jetty_cfg(urma_jetty_cfg_t *p, urma_jetty_cfg_t *cfg);
void urma_uninit_jetty_cfg(urma_jetty_cfg_t *p);
int urma_query_eid(urma_device_t *dev, uint32_t eid_index, urma_eid_t *eid);
int urma_open_cdev(char *path);

/* True if provider_ops is still registered in the driver list (its driver has
 * not been removed by urma_unregister_provider_ops). Used by the CP validation
 * macros to reject calls routed at a provider whose ops are being unloaded. */
bool urma_is_provider_ops_registered(const urma_provider_ops_t *provider_ops);

/* Register a log callback with all loaded providers. No-op when g_driver_list
 * is empty (before urma_init / after urma_uninit). */
void urma_register_log_func_to_providers(urma_log_cb_t func);
/* Unregister the log callback from all loaded providers. */
void urma_unregister_log_func_to_providers(void);

urma_status_t urma_check_opt_valid(void *opt_mask_addr, const opt_map_t *table,
    size_t table_cnt, uint64_t opt, uint32_t len);
urma_status_t urma_set_options_common(void *obj, const opt_map_t *table,
    size_t table_cnt, uint64_t opt, void *buf, uint32_t len,
    void *cfg_base, void *opt_base, void *jfs_cfg_base);

static inline bool urma_is_bonding_dev(char *dev_name)
{
    if (strnlen(dev_name, URMA_MAX_NAME) >= URMA_MAX_NAME) {
        return false;
    }
    
    return memcmp(dev_name, URMA_UBAGG_DEV_PREFIX,
        strlen(URMA_UBAGG_DEV_PREFIX)) == 0;
}

/* Map errno to URMA_* of the same value, unmapped falls back to URMA_FAIL. */
static inline urma_status_t urma_errno_to_status(int err)
{
    switch (err) {
        case EAGAIN:
            return URMA_EAGAIN;
        case ENOMEM:
            return URMA_ENOMEM;
        case EPERM:
            return URMA_ENOPERM;
        case ETIMEDOUT:
            return URMA_ETIMEOUT;
        case EINVAL:
            return URMA_EINVAL;
        case EEXIST:
            return URMA_EEXIST;
        case EINPROGRESS:
            return URMA_EINPROGRESS;
        case ENOSPC:
            return URMA_ENOSPC;
        case ENOSR:
            return URMA_ENOSR;
        case EBUSY:
            return URMA_EBUSY;
        default:
            return URMA_FAIL;
    }
}

void urma_ubagg_switch_init(void);
void urma_ubagg_switch_inc(void);
uint32_t urma_ubagg_switch_get(void);

typedef struct urma_jfce_cnt_info {
    char dev_name[URMA_MAX_NAME];
    uint64_t jfce_total_cnt;
    uint64_t jfce_thresh_cnt;
} urma_jfce_cnt_info_t;

urma_status_t urma_get_jfce_cnt_info(urma_jfce_cnt_info_t *info_arr, uint32_t *cnt);


/**
 * for urma profiling
 */
#define UDMA_PERF_PROFILING_START(type, dev_name) \
    uint64_t __perf_start_##type = 0; \
    bool __perf_active_##type = false; \
    do { \
        if (urma_perf_is_enabled() && (!urma_is_bonding_dev(dev_name))) { \
            __perf_start_##type = urma_get_perf_timestamp(); \
            __perf_active_##type = true; \
        } \
    } while (0); \

#define UDMA_PERF_PROFILING_END(type, dev_name) \
    do { \
        if (__perf_active_##type) { \
            uint64_t perf_end = urma_get_perf_timestamp(); \
            urma_step_perf(type, perf_end - __perf_start_##type); \
        } \
    } while (0); \

#define PERF_PROFILING_START(type) \
    uint64_t __perf_start_##type = 0; \
    bool __perf_active_##type = false; \
    do { \
        if (urma_perf_is_enabled()) { \
            __perf_start_##type = urma_get_perf_timestamp(); \
            __perf_active_##type = true; \
        } \
    } while (0)

#define PERF_PROFILING_END(type) \
    do { \
        if (__perf_active_##type) { \
            uint64_t _perf_end = urma_get_perf_timestamp(); \
            urma_step_perf(type, _perf_end - __perf_start_##type); \
        } \
    } while (0)

bool urma_perf_is_enabled(void);
uint64_t urma_get_perf_timestamp(void);
urma_status_t urma_step_perf(urma_perf_record_type_t type, uint64_t delta);
/*
 * Count a post_send_wr call entering a bare (non-bonding) device post interface,
 * regardless of the post result. The per-thread 1ms window count is bucketed
 * per power-of-two interval [1,2)...[1024,2048),[2048,INF) in urma_perf.
 */
void urma_perf_count_post_send(char *dev_name);

#ifdef __cplusplus
}
#endif

#endif // URMA_PRIVATE_H
