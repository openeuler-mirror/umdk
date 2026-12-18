/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2021-2025. All rights reserved.
 * Description: liburma main file
 * Author: Yan Fangfang, Qian Guoxin
 * Create: 2021-07-13
 * Note:
 * History: 2021-07-13
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "urma_cmd_tlv.h"
#include "urma_device.h"
#include "urma_log.h"
#include "urma_private.h"
#include "urma_provider.h"
#include "urma_types.h"

#if defined(__ANDROID__) || defined(__OHOS__)
#define LIBURMA_DIR "/system/lib64/urma"
#else
#define LIBURMA_DIR "/usr/lib64/urma"
#endif
#define URMA_MAX_LIB_PATH 256
#define URMA_DEV_PATH     "/dev/uburma"

static struct ub_list g_driver_list = UB_LIST_INITIALIZER(&g_driver_list);
static struct ub_list g_so_list = UB_LIST_INITIALIZER(&g_so_list);
static struct ub_list g_dev_list = UB_LIST_INITIALIZER(&g_dev_list);
static uint32_t g_uasid;
static pthread_spinlock_t g_dev_list_lock;

enum urma_init_state {
    URMA_UNINITIALIZED,
    URMA_INITIALIZED,
    URMA_INIT_FAILED,
};

static pthread_mutex_t g_init_mutex = PTHREAD_MUTEX_INITIALIZER;
/* Serialize the entire lifecycle, including provider initialization and teardown. */
static enum urma_init_state g_init_state = URMA_UNINITIALIZED;
static unsigned int g_init_refs;
static urma_init_attr_t g_init_conf;

typedef struct urma_so {
    char path[URMA_MAX_LIB_PATH];
    void *dl;            /* Handle returned by dlopen so */
    struct ub_list node; /* Add to so list */
} urma_so_t;

static urma_status_t urma_close_drivers(void)
{
    urma_status_t ret = URMA_SUCCESS;
    urma_so_t *so, *next;

    UB_LIST_FOR_EACH_SAFE (so, next, node, &g_so_list) {
        if (so->dl != NULL) {
            if (dlclose(so->dl) != 0) {
                URMA_LOG_ERR("%s close failed, err=%s.\n", so->path, dlerror());
                ret = URMA_FAIL;
                continue;
            }
            URMA_LOG_DEBUG("%s is closed.\n", so->path);
        }
        ub_list_remove(&so->node);
        free(so);
    }
    return ret;
}

#if !defined(__OHOS__) && !defined(__OH__) && !defined(__ANDROID__)
static int urma_open_provider(const char file[URMA_MAX_LIB_PATH])
{
    char *canonicalized_path = NULL;

    canonicalized_path = realpath(file, NULL);
    if (canonicalized_path == NULL) {
        URMA_LOG_ERR("realpath %s failed, errno=%d.\n", file, errno);
        return -1;
    }

    /* Resolve symbols immediately to report provider dependency issues during load. */
    urma_so_t *so = calloc(1, sizeof(urma_so_t));
    if (so == NULL) {
        free(canonicalized_path);
        return -ENOMEM;
    }
    (void)strncpy(so->path, file, URMA_MAX_LIB_PATH);
    so->dl = dlopen(canonicalized_path, RTLD_NOW);
    if (so->dl == NULL) {
        URMA_LOG_ERR("%s open failed, err=%s.\n", canonicalized_path, dlerror());
        free(so);
        free(canonicalized_path);
        return -1;
    }

    URMA_LOG_DEBUG("%s opened successfully.\n", canonicalized_path);
    free(canonicalized_path);
    ub_list_push_back(&g_so_list, &so->node);
    return 0;
}
#endif

int urma_register_provider_ops(urma_provider_ops_t *provider_ops)
{
    if (provider_ops == NULL || provider_ops->name == NULL) {
        URMA_LOG_ERR("Invalid parameter.\n");
        return -1;
    }
    urma_driver_t *driver = calloc(1, sizeof(urma_driver_t));
    if (driver == NULL) {
        return -ENOMEM;
    }
    driver->ops = provider_ops;
    ub_list_push_back(&g_driver_list, &driver->node);
    URMA_LOG_DEBUG("%s ops registered successfully.\n", provider_ops->name);
    return 0;
}

int urma_unregister_provider_ops(urma_provider_ops_t *provider_ops)
{
    if (provider_ops == NULL || provider_ops->name == NULL) {
        URMA_LOG_ERR("Invalid parameter.\n");
        return -1;
    }

    urma_driver_t *driver, *next;
    UB_LIST_FOR_EACH_SAFE (driver, next, node, &g_driver_list) {
        if (driver->ops == provider_ops) {
            ub_list_remove(&driver->node);
            free(driver);
            break;
        }
    }
    URMA_LOG_DEBUG("%s ops unregistered successfully.\n", provider_ops->name);
    return 0;
}

/* Check whether a provider_ops is still registered (i.e. its driver has not
 * been removed from g_driver_list by urma_unregister_provider_ops). After a
 * provider is unregistered, dev->ops / ctx->ops may still point at it even
 * though the underlying .so is being unloaded; OP calls routed into such stale
 * ops would dereference freed code. The CP validation macros use this to
 * reject calls whose backing provider is gone.
 *
 * Traversal is lockless, mirroring urma_get_uasid / urma_match_driver. */
bool urma_is_provider_ops_registered(const urma_provider_ops_t *provider_ops)
{
    if (provider_ops == NULL) {
        return false;
    }
    urma_driver_t *driver;
    UB_LIST_FOR_EACH (driver, node, &g_driver_list) {
        if (driver->ops == provider_ops) {
            return true;
        }
    }
    return false;
}

/* Register the log callback with all loaded providers. No-op when g_driver_list
 * is empty (before urma_init / after urma_uninit). */
void urma_register_log_func_to_providers(urma_log_cb_t func)
{
    if (func == NULL) {
        return;
    }
    urma_driver_t *driver, *next;
    UB_LIST_FOR_EACH_SAFE (driver, next, node, &g_driver_list) {
        if (driver->ops == NULL || driver->ops->register_log_func == NULL) {
            continue;
        }
        urma_status_t ret = driver->ops->register_log_func(func);
        if (ret != URMA_SUCCESS) {
            URMA_LOG_ERR("Register log func to provider %s failed, ret=%d.\n",
                         driver->ops->name ? driver->ops->name : "unknown", ret);
        }
    }
}

/* Unregister the log callback from all loaded providers. No-op when g_driver_list
 * is empty (before urma_init / after urma_uninit). */
void urma_unregister_log_func_to_providers(void)
{
    urma_driver_t *driver, *next;
    UB_LIST_FOR_EACH_SAFE (driver, next, node, &g_driver_list) {
        if (driver->ops == NULL || driver->ops->unregister_log_func == NULL) {
            continue;
        }
        urma_status_t ret = driver->ops->unregister_log_func();
        if (ret != URMA_SUCCESS) {
            URMA_LOG_ERR("Unregister log func from provider %s failed, ret=%d.\n",
                         driver->ops->name ? driver->ops->name : "unknown", ret);
        }
    }
}

#if !defined(__OHOS__) && !defined(__OH__) && !defined(__ANDROID__)
static bool urma_validate_driver(struct dirent *dent)
{
    size_t len = strnlen(dent->d_name, NAME_MAX + 1);
    if (len > NAME_MAX) {
        URMA_LOG_ERR("Invalid driver name length.\n");
        return false;
    }

    const char *driver_prefix = "liburma";
    if (dent->d_type == DT_LNK || dent->d_type == DT_REG) {
        if (len < strlen(".so") || strncmp(dent->d_name, driver_prefix, strlen(driver_prefix)) != 0) {
            URMA_LOG_DEBUG("dent_name=%s is not valid\n", dent->d_name);
            return false;
        }
        return true;
    }
    return false;
}

static int urma_open_drivers(void)
{
    Dl_info info;
    int ret = dladdr((void *)&urma_open_drivers, &info);
    if (ret == 0) {
        URMA_LOG_ERR("Failed to get dl addr=%s\n", dlerror());
        return -1;
    }
    if (info.dli_fname == NULL) {
        URMA_LOG_ERR("Failed to prepare dli_fname.\n");
        return -1;
    }
    URMA_LOG_DEBUG("dl_addr=%s\n", info.dli_fname);

    char dl_dir[URMA_MAX_LIB_PATH];
    const char *last_char = strrchr(info.dli_fname, '/');
    if (last_char == NULL) {
        URMA_LOG_ERR("Invalid library path %s.\n", info.dli_fname);
        return -1;
    }
    size_t dir_len = (size_t)(last_char - info.dli_fname);
    if (dir_len > sizeof(dl_dir) - sizeof("/urma")) {
        URMA_LOG_ERR("Driver directory path is too long.\n");
        return -1;
    }
    (void)memcpy(dl_dir, info.dli_fname, dir_len);
    (void)memcpy(dl_dir + dir_len, "/urma", sizeof("/urma"));
    DIR *dir = opendir(dl_dir);
    if (dir == NULL) {
        URMA_LOG_DEBUG("Skipping driver scan for directory %s\n", dl_dir);
        return 0;
    }

    int n_loaded_drivers = 0;
    struct dirent *dent;
    char path[URMA_MAX_LIB_PATH] = {0};

    while ((dent = readdir(dir)) != NULL) {
        if (urma_validate_driver(dent) == false) {
            continue;
        }
        ret = snprintf(path, sizeof(path), "%s/%s", dl_dir, dent->d_name);
        if (ret <= 0 || (size_t)ret >= sizeof(path)) {
            URMA_LOG_ERR("snprintf_s %s failed\n", dent->d_name);
            continue;
        }
        if (urma_open_provider(path) != 0) {
            URMA_LOG_ERR("Failed to open provider %s\n", path);
            continue;
        }
        n_loaded_drivers++;
    }
    (void)closedir(dir);
    return n_loaded_drivers;
}
#endif

static enum urma_init_state urma_init_once(const urma_init_attr_t *conf)
{
#if !defined(__OHOS__) && !defined(__OH__) && !defined(__ANDROID__)
    /* TODONEXT: call ubcore to allocate uasid */
    if (urma_open_drivers() < 0) {
        URMA_LOG_ERR("Failed to scan provider libraries.\n");
#ifndef SO_LINKED
        goto close_drivers;
#endif
    }
#endif

    int ret = pthread_spin_init(&g_dev_list_lock, PTHREAD_PROCESS_PRIVATE);
    if (ret != 0) {
        URMA_LOG_ERR("Failed to initialize device list lock, ret=%d.\n", ret);
        goto close_drivers;
    }

    /* Forward callbacks registered before the providers were loaded. */
    if (urma_is_log_func_registered()) {
        urma_register_log_func_to_providers(urma_get_log_func());
    }
    urma_driver_t *driver, *next;
    UB_LIST_FOR_EACH_SAFE (driver, next, node, &g_driver_list) {
        /* Keep the request unchanged even if a provider writes to its argument. */
        urma_init_attr_t provider_conf = conf == NULL ? (urma_init_attr_t){0} : *conf;
        urma_status_t status = URMA_FAIL;
        if (driver->ops->init != NULL) {
            status = driver->ops->init(conf == NULL ? NULL : &provider_conf);
        }
        if (status != URMA_SUCCESS) {
            URMA_LOG_WARN("Provider %s init failed, ret=%d.\n", driver->ops->name, status);
            ub_list_remove(&driver->node);
            free(driver);
        }
    }
#if !defined(__OHOS__) && !defined(__OH__) && !defined(__ANDROID__)
    /* Scan sysfs outside the device list lock. */
    struct ub_list candidate_list = UB_LIST_INITIALIZER(&candidate_list);
    struct ub_list dev_name_list = UB_LIST_INITIALIZER(&dev_name_list);
    urma_scan_sysfs_devices(&candidate_list, &dev_name_list, &g_driver_list);

    (void)pthread_spin_lock(&g_dev_list_lock);
    (void)urma_merge_sysfs_devices(&g_dev_list, &candidate_list, &dev_name_list);
    (void)pthread_spin_unlock(&g_dev_list_lock);
#endif
    return URMA_INITIALIZED;

close_drivers:
    return urma_close_drivers() == URMA_SUCCESS ? URMA_UNINITIALIZED : URMA_INIT_FAILED;
}

static urma_status_t urma_uninit_once(void)
{
    urma_status_t ret = URMA_SUCCESS;
    urma_driver_t *driver;
    UB_LIST_FOR_EACH (driver, node, &g_driver_list) {
        urma_status_t status = driver->ops->uninit == NULL ? URMA_FAIL : driver->ops->uninit();
        if (status != URMA_SUCCESS) {
            URMA_LOG_ERR("Provider %s uninit failed, ret=%d.\n", driver->ops->name, status);
            ret = URMA_FAIL;
        }
    }
    if (ret != URMA_SUCCESS) {
        /* A failed provider shutdown can leave code or devices in use. */
        return ret;
    }

    urma_free_devices(&g_dev_list);
    int err = pthread_spin_destroy(&g_dev_list_lock);
    if (err != 0) {
        URMA_LOG_ERR("Failed to destroy device list lock, ret=%d.\n", err);
        ret = URMA_FAIL;
    }
    g_uasid = 0;
    if (urma_close_drivers() != URMA_SUCCESS) {
        ret = URMA_FAIL;
    }
    return ret;
}

urma_status_t urma_init(urma_init_attr_t *conf)
{
    const urma_init_attr_t request = conf == NULL ? (urma_init_attr_t){0} : *conf;
    urma_status_t ret = URMA_SUCCESS;

    (void)pthread_mutex_lock(&g_init_mutex);
    if (g_init_state == URMA_INITIALIZED) {
        if (request.token != g_init_conf.token || request.uasid != g_init_conf.uasid) {
            ret = URMA_EINVAL;
        } else if (g_init_refs == UINT_MAX) {
            ret = EOVERFLOW;
        } else {
            ++g_init_refs;
        }
        goto out_unlock;
    }
    if (g_init_state == URMA_INIT_FAILED) {
        ret = URMA_FAIL;
        goto out_unlock;
    }
    g_init_state = urma_init_once(conf == NULL ? NULL : &request);
    if (g_init_state == URMA_INITIALIZED) {
        g_init_conf = request;
        g_init_refs = 1;
    } else {
        ret = URMA_FAIL;
    }

out_unlock:
    (void)pthread_mutex_unlock(&g_init_mutex);
    return ret;
}

urma_status_t urma_uninit(void)
{
    urma_status_t ret = URMA_SUCCESS;

    (void)pthread_mutex_lock(&g_init_mutex);
    if (g_init_state != URMA_INITIALIZED) {
        ret = g_init_state == URMA_INIT_FAILED ? URMA_FAIL : URMA_SUCCESS;
        goto out_unlock;
    }
    if (--g_init_refs != 0) {
        goto out_unlock;
    }
    ret = urma_uninit_once();
    g_init_state = ret == URMA_SUCCESS ? URMA_UNINITIALIZED : URMA_INIT_FAILED;

out_unlock:
    (void)pthread_mutex_unlock(&g_init_mutex);
    return ret;
}

static urma_device_t **get_urma_device_list(int *num_devices)
{
    urma_device_t **device_list;
    device_list = calloc(1, (uint64_t)(*num_devices) * sizeof(urma_device_t *));
    if (device_list == NULL) {
        errno = ENOMEM;
        goto out;
    }

    int tmp_num = 0;
    urma_sysfs_dev_internal_t *sysfs_dev;
    UB_LIST_FOR_EACH (sysfs_dev, node, &g_dev_list) {
        device_list[tmp_num] = sysfs_dev->public_dev.urma_device;
        tmp_num++;
    }
    if (tmp_num == 0 || tmp_num != *num_devices) {
        errno = ENOEXEC;
        goto free_device_list;
    }
    return device_list;

free_device_list:
    free(device_list);
out:
    *num_devices = 0;
    return NULL;
}

urma_device_t **urma_get_device_list(int *num_devices)
{
    if (num_devices == NULL) {
        URMA_LOG_ERR("Invalid parameter.\n");
        errno = EINVAL;
        return NULL;
    }

#if !defined(__OHOS__) && !defined(__OH__) && !defined(__ANDROID__)
    /* Phase 1: scan sysfs and match drivers outside the lock (I/O heavy) */
    struct ub_list candidate_list = UB_LIST_INITIALIZER(&candidate_list);
    struct ub_list dev_name_list = UB_LIST_INITIALIZER(&dev_name_list);
    urma_scan_sysfs_devices(&candidate_list, &dev_name_list, &g_driver_list);

    /* Phase 2: merge candidates and build device list under the lock */
    (void)pthread_spin_lock(&g_dev_list_lock);
    (void)urma_merge_sysfs_devices(&g_dev_list, &candidate_list, &dev_name_list);
#else
    (void)pthread_spin_lock(&g_dev_list_lock);
#endif
    *num_devices = (int)ub_list_size(&g_dev_list);
    if (*num_devices == 0) {
        (void)pthread_spin_unlock(&g_dev_list_lock);
        errno = ENODEV;
        return NULL;
    }

    urma_device_t **device_list = get_urma_device_list(num_devices);
    (void)pthread_spin_unlock(&g_dev_list_lock);
    return device_list;
}

void urma_free_device_list(urma_device_t **device_list)
{
    if (device_list == NULL) {
        return;
    }
    free(device_list);
    device_list = NULL;
    return;
}

urma_eid_info_t *urma_get_eid_list(urma_device_t *dev, uint32_t *cnt)
{
    if (dev == NULL || dev->sysfs_dev == NULL || cnt == NULL) {
        URMA_LOG_WARN("invalid parameter with null_ptr.\n");
        errno = EINVAL;
        return NULL;
    }

    uint32_t max_eid_cnt = dev->sysfs_dev->dev_attr.dev_cap.max_eid_cnt;
    if (max_eid_cnt == 0) {
        URMA_LOG_ERR("max eid cnt %u is err\n", max_eid_cnt);
        errno = EINVAL;
        return NULL;
    }

    urma_eid_info_t *eid_list;

    eid_list = calloc(1, max_eid_cnt * sizeof(urma_eid_info_t));
    if (eid_list == NULL) {
        errno = ENOMEM;
        return NULL;
    }

    *cnt = urma_read_eid_list(dev, eid_list, max_eid_cnt);
    if (*cnt == 0) {
        free(eid_list);
        errno = EIO;
        return NULL;
    }

    return eid_list;
}

void urma_free_eid_list(urma_eid_info_t *eid_list)
{
    if (eid_list != NULL) {
        free(eid_list);
    }
}

urma_status_t urma_query_device(urma_device_t *dev, urma_device_attr_t *dev_attr)
{
    if (dev == NULL || dev->sysfs_dev == NULL || dev_attr == NULL) {
        URMA_LOG_ERR("Invalid parameter.\n");
        errno = EINVAL;
        return URMA_EINVAL;
    }

    urma_update_port_attr(dev->sysfs_dev);

    int ret = urma_query_device_attr(dev->sysfs_dev);
    if (ret != 0) {
        URMA_LOG_ERR("Failed to query device attr, ret=%d.\n", ret);
        return ret;
    }

    (void)memcpy(dev_attr, &dev->sysfs_dev->dev_attr, sizeof(urma_device_attr_t));

    return URMA_SUCCESS;
}

urma_status_t urma_get_cached_device_attr(const urma_device_t *dev, const urma_device_attr_t **dev_attr)
{
    if (dev_attr == NULL) {
        URMA_LOG_ERR("Invalid parameter.\n");
        errno = EINVAL;
        return URMA_EINVAL;
    }

    *dev_attr = NULL;
    if (dev == NULL || dev->sysfs_dev == NULL) {
        URMA_LOG_ERR("Invalid parameter.\n");
        errno = EINVAL;
        return URMA_EINVAL;
    }

    if ((urma_sysfs_dev_to_internal_const(dev->sysfs_dev)->flag &
        URMA_SYSFS_DEV_FLAG_DEV_ATTR_VALID) == 0) {
        URMA_LOG_ERR("Cached device attributes are not initialized, dev_name=%s.\n", dev->name);
        return URMA_FAIL;
    }

    *dev_attr = &dev->sysfs_dev->dev_attr;
    return URMA_SUCCESS;
}

urma_device_t *urma_get_device_by_name(char *dev_name)
{
    if (dev_name == NULL || strnlen(dev_name, URMA_MAX_NAME) >= URMA_MAX_NAME) {
        URMA_LOG_ERR("Invalid dev_name.\n");
        errno = EINVAL;
        return NULL;
    }

    int device_num = 0;
    urma_device_t **device_list = urma_get_device_list(&device_num);
    if (device_list == NULL || device_num == 0) {
        URMA_LOG_ERR("urma get device list failed, device_num=%d.\n", device_num);
        return NULL;
    }

    urma_device_t *urma_dev = NULL;
    for (int i = 0; i < device_num; i++) {
        if (strcmp(device_list[i]->name, dev_name) == 0) {
            urma_dev = device_list[i];
            break;
        }
    }
    for (int i = 0; urma_dev == NULL && i < device_num; i++) {
        URMA_LOG_ERR("device list name=%s does not match dev_name=%s.\n", device_list[i]->name, dev_name);
        if (i == device_num - 1) {
            errno = ENODEV;
        }
    }
    urma_free_device_list(device_list);
    return urma_dev;
}

urma_device_t *urma_get_device_by_eid(urma_eid_t eid, urma_transport_type_t type)
{
    int device_num = 0;
    urma_eid_info_t *eid_list;
    uint32_t cnt = 0;

    urma_device_t **device_list = urma_get_device_list(&device_num);
    if (device_list == NULL || device_num == 0) {
        URMA_LOG_ERR("urma get device list failed!\n");
        return NULL;
    }

    urma_device_t *urma_dev = NULL;
    for (int i = 0; i < device_num; i++) {
        if (device_list[i]->type != type) {
            continue;
        }
        eid_list = urma_get_eid_list(device_list[i], &cnt);
        for (uint32_t j = 0; eid_list != NULL && j < cnt; j++) {
            if (memcmp(&eid_list[j].eid, &eid, sizeof(urma_eid_t)) == 0) {
                urma_dev = device_list[i];
                urma_free_eid_list(eid_list);
                urma_free_device_list(device_list);
                return urma_dev;
            }
        }
        urma_free_eid_list(eid_list);
    }
    urma_free_device_list(device_list);
    errno = ENODEV;
    return urma_dev;
}

int urma_open_cdev(char *path)
{
    char *file_path = NULL;
    int fd;

    file_path = realpath(path, NULL);
    if (file_path == NULL) {
        URMA_LOG_ERR("file_path=%s is not standardized.\n", path);
        return -1;
    }
    fd = open(file_path, O_RDWR);
    free(file_path);
    return fd;
}

int urma_query_eid(urma_device_t *dev, uint32_t eid_index, urma_eid_t *eid)
{
    return urma_read_eid_with_index(dev->sysfs_dev, eid_index, eid);
}

urma_context_t *urma_create_context(urma_device_t *dev, uint32_t eid_index)
{
    if (dev == NULL || dev->ops == NULL || !urma_is_provider_ops_registered(dev->ops) ||
        dev->ops->create_context == NULL) {
        URMA_LOG_WARN("Invalid parameter with err dev or ops.\n");
        errno = EINVAL;
        return NULL;
    }

    urma_eid_t eid;
    (void)memset(&eid, 0, sizeof(urma_eid_t));
    int dev_fd = -1;
    if ((urma_sysfs_dev_to_internal(dev->sysfs_dev)->flag &
        URMA_SYSFS_DEV_FLAG_DRIVER_CREATED) == 0) {
        // The sysfs_dev was not created by driver. Then query its eid.
        if (urma_query_eid(dev, eid_index, &eid) != 0) {
            URMA_LOG_ERR("Failed to query eid.\n");
            errno = EIO;
            return NULL;
        }
        dev_fd = urma_open_cdev(dev->path);
        if (dev_fd < 0) {
            URMA_LOG_ERR("Failed to open urma cdev with path %s, dev_fd=%d\n",
                         dev->path, dev_fd);
            errno = EIO;
            return NULL;
        }
    }

    urma_context_t *ctx = dev->ops->create_context(dev, eid_index, dev_fd);
    if (ctx == NULL) {
        URMA_LOG_ERR("[DRV_ERR]Failed to create urma context.\n");
        if (dev_fd >= 0) {
            (void)close(dev_fd);
        }
        return NULL;
    }
    /* Save dev_fd in the context, in case that driver did not do this */
    ctx->dev_fd = dev_fd;
    ctx->eid_index = eid_index;
    ctx->eid = eid;
    atomic_init(&ctx->ref.atomic_cnt, 1);
    ctx->aggr_mode = URMA_AGGR_MODE_STANDALONE;

    return ctx;
}

urma_status_t urma_delete_context(urma_context_t *ctx)
{
    if (ctx == NULL || ctx->dev == NULL || ctx->dev->ops == NULL ||
        !urma_is_provider_ops_registered(ctx->dev->ops) ||
        ctx->dev->ops->delete_context == NULL) {
        URMA_LOG_WARN("Invalid parameter.\n");
        return URMA_EINVAL;
    }

    char dev_name[URMA_MAX_NAME] = {0};
    (void)strcpy(dev_name, ctx->dev->name);
    uint32_t eid_index = ctx->eid_index;
    uint64_t atomic_cnt = (uint64_t)atomic_load(&ctx->ref.atomic_cnt);
    if (atomic_cnt > 1) {
        URMA_LOG_WARN("already in use, atomic_cnt=%lu, dev_name=%s, eid_idx=%u.\n",
                      atomic_cnt, dev_name, eid_index);
        return URMA_EAGAIN;
    }

    int dev_fd = ctx->dev_fd;
    urma_status_t ret = ctx->dev->ops->delete_context(ctx);
    if (ret == URMA_SUCCESS && dev_fd >= 0) {
        (void)close(dev_fd);
    } else {
        URMA_LOG_WARN("[DRV_ERR]Delete ctx error, fd=%d, ret=%d, dev_name=%s, eid_idx=%u.\n",
                      dev_fd, ret, dev_name, eid_index);
    }

    return ret;
}

urma_status_t urma_set_context_opt(urma_context_t *ctx, urma_opt_name_t opt_name, const void *opt_value, size_t opt_len)
{
    if (ctx == NULL || ctx->dev == NULL || ctx->dev->ops == NULL) {
        URMA_LOG_ERR("Invalid parameter.\n");
        return URMA_EINVAL;
    }

    switch (opt_name) {
        case URMA_OPT_AGGR_MODE:
            if (opt_value == NULL) {
                URMA_LOG_ERR("Invalid option value.\n");
                return URMA_EINVAL;
            }
            if (opt_len != sizeof(urma_context_aggr_mode_t)) {
                URMA_LOG_ERR("Invalid option value len.\n");
                return URMA_EINVAL;
            }
            if (strcmp(ctx->dev->ops->name, "ub_agg") != 0) {
                URMA_LOG_ERR("Cannot set aggregated mode for non-aggregated device.\n");
                return URMA_EINVAL;
            }
            const uint32_t URMA_USER_CTL_BOND_SET_AGGR_MODE = 4;
            urma_user_ctl_in_t in = {
                .opcode = URMA_USER_CTL_BOND_SET_AGGR_MODE,
                .addr = (uint64_t)opt_value,
                .len = opt_len,
            };
            urma_user_ctl_out_t out = {0};
            return urma_user_ctl(ctx, &in, &out);
        default:
            URMA_LOG_ERR("Invalid option name.\n");
            return URMA_EINVAL;
    }
}

urma_status_t urma_get_jfce_cnt_info(urma_jfce_cnt_info_t *info_arr, uint32_t *cnt)
{
    if (info_arr == NULL || cnt == NULL) {
        URMA_LOG_ERR("Invalid parameter.\n");
        return URMA_EINVAL;
    }

    *cnt = 0;

    DIR *dir = opendir(URMA_DEV_PATH);
    if (dir == NULL) {
        URMA_LOG_ERR("Failed to open %s directory.\n", URMA_DEV_PATH);
        return URMA_FAIL;
    }

    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        if (urma_is_bonding_dev(entry->d_name)) {
            continue;
        }

        if (*cnt >= URMA_JFCE_CNT_MAX_DEV_NUM) {
            break;
        }

        char dev_path[URMA_MAX_PATH] = {0};
        if (snprintf(dev_path, URMA_MAX_PATH, "%s/%s", URMA_DEV_PATH, entry->d_name) <= 0) {
            URMA_LOG_WARN("Failed to construct device path for %s.\n", entry->d_name);
            continue;
        }

        int dev_fd = urma_open_cdev(dev_path);
        if (dev_fd < 0) {
            URMA_LOG_WARN("Failed to open device %s.\n", entry->d_name);
            continue;
        }

        urma_cmd_get_jfce_cnt_t arg = {0};
        int ret = urma_ioctl_get_jfce_cnt(dev_fd, &arg);
        if (ret != 0) {
            URMA_LOG_WARN("Failed to get jfce cnt for dev %s, ret=%d.\n", entry->d_name, ret);
            (void)close(dev_fd);
            continue;
        }

        if (strnlen(entry->d_name, URMA_MAX_NAME) >= URMA_MAX_NAME) {
            URMA_LOG_WARN("Device name %s is too long.\n", entry->d_name);
            (void)close(dev_fd);
            continue;
        }

        (void)strcpy(info_arr[*cnt].dev_name, entry->d_name);
        info_arr[*cnt].jfce_total_cnt = arg.out.jfce_total_cnt;
        info_arr[*cnt].jfce_thresh_cnt = arg.out.jfce_thresh_cnt;
        (*cnt)++;
        (void)close(dev_fd);
    }

    (void)closedir(dir);
    return URMA_SUCCESS;
}

uint64_t urma_get_abi_version(void)
{
    return URMA_ABI_VERSION;
}

/* Temporarily use uasid allocated by provider */
urma_status_t urma_get_uasid(uint32_t *uasid)
{
    if (uasid == NULL) {
        URMA_LOG_ERR("Invalid parameter.\n");
        return URMA_EINVAL;
    }

    urma_driver_t *driver;
    UB_LIST_FOR_EACH (driver, node, &g_driver_list) {
        if (driver->ops->get_uasid == NULL) {
            continue;
        }
        if (driver->ops->get_uasid(&g_uasid) == URMA_SUCCESS) {
            *uasid = g_uasid;
            return URMA_SUCCESS;
        }
    }
    return URMA_FAIL;
}

/* Copy registration data so the caller no longer owns the lifetime of the device. */
static urma_sysfs_dev_internal_t *urma_copy_sysfs_dev(const urma_sysfs_dev_t *dev)
{
    urma_sysfs_dev_internal_t *internal = NULL;
    urma_device_t *device = NULL;

    internal = calloc(1, sizeof(urma_sysfs_dev_internal_t));
    device = calloc(1, sizeof(urma_device_t));
    if (internal == NULL || device == NULL) {
        URMA_LOG_ERR("Register device failed. Failed to allocate device object.\n");
        free(device);
        free(internal);
        return NULL;
    }

    internal->public_dev = *dev;
    internal->public_dev.dev_name[URMA_MAX_NAME - 1] = '\0';
    internal->public_dev.sysfs_path[URMA_MAX_SYSFS_PATH - 1] = '\0';
    internal->public_dev.driver_name[URMA_MAX_NAME - 1] = '\0';
    internal->public_dev.driver = NULL;

    *device = *dev->urma_device;
    device->name[URMA_MAX_NAME - 1] = '\0';
    device->path[URMA_MAX_PATH - 1] = '\0';
    device->sysfs_dev = &internal->public_dev;
    internal->public_dev.urma_device = device;
    internal->flag = URMA_SYSFS_DEV_FLAG_DRIVER_CREATED |
        URMA_SYSFS_DEV_FLAG_DEV_ATTR_VALID;
    return internal;
}

int urma_register_sysfs_dev(struct urma_sysfs_dev *dev)
{
    urma_sysfs_dev_internal_t *internal = NULL;

    if (dev == NULL || dev->urma_device == NULL) {
        URMA_LOG_DEBUG("Register device failed. Invalid input.\n");
        return -1;
    }
    if (dev->dev_name[0] == '\0' || dev->driver_name[0] == '\0') {
        URMA_LOG_ERR("Register device failed. Device or driver name is empty.\n");
        return -1;
    }

    internal = urma_copy_sysfs_dev(dev);
    if (internal == NULL) {
        return -1;
    }

    /* Match driver outside the lock (read-only traversal of g_driver_list) */
    if (!urma_match_driver(&internal->public_dev, &g_driver_list)) {
        URMA_LOG_ERR("Register device failed. Failed to match driver for device %s.\n",
            internal->public_dev.dev_name);
        goto out_free;
    }
    internal->public_dev.urma_device->ops = internal->public_dev.driver->ops;

    /* Only hold the lock for dev_list lookup and insertion */
    (void)pthread_spin_lock(&g_dev_list_lock);
    if (urma_find_dev_by_name(&g_dev_list, internal->public_dev.dev_name) != NULL) {
        (void)pthread_spin_unlock(&g_dev_list_lock);
        URMA_LOG_DEBUG("Register device failed. %s device already existed.\n",
            internal->public_dev.dev_name);
        goto out_free;
    }
    ub_list_insert_after(&g_dev_list, &internal->node);
    (void)pthread_spin_unlock(&g_dev_list_lock);

    dev->urma_device = internal->public_dev.urma_device;
    URMA_LOG_DEBUG("Successfully registered the %s device.\n", internal->public_dev.dev_name);
    return 0;

out_free:
    free(internal->public_dev.urma_device);
    free(internal);
    return -1;
}

static __attribute__((constructor)) void liburma_init(void)
{
    urma_log_init();
    urma_getenv_log_separator();
    urma_getenv_log_level();
#if !defined(__OHOS__) && !defined(__OH__) && !defined(__ANDROID__)
    urma_discover_sysfs_path();
#endif
    /* URMA_LOG_X should be used after the above log operations finish */
    URMA_LOG_DEBUG("Start to init liburma.\n");
    return;
}

static __attribute__((destructor)) void liburma_uninit(void)
{
    URMA_LOG_DEBUG("Finish to uninit liburma.\n");
    return;
}
