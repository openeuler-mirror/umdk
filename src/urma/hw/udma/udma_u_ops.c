// SPDX-License-Identifier: MIT
/*
 * Copyright (c) 2025 HiSilicon Technologies Co., Ltd. All rights reserved.
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 *
 */

#include <unistd.h>
#include <stdio.h>
#include <sys/mman.h>
#include <dlfcn.h>
#include "udma_u_jfc.h"
#include "udma_u_jfs.h"
#include "udma_u_jfr.h"
#include "udma_u_jetty.h"
#include "udma_u_tid.h"
#include "udma_u_segment.h"
#include "udma_u_ctl.h"
#include "udma_u_db.h"
#include "udma_u_ctrlq_tp.h"
#include "udma_u_buf.h"
#include "udma_u_ops.h"

#define LIBDTU_FILE "/usr/lib64/libdtu.so"
static void *g_dtu_va = NULL;
static uint32_t g_dtu_va_refcount = 0;
static pthread_mutex_t g_sq_reserved_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_sq_reserved_refcount = 0;
static void *g_sq_reserved_va = NULL;
static uint64_t g_sq_reserved_len = 0;

static urma_ops_t g_udma_ops = {
	.name = "UDMA_OPS",
	.create_jfc = udma_u_create_jfc,
	.modify_jfc = udma_u_modify_jfc,
	.delete_jfc = udma_u_delete_jfc,
	.alloc_jfc = udma_u_alloc_jfc,
	.set_jfc_opt = udma_u_set_jfc_opt,
	.active_jfc = udma_u_active_jfc,
	.get_jfc_opt = udma_u_get_jfc_opt,
	.deactive_jfc = udma_u_deactive_jfc,
	.free_jfc = udma_u_free_jfc,
	.create_jfs = udma_u_create_jfs,
	.modify_jfs = udma_u_modify_jfs,
	.query_jfs = udma_u_query_jfs,
	.flush_jfs = udma_u_flush_jfs,
	.delete_jfs = udma_u_delete_jfs,
	.delete_jfs_batch = udma_u_delete_jfs_batch,
	.alloc_jfs = udma_u_alloc_jfs,
	.set_jfs_opt = udma_u_set_jfs_opt,
	.active_jfs = udma_u_active_jfs,
	.get_jfs_opt = udma_u_get_jfs_opt,
	.deactive_jfs = udma_u_deactive_jfs,
	.free_jfs = udma_u_free_jfs,
	.create_jfr = udma_u_create_jfr,
	.modify_jfr = udma_u_modify_jfr,
	.query_jfr = udma_u_query_jfr,
	.delete_jfr = udma_u_delete_jfr,
	.delete_jfr_batch = udma_u_delete_jfr_batch,
	.unimport_jfr = udma_u_unimport_jfr,
	.alloc_jfr = udma_u_alloc_jfr,
	.set_jfr_opt = udma_u_set_jfr_opt,
	.active_jfr = udma_u_active_jfr,
	.get_jfr_opt = udma_u_get_jfr_opt,
	.deactive_jfr = udma_u_deactive_jfr,
	.free_jfr = udma_u_free_jfr,
	.create_jetty = udma_u_create_jetty,
	.modify_jetty = udma_u_modify_jetty,
	.query_jetty = udma_u_query_jetty,
	.flush_jetty = udma_u_flush_jetty,
	.delete_jetty = udma_u_delete_jetty,
	.delete_jetty_batch = udma_u_delete_jetty_batch,
	.unimport_jetty = udma_u_unimport_jetty,
	.unbind_jetty = udma_u_unbind_jetty,
	.alloc_jetty = udma_u_alloc_jetty,
	.set_jetty_opt = udma_u_set_jetty_opt,
	.active_jetty = udma_u_active_jetty,
	.get_jetty_opt = udma_u_get_jetty_opt,
	.deactive_jetty = udma_u_deactive_jetty,
	.free_jetty = udma_u_free_jetty,
	.create_jetty_grp = udma_u_create_jetty_grp,
	.delete_jetty_grp = udma_u_delete_jetty_grp,
	.create_jfce = udma_u_create_jfce,
	.delete_jfce = udma_u_delete_jfce,
	.get_tp_list = udma_u_ctrlq_get_tp_list,
	.set_tp_attr = udma_u_ctrlq_set_tp_attr,
	.get_tp_attr = udma_u_ctrlq_get_tp_attr,
	.import_jetty_ex = udma_u_import_jetty_ex,
	.import_jfr_ex = udma_u_import_jfr_ex,
	.bind_jetty_ex = udma_u_bind_jetty_ex,
	.alloc_token_id = udma_u_alloc_tid,
	.alloc_token_id_ex = udma_u_alloc_tid_ex,
	.free_token_id = udma_u_free_tid,
	.register_seg = udma_u_register_seg,
	.unregister_seg = udma_u_unregister_seg,
	.import_seg = udma_u_import_seg,
	.unimport_seg = udma_u_unimport_seg,
	.get_async_event = udma_u_get_async_event,
	.ack_async_event = udma_u_ack_async_event,
	.user_ctl = udma_u_user_ctl,
	.post_jfs_wr = udma_u_post_jfs_wr,
	.post_jfr_wr = udma_u_post_jfr_wr,
	.post_jetty_send_wr = udma_u_post_jetty_send_wr,
	.post_jetty_recv_wr = udma_u_post_jetty_recv_wr,
	.poll_jfc = udma_u_poll_jfc,
	.rearm_jfc = udma_u_rearm_jfc,
	.wait_jfc = udma_u_wait_jfc,
	.ack_jfc = udma_u_ack_jfc,
	.get_eid_by_ip = udma_u_get_eid_by_ip,
	.get_ip_by_eid = udma_u_get_ip_by_eid,
	.get_smac = udma_u_get_smac,
	.get_dmac = udma_u_get_dmac,
};

static urma_status_t udma_u_init(urma_init_attr_t *conf)
{
	RTE_SET_USED(conf);
	udma_getenv_log_level();
	return URMA_SUCCESS;
}

static urma_status_t udma_u_uninit(void)
{
	return URMA_SUCCESS;
}

static urma_status_t udma_u_query_device(urma_device_t *dev,
					 urma_device_attr_t *dev_attr)
{
	RTE_SET_USED(dev);
	RTE_SET_USED(dev_attr);
	return URMA_SUCCESS;
}

static void udma_u_init_context(struct udma_u_context *udma_ctx,
				struct udma_create_ctx_resp *resp)
{
	udma_ctx->page_size = sysconf(_SC_PAGESIZE);
	udma_ctx->db.id = UDMA_JFC_DB_OFFSET;
	udma_ctx->db.type = UDMA_MMAP_JFC_PAGE;
	udma_ctx->cqe_size = resp->cqe_size;
	udma_ctx->dwqe_enable = resp->dwqe_enable;
	udma_ctx->reduce_enable = resp->reduce_enable;
	udma_ctx->ue_id = resp->ue_id;
	udma_ctx->chip_id = resp->chip_id;
	udma_ctx->die_id = resp->die_id;
	udma_ctx->dump_aux_info = resp->dump_aux_info;
	udma_ctx->jfr_sge = resp->jfr_sge;
	udma_ctx->sq_reserved = resp->sq_reserved;
	udma_ctx->lock_buffer_en = resp->lock_buffer_en;
	udma_ctx->ccu_jfc_property_en = resp->ccu_jfc_property_en;
	udma_ctx->lock_buf_bb_shift = resp->lock_buf_bb_shift;
	udma_ctx->dtu_va_base = resp->dtu_va_base;
	udma_ctx->dtu_va_size = resp->dtu_va_size;
	udma_ctx->dtu_enable = resp->u_dtu_enable;
	udma_ctx->atomic_add_en = resp->atomic_add_en;
	udma_ctx->ccu_jetty_start_id = resp->ccu_jetty_start_id;
	udma_ctx->ccu_jetty_max_cnt = resp->ccu_jetty_max_cnt;
	udma_ctx->ucp_jetty_start_id = resp->ucp_jetty_start_id;
	udma_ctx->ucp_jetty_max_cnt = resp->ucp_jetty_max_cnt;
	udma_ctx->hugepage_enable = resp->hugepage_enable;
	udma_ctx->sva_sep_mode_en = resp->sva_sep_mode_en;
	udma_ctx->st64b_en = resp->st64b_en;
	udma_ctx->multi_wqebb_dwqe = resp->multi_wqebb_dwqe;
}

static int udma_u_reserved_sq(struct udma_u_context *udma_ctx, struct udma_create_ctx_resp *resp)
{
	off_t offset = get_mmap_offset(0, udma_ctx->page_size, UDMA_MMAP_RESERVED_SQ);

	(void)pthread_mutex_lock(&g_sq_reserved_lock);
	if (g_sq_reserved_va) {
		g_sq_reserved_refcount++;
		(void)pthread_mutex_unlock(&g_sq_reserved_lock);
		return 0;
	}

	g_sq_reserved_va =
		mmap((void *)(uintptr_t)resp->sq_reserved_va, resp->sq_reserved_len,
			PROT_READ | PROT_WRITE, MAP_SHARED, udma_ctx->urma_ctx.dev_fd, offset);
	if (g_sq_reserved_va == MAP_FAILED) {
		g_sq_reserved_va = NULL;
		(void)pthread_mutex_unlock(&g_sq_reserved_lock);
		UDMA_LOG_ERR_RL("failed to reserve SQ, errno:%d, strerror:%s.\n",
			     errno, strerror(errno));
		return ENOMEM;
	}
	g_sq_reserved_len = resp->sq_reserved_len;
	g_sq_reserved_refcount++;
	(void)pthread_mutex_unlock(&g_sq_reserved_lock);

	return 0;
}

static void udma_u_free_reserved_sq(void)
{
	(void)pthread_mutex_lock(&g_sq_reserved_lock);
	g_sq_reserved_refcount--;
	if (g_sq_reserved_va != NULL && g_sq_reserved_refcount == 0) {
		munmap(g_sq_reserved_va, g_sq_reserved_len);
		g_sq_reserved_va = NULL;
	}
	(void)pthread_mutex_unlock(&g_sq_reserved_lock);
}

static void udma_u_destroy_jt_table(struct udma_u_context *udma_u_ctx)
{
	pthread_rwlock_destroy(&udma_u_ctx->jfr_table_lock);
	pthread_rwlock_destroy(&udma_u_ctx->jetty_table_lock);
}

static void udma_u_init_jetty_table(struct udma_u_context *udma_u_ctx)
{
#define UDMA_JETTYS_IN_TBL_SHIFT 11
	udma_u_ctx->jettys_in_tbl_shift = UDMA_JETTYS_IN_TBL_SHIFT;
	int i;

	udma_u_ctx->jettys_in_tbl = 1 << udma_u_ctx->jettys_in_tbl_shift;
	for (i = 0; i < UDMA_JETTY_TABLE_NUM; i++) {
		udma_u_ctx->jetty_table[i].refcnt = 0;
		udma_u_ctx->jfr_table[i].refcnt = 0;
	}
	(void)pthread_rwlock_init(&udma_u_ctx->jfr_table_lock, NULL);
	(void)pthread_rwlock_init(&udma_u_ctx->jetty_table_lock, NULL);
}

static bool udma_open_dtu_provider(struct udma_u_context *udma_ctx)
{
	udma_ctx->dtu_provider_handle = dlopen(LIBDTU_FILE, RTLD_NOW);
	if (!udma_ctx->dtu_provider_handle) {
		UDMA_LOG_ERR_RL("lib dtu dlopen failed.\n");
		return false;
	}

	udma_ctx->dtu_mmap_fun_ptr = (dtu_u_mmap_func)dlsym(udma_ctx->dtu_provider_handle, "dtu_u_mmap");
	if (!udma_ctx->dtu_mmap_fun_ptr) {
		UDMA_LOG_ERR_RL("dtu mmap dlsym failed.\n");
		goto err_mmap_dlsym;
	}

	udma_ctx->dtu_munmap_fun_ptr = (dtu_u_munmap_func)dlsym(udma_ctx->dtu_provider_handle, "dtu_u_munmap");
	if (!udma_ctx->dtu_munmap_fun_ptr) {
		UDMA_LOG_ERR_RL("dtu munmap dlsym failed.\n");
		goto err_munmap_dlsym;
	}

	return true;
err_munmap_dlsym:
	udma_ctx->dtu_mmap_fun_ptr = NULL;
err_mmap_dlsym:
	dlclose(udma_ctx->dtu_provider_handle);

	return false;
}

static void udma_close_dtu_provider(struct udma_u_context *udma_ctx)
{
	udma_ctx->dtu_munmap_fun_ptr = NULL;
	udma_ctx->dtu_mmap_fun_ptr = NULL;
	dlclose(udma_ctx->dtu_provider_handle);
}

static urma_context_t *udma_u_create_context(urma_device_t *dev, uint32_t eid_index,
					     int dev_fd)
{
	struct udma_create_ctx_resp resp = {};
	urma_cmd_udrv_priv_t udrv_data = {};
	struct udma_u_context *udma_ctx;
	int ret;
	urma_context_cfg_t cfg = {
		.dev = dev,
		.ops = &g_udma_ops,
		.eid_index = eid_index,
		.dev_fd = dev_fd,
	};

	udma_ctx = (struct udma_u_context *)calloc(1, sizeof(*udma_ctx));
	if (!udma_ctx) {
		UDMA_LOG_ERR_RL("Failed to alloc memory for UDMA context.\n");
		errno = ENOMEM;
		return NULL;
	}

	ret = pthread_mutex_init(&udma_ctx->db_list_mutex, NULL);
	if (ret) {
		UDMA_LOG_ERR_RL("Failed to init doorbell list mutex.\n");
		goto err_db_list_mutex;
	}

	ret = pthread_mutex_init(&udma_ctx->hugepage_lock, NULL);
	if (ret) {
		UDMA_LOG_ERR_RL("Failed to init hugepage mutex.\n");
		goto err_hugepage_lock;
	}
	udma_ctx->hugepage_list = NULL;

	udma_u_set_udata(&udrv_data, NULL, 0, &resp, sizeof(resp));

	ret = urma_cmd_create_context(&udma_ctx->urma_ctx, &cfg, &udrv_data);
	if (ret) {
		UDMA_LOG_ERR_RL("Failed to create context.\n");
		goto err_create_ctx;
	}

	udma_u_init_context(udma_ctx, &resp);
	if (udma_ctx->dtu_enable) {
		if (udma_open_dtu_provider(udma_ctx)) {
			if (udma_ctx->dtu_mmap_fun_ptr(udma_ctx->dtu_va_base,
			    udma_ctx->dtu_va_size, &g_dtu_va, &g_dtu_va_refcount)) {
				udma_close_dtu_provider(udma_ctx);
				udma_ctx->dtu_enable = false;
				UDMA_LOG_WARN_RL("Could not mmap dtu, continuing with the normal process.\n");
			}
		} else {
			udma_ctx->dtu_enable = false;
			UDMA_LOG_WARN_RL("Could not open dtu provider.\n");
		}
	}

	ret = udma_u_alloc_db(&udma_ctx->urma_ctx, &udma_ctx->db);
	if (ret) {
		UDMA_LOG_ERR_RL("Failed to alloc JFC doorbell.\n");
		goto err_alloc_db;
	}

	if (udma_ctx->sq_reserved) {
		ret = udma_u_reserved_sq(udma_ctx, &resp);
		if (ret)
			goto err_reserved_sq;
	}

	udma_u_init_jetty_table(udma_ctx);

	return &udma_ctx->urma_ctx;

err_reserved_sq:
	udma_u_free_db(&udma_ctx->urma_ctx, &udma_ctx->db);
err_alloc_db:
	if (udma_ctx->dtu_enable) {
		udma_ctx->dtu_munmap_fun_ptr(&g_dtu_va, udma_ctx->dtu_va_size, &g_dtu_va_refcount);
		udma_close_dtu_provider(udma_ctx);
	}
	(void)urma_cmd_delete_context(&udma_ctx->urma_ctx);
err_create_ctx:
	(void)pthread_mutex_destroy(&udma_ctx->hugepage_lock);
err_hugepage_lock:
	(void)pthread_mutex_destroy(&udma_ctx->db_list_mutex);
err_db_list_mutex:
	free(udma_ctx);
	errno = ret;

	return NULL;
}

static urma_status_t udma_u_delete_context(urma_context_t *ctx)
{
	struct udma_u_context *udma_ctx = to_udma_u_ctx(ctx);
	urma_status_t ret = URMA_SUCCESS;

	udma_u_destroy_jt_table(udma_ctx);
	if (udma_ctx->sq_reserved)
		udma_u_free_reserved_sq();
	udma_u_free_db(ctx, &udma_ctx->db);
	if (udma_ctx->dtu_enable) {
		udma_ctx->dtu_munmap_fun_ptr(&g_dtu_va, udma_ctx->dtu_va_size, &g_dtu_va_refcount);
		udma_close_dtu_provider(udma_ctx);
	}
	udma_u_destroy_hugepage(udma_ctx);

	ret = (urma_status_t)urma_cmd_delete_context(&udma_ctx->urma_ctx);
	if (ret)
		UDMA_LOG_ERR_RL("UDMA destroy context failed.\n");

	(void)pthread_mutex_destroy(&udma_ctx->db_list_mutex);
	free(udma_ctx);

	return ret;
}

const urma_provider_ops_t g_udma_provider_ops = {
	.name = "udma",
	.attr = {
		.version = 1,
		.transport_type = URMA_TRANSPORT_UB,
	},
	.match_table = NULL,
	.init = udma_u_init,
	.uninit = udma_u_uninit,
	.query_device = udma_u_query_device,
	.create_context = udma_u_create_context,
	.delete_context = udma_u_delete_context,
	.register_log_func = udma_u_register_log_func,
	.unregister_log_func = udma_u_unregister_log_func,
};
