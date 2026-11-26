/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2025, Linaro Limited
 * Copyright (c) 2026, Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef _PAS_DATA_H_
#define _PAS_DATA_H_

#include <drivers/clk_qcom.h>
#include <drivers/qcom/xpu/xpu_tfa.h>
#include <mm/core_memprot.h>
#include <stdbool.h>
#include <stdint.h>

/* Which VM currently owns a subsystem's firmware region. */
enum pas_mem_owner {
	PAS_MEM_HLOS = 0,	/* Linux, the state before verification */
	PAS_MEM_APPS_SEC,	/* APPS secure, while the image is verified */
	PAS_MEM_SUBSYS,		/* the subsystem's own VMs, while it runs */
};

struct qcom_pas_data {
	uint32_t pas_id;
	/* 0-terminated list of PAS_IDs this must load after, or NULL. */
	const uint32_t *depends_on;
	struct io_pa_va base;
	size_t size;
	paddr_t fw_base;
	size_t fw_size;
	/* Set once fw_start() succeeds; cleared once fw_shutdown() succeeds. */
	bool loaded;
	bool relocatable;
	enum qcom_clk_group clk_group;
	/* Memtype for the controller window: NSEC, or SEC if XPU-gated. */
	enum teecore_memtypes map_type;
	/* Private data of the subsystem, interpreted by its ops, or NULL. */
	void *subsystem_data;
	/*
	 * VMs (and their permissions) that own the firmware region while the
	 * subsystem runs, or NULL if the region is not XPU-protected.
	 */
	const struct xpu_tfa_vm_perm *xpu_vms;
	size_t xpu_vm_count;
	/* Current owner of [fw_base, fw_base + fw_size) */
	enum pas_mem_owner mem_owner;
};

#endif /* _PAS_DATA_H_ */
