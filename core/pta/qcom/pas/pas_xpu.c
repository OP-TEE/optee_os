// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <drivers/qcom/xpu/xpu_tfa.h>
#include <mm/core_memprot.h>
#include <mm/core_mmu.h>
#include <trace.h>
#include <util.h>

#include "pas_xpu.h"

/* Matches the number of VMs the xpu_tfa driver accepts in one request */
#define PAS_XPU_MAX_VMS		8U

static TEE_Result pas_xpu_transfer(struct qcom_pas_data *data,
				   enum pas_mem_owner new_owner)
{
	const struct xpu_tfa_vm_perm hlos_dst = {
		.vm = AC_VM_HLOS, .perm = AC_PERM_R | AC_PERM_W,
	};
	const struct xpu_tfa_vm_perm apps_sec_dst = {
		.vm = AC_VM_TZ, .perm = AC_PERM_R | AC_PERM_W,
	};
	const struct xpu_tfa_vm_perm *dst = NULL;
	uint32_t subsys_ids[PAS_XPU_MAX_VMS] = { };
	const uint32_t hlos_src = AC_VM_HLOS;
	const uint32_t apps_sec_src = AC_VM_TZ;
	const uint32_t *src = NULL;
	size_t src_count = 0;
	size_t dst_count = 0;
	TEE_Result res = TEE_ERROR_GENERIC;
	size_t i = 0;

	if (!data->xpu_vms || data->mem_owner == new_owner)
		return TEE_SUCCESS;

	if (!data->xpu_vm_count || data->xpu_vm_count > PAS_XPU_MAX_VMS)
		return TEE_ERROR_BAD_PARAMETERS;

	if (!data->fw_base || !data->fw_size ||
	    !IS_ALIGNED(data->fw_base, SMALL_PAGE_SIZE) ||
	    !IS_ALIGNED(data->fw_size, SMALL_PAGE_SIZE)) {
		EMSG("PAS %#"PRIx32": region %#"PRIxPA"/%#zx not page aligned",
		     data->pas_id, data->fw_base, data->fw_size);
		return TEE_ERROR_BAD_PARAMETERS;
	}

	/* The region comes from Linux: never reassign secure memory. */
	if (!core_pbuf_is(CORE_MEM_NON_SEC, data->fw_base, data->fw_size)) {
		EMSG("PAS %#"PRIx32": region %#"PRIxPA"/%#zx not non-secure",
		     data->pas_id, data->fw_base, data->fw_size);
		return TEE_ERROR_SECURITY;
	}

	for (i = 0; i < data->xpu_vm_count; i++)
		subsys_ids[i] = data->xpu_vms[i].vm;

	switch (data->mem_owner) {
	case PAS_MEM_HLOS:
		src = &hlos_src;
		src_count = 1;
		break;
	case PAS_MEM_APPS_SEC:
		src = &apps_sec_src;
		src_count = 1;
		break;
	case PAS_MEM_SUBSYS:
		src = subsys_ids;
		src_count = data->xpu_vm_count;
		break;
	default:
		return TEE_ERROR_BAD_STATE;
	}

	switch (new_owner) {
	case PAS_MEM_HLOS:
		dst = &hlos_dst;
		dst_count = 1;
		break;
	case PAS_MEM_APPS_SEC:
		dst = &apps_sec_dst;
		dst_count = 1;
		break;
	case PAS_MEM_SUBSYS:
		dst = data->xpu_vms;
		dst_count = data->xpu_vm_count;
		break;
	default:
		return TEE_ERROR_BAD_PARAMETERS;
	}

	res = xpu_tfa_protect(data->fw_base, data->fw_size, src, src_count,
			      dst, dst_count);
	if (res) {
		EMSG("PAS %#"PRIx32": XPU assign %d -> %d failed: %#"PRIx32,
		     data->pas_id, data->mem_owner, new_owner, res);
		return res;
	}

	DMSG("PAS %#"PRIx32": XPU owner %d -> %d", data->pas_id,
	     data->mem_owner, new_owner);
	data->mem_owner = new_owner;

	return TEE_SUCCESS;
}

TEE_Result pas_xpu_lock_for_verify(struct qcom_pas_data *data)
{
	if (data->xpu_vms && data->mem_owner == PAS_MEM_SUBSYS)
		return TEE_ERROR_BAD_STATE;

	return pas_xpu_transfer(data, PAS_MEM_APPS_SEC);
}

TEE_Result pas_xpu_assign_to_subsys(struct qcom_pas_data *data)
{
	/* The region was already used by a run that was not shut down. */
	if (data->xpu_vms && data->mem_owner == PAS_MEM_SUBSYS)
		return TEE_ERROR_BAD_STATE;

	return pas_xpu_transfer(data, PAS_MEM_SUBSYS);
}

TEE_Result pas_xpu_release_to_hlos(struct qcom_pas_data *data)
{
	return pas_xpu_transfer(data, PAS_MEM_HLOS);
}
