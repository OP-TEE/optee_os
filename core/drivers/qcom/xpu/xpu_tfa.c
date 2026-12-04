// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 *
 * Dynamic XPU protection via the QTI TEE LSP in TF-A over FF-A.
 *
 * OP-TEE serializes VM lists into the shared page; TF-A deserializes them
 * and calls qti_accesscontrol_mem_assign() which handles all hardware.
 *
 * To release a protected region, call xpu_tfa_protect() with the src and
 * dst arrays swapped — the same pattern as the downstream ACTZAssign().
 *
 * Build with CFG_QCOM_XPU_TFA_TEST=y to enable the boot-time self-test.
 */

#include <drivers/qcom/el3_lsp_comm/el3_lsp_comm.h>
#include <drivers/qcom/xpu/xpu_tfa.h>
#include <initcall.h>
#include <string.h>
#include <tee/uuid.h>
#include <tee_api_types.h>
#include <trace.h>
#include <util.h>

static const TEE_UUID xpu_svc_uuid = XPU_TFA_SERVICE_UUID;

/* Maximum VM counts accepted to bound stack/buffer usage */
#define XPU_TFA_MAX_SRC_VMS	8U
#define XPU_TFA_MAX_DST_VMS	8U

/*
 * Maximum shared-page payload for ASSIGN:
 * header + max_src * 4 + max_dst * sizeof(xpu_tfa_vm_perm)
 */
#define XPU_ASSIGN_MAX_PAYLOAD	\
	(sizeof(struct xpu_assign_hdr) + \
	 XPU_TFA_MAX_SRC_VMS * sizeof(uint32_t) + \
	 XPU_TFA_MAX_DST_VMS * sizeof(struct xpu_tfa_vm_perm))

/*
 * Serialize the src/dst VM lists into a stack buffer and send via el3_lsp_comm.
 * Registers: regs[0]=cmd, regs[1]=addr, regs[2]=size.
 * The VM payload goes in the shared page (in_buf).
 */
static TEE_Result send_assign(paddr_t start, size_t size,
			      const uint32_t *src_vms, size_t src_count,
			      const struct xpu_tfa_vm_perm *dst_vms,
			      size_t dst_count)
{
	uint8_t buf[XPU_ASSIGN_MAX_PAYLOAD] = { };
	uint64_t regs[EL3_LSP_COMM_NUM_REGS] = { };
	struct xpu_assign_hdr *hdr = (struct xpu_assign_hdr *)buf;
	uint32_t *src_out = NULL;
	struct xpu_tfa_vm_perm *dst_out = NULL;
	size_t payload = 0;
	TEE_Result res = TEE_SUCCESS;

	if (!src_vms || !dst_vms)
		return TEE_ERROR_BAD_PARAMETERS;
	if (src_count > XPU_TFA_MAX_SRC_VMS || dst_count > XPU_TFA_MAX_DST_VMS)
		return TEE_ERROR_EXCESS_DATA;

	hdr->src_count = (uint32_t)src_count;
	hdr->dst_count = (uint32_t)dst_count;

	src_out = (uint32_t *)(hdr + 1);
	memcpy(src_out, src_vms, src_count * sizeof(uint32_t));

	dst_out = (struct xpu_tfa_vm_perm *)(src_out + src_count);
	memcpy(dst_out, dst_vms, dst_count * sizeof(*dst_vms));

	payload = sizeof(*hdr) +
		  src_count * sizeof(uint32_t) +
		  dst_count * sizeof(struct xpu_tfa_vm_perm);

	regs[0] = XPU_FFA_CMD_ASSIGN;
	regs[1] = (uint64_t)start;
	regs[2] = (uint64_t)size;

	res = el3_lsp_comm_send_direct_req(&xpu_svc_uuid, regs,
					   buf, payload, NULL, NULL);
	if (res)
		return res;

	return regs[0] ? TEE_ERROR_GENERIC : TEE_SUCCESS;
}

TEE_Result xpu_tfa_protect(paddr_t start, size_t size,
			   const uint32_t *src_vms, size_t src_count,
			   const struct xpu_tfa_vm_perm *dst_vms,
			   size_t dst_count)
{
	return send_assign(start, size, src_vms, src_count, dst_vms, dst_count);
}

