/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 *
 * Dynamic XPU protection via the QTI TEE LSP in TF-A over FF-A.
 *
 * OP-TEE passes VM identifiers (AC_VM_*) and permission flags (AC_PERM_*).
 * TF-A handles all hardware-specific dispatch internally.
 *
 * xpu_tfa_protect() supports multiple source and destination VMs, mirroring
 * the downstream ACTZAssign() interface. xpu_tfa_release() reuses the same
 * path with source and destination interchanged.
 */

#ifndef __DRIVERS_QCOM_XPU_XPU_TFA_H
#define __DRIVERS_QCOM_XPU_XPU_TFA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>
#include <types_ext.h>

/*
 * UUID of the XPU service: 3c4d2e1f-5a6b-7c8d-9e0f-1a2b3c4d5e6f
 * Format: { timeLow, timeMid, timeHiAndVersion, { clockSeqAndNode[8] } }
 */
#define XPU_TFA_SERVICE_UUID \
	{ 0x3c4d2e1f, 0x5a6b, 0x7c8d, \
	  { 0x9e, 0x0f, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e, 0x6f } }

/* Commands */
#define XPU_FFA_CMD_ASSIGN	0x1   /* lock, update, or release */
#define XPU_FFA_CMD_IO_ASSIGN	0x2
#define XPU_FFA_CMD_VMIDMT_MAP	0x3

/* Permission flags */
#define AC_PERM_X		0x1
#define AC_PERM_W		0x2
#define AC_PERM_R		0x4

/* Virtual machine identifiers */
#define AC_VM_NONE		0U
#define AC_VM_TZ		1U
#define AC_VM_RPM		2U
#define AC_VM_HLOS		3U
#define AC_VM_MSS_MSA		15U
#define AC_VM_SPSS_SP		26U
#define AC_VM_WLAN_DSP		38U
#define AC_VM_MSS_NAV		43U

/*
 * Destination VM with its permission. Mirrors qti_accesscontrol_perm_t
 * on the TF-A side so the shared-page payload can be passed through
 * directly to qti_accesscontrol_mem_assign().
 */
struct xpu_tfa_vm_perm {
	uint32_t vm;    /* AC_VM_* */
	uint32_t perm;  /* AC_PERM_R | AC_PERM_W */
	uint64_t ctx;        /* reserved, set to 0 */
	uint32_t ctx_size;   /* reserved, set to 0 */
};

/*
 * Payload layout written to the shared page for XPU_FFA_CMD_ASSIGN:
 *
 *   struct xpu_assign_hdr          (8 bytes)
 *   uint32_t  src_vms[src_count]
 *   struct xpu_tfa_vm_perm  dst_vms[dst_count]
 *
 * Registers x7 and x8 carry the memory region (addr, size).
 */
struct xpu_assign_hdr {
	uint32_t src_count;
	uint32_t dst_count;
};

/*
 * xpu_tfa_protect() - protect a DDR region
 *
 * Covers initial lock and permission update. TF-A uses
 * qti_accesscontrol_mem_assign() which handles both cases transparently.
 *
 * @src_vms:    VMs relinquishing access (e.g. {AC_VM_HLOS})
 * @src_count:  number of source VMs
 * @dst_vms:    VMs gaining access with their permissions
 * @dst_count:  number of destination VMs
 */
TEE_Result xpu_tfa_protect(paddr_t start, size_t size,
			   const uint32_t *src_vms, size_t src_count,
			   const struct xpu_tfa_vm_perm *dst_vms,
			   size_t dst_count);

#endif /* __DRIVERS_QCOM_XPU_XPU_TFA_H */
