/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __SMEM_PLAT_H
#define __SMEM_PLAT_H

#include <drivers/qcom/smem.h>
#include <platform_config.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_defines.h>
#include <trace.h>

/*
 * struct qcom_smem_plat_info - platform-supplied SMEM target parameters.
 * @local_host: SMEM host ID of the processor running this driver instance.
 *              Must be constructed with qcom_smem_host_id().
 * @max_items:  Maximum item index the driver will accept (exclusive upper
 *              bound for the @item argument to qcom_smem_lookup()).
 * @smem_size:  Total size of the SMEM region in bytes.
 */
struct qcom_smem_plat_info {
	uint16_t local_host;
	uint16_t max_items;
	size_t smem_size;
};

/*
 * Platform operation interface
 *
 * Implemented once per platform in qcom_smem_plat_xxx.c.
 * The common core calls these; it does not know PA/VA/MMU details.
 */

/*
 * qcom_smem_plat_init() - Platform entry point for SMEM initialization.
 * @plat_info: caller-allocated struct to fill with platform parameters.
 *
 * Fills @plat_info with the SMEM target parameters (size, max_items, local
 * host). The SMEM size comes from SMEM_SIZE in the platform's
 * target_config.h.
 *
 * Return: TEE_SUCCESS on success, TEE_ERROR_BAD_PARAMETERS if @plat_info is
 * NULL or the local host ID cannot be constructed.
 */
TEE_Result qcom_smem_plat_init(struct qcom_smem_plat_info *plat_info);

/*
 * qcom_smem_plat_map() - Map a region of SMEM into the virtual address space.
 * @offset: byte offset from the SMEM physical base (not PA, not VA).
 * @size:   number of bytes to map.
 *
 * Maps SMEM_BASE + @offset with core_mmu_add_mapping() as cacheable,
 * read-write, non-secure memory (MEM_AREA_RAM_NSEC).
 *
 * Return: TEE_SUCCESS on success, TEE_ERROR_BAD_PARAMETERS if the region
 * does not fit within SMEM, TEE_ERROR_OUT_OF_MEMORY if it cannot be mapped.
 */
TEE_Result qcom_smem_plat_map(uint32_t offset, size_t size);

/*
 * qcom_smem_plat_get_addr() - Translate an SMEM offset to a virtual address.
 * @offset: byte offset from the SMEM physical base.
 *
 * Returns the virtual address of a region previously mapped with
 * qcom_smem_plat_map() at exactly @offset.
 *
 * Return: virtual address on success, NULL if no region is mapped at @offset.
 */
void *qcom_smem_plat_get_addr(uint32_t offset);

/*
 * qcom_smem_plat_unmap_all() - Remove all mappings created by
 * qcom_smem_plat_map() and release the associated bookkeeping.
 *
 * Used to roll back a failed initialization.
 */
void qcom_smem_plat_unmap_all(void);

#endif /* __SMEM_PLAT_H */
