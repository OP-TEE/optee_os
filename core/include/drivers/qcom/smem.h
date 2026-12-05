/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

/*
 * Qualcomm Shared Memory (SMEM) Framework Overview
 *
 * SMEM is a fixed-size, physically contiguous shared memory region used as
 * the primary inter-processor communication (IPC) substrate on Qualcomm SoCs.
 * It is initialized at boot time by the boot firmware and remains accessible
 * to all participating processors for the lifetime of the system.  Each
 * processor (host) that participates in SMEM has a unique host identifier
 * and may read from or write to the portions of SMEM that it is permitted
 * to access.
 *
 * Partition Model
 * SMEM data is organised into partitions of two kinds:
 *
 *   Common partition:  accessible to all hosts; holds globally shared items.
 *   Edge-pair partition:  shared between exactly two hosts; holds items
 *                         private to that host pair.
 *
 * Within each partition, items are stored in two heap regions that grow
 * toward each other: an uncached/upward region and a cached/downward region.
 * "Uncached" and "cached" are the SMEM names of these regions; they do not
 * describe how OP-TEE maps SMEM. OP-TEE maps SMEM as cacheable normal
 * memory (MEM_AREA_RAM_NSEC), since device memory does not allow the
 * unaligned accesses used to parse SMEM structures.
 *
 * NOTE: This driver supports lookup of uncached/upward items only.
 * Cached/downward item allocation and lookup are not implemented; items
 * that exist only in the cached region are not visible to this driver.
 *
 * Item Model
 * An SMEM item is a data blob identified by a 16-bit item ID.
 *
 * Host Identifier Model
 * Each processor is assigned a 16-bit host identifier that encodes
 * the processor type, instance, protection domain, and chiplet.
 * Two special values are reserved: QCOM_SMEM_HOST_COMMON (common partition
 * access) and QCOM_SMEM_HOST_INVALID (unset/error sentinel).  The host
 * identifier encoding is internal to the driver.
 */

#ifndef __DRIVERS_QCOM_SMEM_H
#define __DRIVERS_QCOM_SMEM_H

#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>

/*
 * QCOM_SMEM_HOST_COMMON - pseudo-host for the common SMEM partition.
 *
 * Items in the common partition are accessible to all hosts.
 */
#define QCOM_SMEM_HOST_COMMON ((uint16_t)0xfffe)

/*
 * QCOM_SMEM_HOST_INVALID - sentinel value for an invalid or unset host.
 *
 */
#define QCOM_SMEM_HOST_INVALID ((uint16_t)0xffff)

/*
 * qcom_smem_lookup() - Look up an existing SMEM item.
 * @remote_host: [in]  remote host for a host-pair partition, or
 *                     QCOM_SMEM_HOST_COMMON for the common partition
 * @item:        [in]  SMEM item ID
 * @item_ptr:    [out] pointer to item payload (must not be NULL)
 * @item_size:   [out] size of item payload in bytes (may be NULL)
 *
 * Searches the SMEM partition selected by @remote_host for an item with the
 * given item ID.
 *
 * Return:
 *   TEE_SUCCESS               success; *item_ptr points to item payload
 *   TEE_ERROR_BAD_PARAMETERS  invalid argument (@item_ptr is NULL,
 *                             @remote_host is QCOM_SMEM_HOST_INVALID, or
 *                             @item >= max_items)
 *   TEE_ERROR_BAD_STATE       SMEM initialization failed
 *   TEE_ERROR_ITEM_NOT_FOUND  item or partition not found
 *   TEE_ERROR_ACCESS_DENIED   partition not mapped or access denied
 *   TEE_ERROR_BAD_FORMAT      corrupted shared-memory metadata
 */
TEE_Result qcom_smem_lookup(uint16_t remote_host, uint16_t item,
			    void **item_ptr, size_t *item_size);

#endif /* __DRIVERS_QCOM_SMEM_H */
