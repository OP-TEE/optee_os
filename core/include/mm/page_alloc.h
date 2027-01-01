/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2024, Linaro Limited
 */

#ifndef __MM_PAGE_ALLOC_H
#define __MM_PAGE_ALLOC_H

#include <malloc_flags.h>
#include <mm/core_mmu.h>
#include <tee_api_types.h>
#include <types_ext.h>
#include <util.h>

void nex_page_alloc_init(void);
void page_alloc_init(void);

vaddr_t virt_page_alloc(size_t count, uint32_t flags);

/*
 * virt_page_map() - Map physical memory at a virtual address of its own
 * @memtype:	MEM_AREA_IO_SEC, MEM_AREA_IO_NSEC, MEM_AREA_RAM_SEC or
 *		MEM_AREA_RAM_NSEC
 * @pa:		Physical address
 * @len:	Length in bytes
 * @flags:	MAF_NEX to map a secure type for the nexus, as with
 *		virt_page_alloc(), else MAF_NULL
 * @va:		[out] Virtual address of @pa
 *
 * The mapping must only be removed with virt_page_unmap(). Physical memory
 * must not be aliased with incompatible memory attributes.
 *
 * @returns:	TEE_SUCCESS, TEE_ERROR_BAD_PARAMETERS, or
 *		TEE_ERROR_OUT_OF_MEMORY if no virtual address range is free
 */
TEE_Result virt_page_map(enum teecore_memtypes memtype, paddr_t pa,
			 size_t len, uint32_t flags, void **va);

/*
 * virt_page_unmap() - Remove a mapping made by virt_page_map()
 * @va:		Virtual address returned by virt_page_map()
 * @len:	Length passed to virt_page_map()
 *
 * Only the caller that made the mapping may remove it, and only once, as
 * its virtual addresses can be reused as soon as it's removed.
 *
 * @returns:	TEE_SUCCESS, or TEE_ERROR_BAD_PARAMETERS if @va and @len don't
 *		match a mapping
 */
TEE_Result virt_page_unmap(void *va, size_t len);

#endif /*__MM_PAGE_ALLOC_H*/
