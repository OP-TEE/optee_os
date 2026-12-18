// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2024, Linaro Limited
 */

#include <kernel/boot.h>
#include <kernel/panic.h>
#include <kernel/tee_misc.h>
#include <malloc.h>
#include <mm/core_mmu.h>
#include <mm/page_alloc.h>
#include <mm/phys_mem.h>
#include <mm/tee_mm.h>
#include <string.h>
#include <types_ext.h>

static tee_mm_pool_t core_virt_nex_pool __nex_bss;
static tee_mm_pool_t core_virt_tee_pool;

static void init_virt_pool(tee_mm_pool_t *pool, uint32_t flags,
			   enum teecore_memtypes memtype)
{
	vaddr_t start = 0;
	vaddr_t end = 0;

	core_mmu_get_mem_by_type(memtype, &start, &end);
	if (!start || !end)
		panic();

	if (!tee_mm_init(pool, start, end - start, SMALL_PAGE_SHIFT, flags))
		panic();
}

void nex_page_alloc_init(void)
{
	init_virt_pool(&core_virt_nex_pool, TEE_MM_POOL_NEX_MALLOC,
		       MEM_AREA_NEX_DYN_VASPACE);
}

void page_alloc_init(void)
{
	init_virt_pool(&core_virt_tee_pool, TEE_MM_POOL_NO_FLAGS,
		       MEM_AREA_TEE_DYN_VASPACE);
}

vaddr_t virt_page_alloc(size_t count, uint32_t flags)
{
	enum teecore_memtypes memtype = 0;
	TEE_Result res = TEE_SUCCESS;
	tee_mm_pool_t *pool = NULL;
	tee_mm_entry_t *mmv = NULL;
	tee_mm_entry_t *mmp = NULL;
	size_t vcount = count;
	size_t pcount = count;
	vaddr_t va = 0;
	paddr_t pa = 0;

	if (IS_ENABLED(CFG_NS_VIRTUALIZATION) && (flags & MAF_NEX)) {
		pool = &core_virt_nex_pool;
		memtype = MEM_AREA_NEX_DYN_VASPACE;
	} else {
		pool = &core_virt_tee_pool;
		memtype = MEM_AREA_TEE_DYN_VASPACE;
	}

	if (flags & MAF_GUARD_HEAD)
		vcount++;
	if (flags & MAF_GUARD_TAIL)
		vcount++;

	/* We're allocating one extra page to use as unmapped guard */
	mmv = tee_mm_alloc_flags(pool, vcount * SMALL_PAGE_SIZE, flags);
	if (!mmv)
		return 0;
	va = tee_mm_get_smem(mmv);
	if (flags & MAF_GUARD_HEAD)
		va += SMALL_PAGE_SIZE;

	mmp = phys_mem_alloc_flags(pcount * SMALL_PAGE_SIZE, flags);
	if (!mmp)
		goto err_free_mmv;
	pa = tee_mm_get_smem(mmp);
	assert(pa);

	res = core_mmu_map_contiguous_pages(va, pa, pcount, memtype);
	if (res)
		goto err;

	if (flags & MAF_ZERO_INIT)
		memset((void *)va, 0, pcount * SMALL_PAGE_SIZE);

	return va;
err:
	tee_mm_free(mmp);
err_free_mmv:
	tee_mm_free(mmv);
	return 0;
}

struct alias_check {
	paddr_t pa;
	size_t size;
	bool cached;
};

static TEE_Result check_alias(struct tee_mmap_region *map, void *ptr)
{
	struct alias_check *ac = ptr;

	/* VA spaces have no valid PAs in the memory map */
	if (!(map->attr & TEE_MATTR_VALID_BLOCK) ||
	    map->type == MEM_AREA_TEE_DYN_VASPACE ||
	    map->type == MEM_AREA_NEX_DYN_VASPACE)
		return TEE_SUCCESS;

	if (mattr_is_cached(map->attr) != ac->cached &&
	    core_is_buffer_intersect(ac->pa, ac->size, map->pa, map->size))
		return TEE_ERROR_BAD_PARAMETERS;

	return TEE_SUCCESS;
}

/*
 * Device and normal memory aliases of the same memory aren't coherent.
 * All entries are checked, as a range can be in several of them.
 */
static bool has_mismatched_alias(enum teecore_memtypes memtype, paddr_t pa,
				 size_t sz)
{
	struct alias_check ac = {
		.pa = pa,
		.size = sz,
		.cached = mattr_is_cached(core_mmu_type_to_attr(memtype)),
	};

	return core_mmu_for_each_map(&ac, check_alias) != TEE_SUCCESS;
}

TEE_Result virt_page_map(enum teecore_memtypes memtype, paddr_t pa,
			 size_t len, uint32_t flags, void **va)
{
	paddr_t p = ROUNDDOWN2(pa, SMALL_PAGE_SIZE);
	TEE_Result res = TEE_ERROR_GENERIC;
	tee_mm_pool_t *pool = NULL;
	tee_mm_entry_t *mm = NULL;
	vaddr_t v = 0;
	size_t sz = 0;

	if (!va || !len || !core_mmu_check_end_pa(pa, len) ||
	    ADD_OVERFLOW(len, pa - p, &sz) ||
	    ROUNDUP_OVERFLOW(sz, SMALL_PAGE_SIZE, &sz))
		return TEE_ERROR_BAD_PARAMETERS;

	/* Non-secure and secure pages don't share translation tables */
	switch (memtype) {
	case MEM_AREA_IO_NSEC:
	case MEM_AREA_RAM_NSEC:
		if (flags & MAF_NEX)
			return TEE_ERROR_BAD_PARAMETERS;
		pool = &core_virt_shm_pool;
		break;
	case MEM_AREA_IO_SEC:
	case MEM_AREA_RAM_SEC:
		if (IS_ENABLED(CFG_NS_VIRTUALIZATION) && (flags & MAF_NEX))
			pool = &core_virt_nex_pool;
		else
			pool = &core_virt_tee_pool;
		break;
	default:
		return TEE_ERROR_BAD_PARAMETERS;
	}

	if (has_mismatched_alias(memtype, p, sz))
		return TEE_ERROR_BAD_PARAMETERS;

	mm = tee_mm_alloc(pool, sz);
	if (!mm)
		return TEE_ERROR_OUT_OF_MEMORY;
	v = tee_mm_get_smem(mm);

	res = core_mmu_map_contiguous_pages(v, p, sz / SMALL_PAGE_SIZE,
					    memtype);
	if (res) {
		tee_mm_free(mm);
		return res;
	}

	*va = (void *)(v + (vaddr_t)(pa - p));
	return TEE_SUCCESS;
}

TEE_Result virt_page_unmap(void *va, size_t len)
{
	tee_mm_pool_t *pools[] = {
		&core_virt_tee_pool, &core_virt_nex_pool, &core_virt_shm_pool,
	};
	vaddr_t v = ROUNDDOWN2((vaddr_t)va, SMALL_PAGE_SIZE);
	tee_mm_entry_t *mm = NULL;
	size_t sz = 0;
	size_t n = 0;

	if (!len || ADD_OVERFLOW(len, (vaddr_t)va - v, &sz) ||
	    ROUNDUP_OVERFLOW(sz, SMALL_PAGE_SIZE, &sz))
		return TEE_ERROR_BAD_PARAMETERS;

	/* tee_mm_find() can't be used on a pool that isn't set up */
	for (n = 0; n < ARRAY_SIZE(pools) && !mm; n++)
		if (!tee_mm_is_empty(pools[n]))
			mm = tee_mm_find(pools[n], v);

	if (!mm || tee_mm_get_smem(mm) != v || tee_mm_get_bytes(mm) != sz)
		return TEE_ERROR_BAD_PARAMETERS;

	core_mmu_unmap_pages(v, sz / SMALL_PAGE_SIZE);
	tee_mm_free(mm);

	return TEE_SUCCESS;
}
