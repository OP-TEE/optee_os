// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2024-2025, Linaro Limited
 */

#include <asan.h>
#include <assert.h>
#include <kernel/boot.h>
#include <mm/core_memprot.h>
#include <mm/core_mmu.h>
#include <mm/phys_mem.h>
#include <mm/tee_mm.h>
#include <stdalign.h>
#include <string.h>
#include <util.h>

#ifdef CFG_WITH_PAGER
#include <mm/tee_pager.h>
#endif

static inline void pager_add_pages(vaddr_t vaddr __maybe_unused,
				   size_t npages __maybe_unused)
{
#ifdef CFG_WITH_PAGER
	tee_pager_add_pages(vaddr, npages, true);
#endif
}

/*
 * struct boot_mem_reloc - Pointers relocated in memory during boot
 * @ptrs: Array of relocation
 * @count: Number of cells used in @ptrs
 * @next: Next relocation array when @ptrs is fully used
 */
struct boot_mem_reloc {
	void **ptrs[64];
	size_t count;
	struct boot_mem_reloc *next;
};

/*
 * struct boot_mem_padding - unused memory between allocations
 * @start: Start of padding
 * @len: Length of padding
 * @next: Next padding
 */
struct boot_mem_padding {
	vaddr_t start;
	size_t len;
	struct boot_mem_padding *next;
};

/*
 * Boot memory layout - one contiguous region carved from both ends.
 * Permanent allocations grow up from orig_mem_start (advancing mem_start);
 * temporary allocations grow down from orig_mem_end (retreating mem_end),
 * and the free space is always the gap in between:
 *
 *   permanent -->                              <-- temporary
 *   boot_mem_alloc()                      boot_mem_alloc_tmp()
 *
 *   orig_mem_start     mem_start       mem_end       orig_mem_end
 *        |                 |              |               |
 *        v                 v              v               v
 *        +-----------------+--------------+---------------+
 *        |///// perm //////|     free     |\\\\\ temp \\\\|
 *        +-----------------+--------------+---------------+
 *        |---- grows up --->              <--- grows down |
 *
 * Memory is released at SMALL_PAGE_SIZE granularity:
 *   boot_mem_release_unused()    - frees the middle "free" gap, then
 *                                  pins mem_start to mem_end
 *   boot_mem_release_tmp_alloc() - frees the top "temp" region
 */

/*
 * struct boot_mem_desc - Stack like boot memory allocation pool
 * @orig_mem_start: Boot memory stack base address
 * @orig_mem_end: Boot memory start end address
 * @mem_start: Boot memory free space start address
 * @mem_end: Boot memory free space end address
 * @final_mem_start: Final @mem_start before end of boot_mem_release_unused()
 * @reloc: Boot memory pointers requiring relocation
 * @padding: Linked list of unused memory between allocated blocks
 */
struct boot_mem_desc {
	vaddr_t orig_mem_start;
	vaddr_t orig_mem_end;
	vaddr_t mem_start;
	vaddr_t mem_end;
	vaddr_t final_mem_start;
	struct boot_mem_reloc *reloc;
	struct boot_mem_padding *padding;
};

static struct boot_mem_desc *boot_mem_desc;

static void *mem_alloc_tmp(struct boot_mem_desc *desc, size_t len, size_t align)
{
	vaddr_t va = 0;

	if (IS_ENABLED(CFG_CORE_SANITIZE_KADDRESS))
		align = MAX(align, ASAN_BLOCK_SIZE);

	assert(desc && desc->mem_start && desc->mem_end);
	assert(IS_POWER_OF_TWO(align));
	if (SUB_OVERFLOW(desc->mem_end, len, &va))
		panic();
	va = ROUNDDOWN2(va, align);
	if (va < desc->mem_start)
		panic();
	desc->mem_end = va;

	asan_tag_access((void *)va, (void *)(va + len));

	return (void *)va;
}

static void add_padding(struct boot_mem_desc *desc, vaddr_t va)
{
	struct boot_mem_padding *pad = NULL;
	vaddr_t start = desc->mem_start;
	vaddr_t rounded = 0;

	if (IS_ENABLED(CFG_CORE_SANITIZE_KADDRESS))
		start = ROUNDUP(start, ASAN_BLOCK_SIZE);

	rounded = ROUNDUP(start, alignof(*pad));
	if (rounded < va && va - rounded > sizeof(*pad)) {
		pad = (struct boot_mem_padding *)rounded;
		pad->start = start;
		pad->len = va - start;
		DMSG("%#"PRIxVA" len %#zx", pad->start, pad->len);
		pad->next = desc->padding;
		desc->padding = pad;
	}
}

static void *mem_alloc(struct boot_mem_desc *desc, size_t len, size_t align)
{
	vaddr_t va = 0;
	vaddr_t ve = 0;

	if (IS_ENABLED(CFG_CORE_SANITIZE_KADDRESS))
		align = MAX(align, ASAN_BLOCK_SIZE);

	assert(desc && desc->mem_start && desc->mem_end);
	assert(IS_POWER_OF_TWO(align));
	va = ROUNDUP2(desc->mem_start, align);
	if (ADD_OVERFLOW(va, len, &ve))
		panic();
	if (ve > desc->mem_end)
		panic();
	add_padding(desc, va);
	desc->mem_start = ve;

	asan_tag_access((void *)va, (void *)(va + len));

	return (void *)va;
}

void boot_mem_init(vaddr_t start, vaddr_t end, vaddr_t orig_end)
{
	struct boot_mem_desc desc = {
		.orig_mem_start = start,
		.orig_mem_end = orig_end,
		.mem_start = start,
		.mem_end = end,
	};

	boot_mem_desc = mem_alloc_tmp(&desc, sizeof(desc), alignof(desc));
	*boot_mem_desc = desc;
	boot_mem_desc->reloc = mem_alloc_tmp(boot_mem_desc,
					     sizeof(*boot_mem_desc->reloc),
					     alignof(*boot_mem_desc->reloc));
	memset(boot_mem_desc->reloc, 0, sizeof(*boot_mem_desc->reloc));
}

static bool tag_padding_no_access(vaddr_t va __unused, size_t len __unused,
				  void *ptr __unused)
{
	/*
	 * No need to do anything since boot_mem_foreach_padding() calls
	 * asan_tag_access() before this function is called and calls
	 * asan_tag_no_access() after this function has returned false.
	 */
	return false;
}

void boot_mem_init_asan(void)
{
	asan_tag_access((void *)ROUNDDOWN(boot_mem_desc->orig_mem_start,
					  ASAN_BLOCK_SIZE),
			(void *)boot_mem_desc->mem_start);
	asan_tag_access((void *)ROUNDDOWN(boot_mem_desc->mem_end,
					  ASAN_BLOCK_SIZE),
			(void *)boot_mem_desc->orig_mem_end);
	boot_mem_foreach_padding(tag_padding_no_access, NULL);
}

void boot_mem_add_reloc(void *ptr)
{
	struct boot_mem_reloc *reloc = NULL;

	assert(boot_mem_desc && boot_mem_desc->reloc);
	reloc = boot_mem_desc->reloc;

	/* If the reloc struct is full, allocate a new and link it first */
	if (reloc->count == ARRAY_SIZE(reloc->ptrs)) {
		reloc = boot_mem_alloc_tmp(sizeof(*reloc), alignof(*reloc));
		reloc->next = boot_mem_desc->reloc;
		boot_mem_desc->reloc = reloc;
	}

	reloc->ptrs[reloc->count] = ptr;
	reloc->count++;
}

static void *add_offs(void *p, size_t offs)
{
	assert(p);
	return (uint8_t *)p + offs;
}

static void *add_offs_or_null(void *p, size_t offs)
{
	if (!p)
		return NULL;
	return (uint8_t *)p + offs;
}

void boot_mem_relocate(size_t offs)
{
	struct boot_mem_reloc *reloc = NULL;
	struct boot_mem_padding *pad = NULL;
	size_t n = 0;

	boot_mem_desc = add_offs(boot_mem_desc, offs);

	boot_mem_desc->orig_mem_start += offs;
	boot_mem_desc->orig_mem_end += offs;
	boot_mem_desc->mem_start += offs;
	boot_mem_desc->mem_end += offs;
	boot_mem_desc->reloc = add_offs(boot_mem_desc->reloc, offs);

	for (reloc = boot_mem_desc->reloc;; reloc = reloc->next) {
		for (n = 0; n < reloc->count; n++) {
			reloc->ptrs[n] = add_offs(reloc->ptrs[n], offs);
			*reloc->ptrs[n] = add_offs_or_null(*reloc->ptrs[n],
							   offs);
		}
		if (!reloc->next)
			break;
		reloc->next = add_offs(reloc->next, offs);
	}

	if (boot_mem_desc->padding) {
		boot_mem_desc->padding = add_offs(boot_mem_desc->padding, offs);
		pad = boot_mem_desc->padding;
		while (true) {
			pad->start += offs;
			if (!pad->next)
				break;
			pad->next = add_offs(pad->next, offs);
			pad = pad->next;
		}
	}
}

void *boot_mem_alloc(size_t len, size_t align)
{
	return mem_alloc(boot_mem_desc, len, align);
}

void *boot_mem_alloc_tmp(size_t len, size_t align)
{
	return mem_alloc_tmp(boot_mem_desc, len, align);
}

/*
 * Calls the supplied @func() for each padding and removes the paddings
 * where @func() returns true.
 */
void boot_mem_foreach_padding(bool (*func)(vaddr_t va, size_t len, void *ptr),
			      void *ptr)
{
	struct boot_mem_padding **prev = NULL;
	struct boot_mem_padding *next = NULL;
	struct boot_mem_padding *pad = NULL;

	assert(boot_mem_desc);

	prev = &boot_mem_desc->padding;
	for (pad = boot_mem_desc->padding; pad; pad = next) {
		vaddr_t start = 0;
		size_t len = 0;

		asan_tag_access(pad, (uint8_t *)pad + sizeof(*pad));
		start = pad->start;
		len = pad->len;
		asan_tag_access((void *)start, (void *)(start + len));
		next = pad->next;
		if (func(start, len, ptr)) {
			DMSG("consumed %p %#"PRIxVA" len %#zx",
			     pad, start, len);
			*prev = next;
		} else {
			DMSG("keeping %p %#"PRIxVA" len %#zx",
			     pad, start, len);
			prev = &pad->next;
			asan_tag_no_access((void *)start,
					   (void *)(start + len));
		}
	}
}

/*
 * Permanently close the boot allocator: record the final top of the
 * permanent allocations (boot_mem_release_tmp_alloc() still needs it after
 * mem_start is overwritten here) and then empty the free window so that any
 * later boot_mem_alloc*() call aborts.
 */
static void boot_mem_stop_alloc(struct boot_mem_desc *desc)
{
	desc->final_mem_start = desc->mem_start;
	desc->mem_start = desc->mem_end;
}

/*
 * Hand a page-aligned VA range [va, end) back to whoever owns physical memory
 * at runtime. The backing physical pages have already been put in their final
 * home by the caller (added to the pager's pool, or kept reserved in the nexus
 * physical memory pool); this only disposes of the now-unused core VA mapping:
 *   - pager build: the pages are made pageable (pager_add_pages());
 *   - otherwise:   the core mapping is torn down (core_mmu_unmap_pages()).
 * An empty range (end <= va) is nothing to hand over.
 */
static void boot_mem_hand_over(vaddr_t va, vaddr_t end)
{
	size_t n = 0;

	if (end <= va)
		return;

	n = end - va;
	DMSG("Releasing %zu bytes from va %#"PRIxVA, n, va);
	if (IS_ENABLED(CFG_WITH_PAGER))
		pager_add_pages(va, n / SMALL_PAGE_SIZE);
	else
		core_mmu_unmap_pages(va, n / SMALL_PAGE_SIZE);
}

/*
 * Hand the still-unused free window [mem_start, mem_end) over to whoever owns
 * physical memory at runtime, then close the boot allocator. This is a
 * hand-off, not just a free. In a non-pager build the single boot reservation
 * held in the nexus physical memory pool is first split so that only the
 * permanent and temporary sub-ranges stay reserved and the free middle is
 * returned to the pool; boot_mem_hand_over() then disposes of the middle's VA
 * mapping. The temporary sub-range is released later by
 * boot_mem_release_tmp_alloc().
 */
vaddr_t boot_mem_release_unused(void)
{
	tee_mm_entry_t *mm = NULL;
	paddr_t pa = 0;
	vaddr_t va = 0;
	size_t n = 0;
	vaddr_t tmp_va = 0;
	paddr_t tmp_pa = 0;
	size_t tmp_n = 0;

	assert(boot_mem_desc);

	n = boot_mem_desc->mem_start - boot_mem_desc->orig_mem_start;
	DMSG("Allocated %zu bytes at va %#"PRIxVA" pa %#"PRIxPA,
	     n, boot_mem_desc->orig_mem_start,
	     vaddr_to_phys(boot_mem_desc->orig_mem_start));

	DMSG("Tempalloc %zu bytes at va %#"PRIxVA,
	     (size_t)(boot_mem_desc->orig_mem_end - boot_mem_desc->mem_end),
	     boot_mem_desc->mem_end);

	va = ROUNDUP(boot_mem_desc->mem_start, SMALL_PAGE_SIZE);
	tmp_va = ROUNDDOWN(boot_mem_desc->mem_end, SMALL_PAGE_SIZE);

	if (!IS_ENABLED(CFG_WITH_PAGER)) {
		/*
		 * Split the single boot reservation in the nexus pool into
		 * the permanent and temporary sub-ranges, returning the free
		 * middle [va, tmp_va) to the pool.
		 */
		pa = vaddr_to_phys(ROUNDUP(boot_mem_desc->orig_mem_start,
					   SMALL_PAGE_SIZE));
		mm = nex_phys_mem_mm_find(pa);
		if (!mm)
			panic();

		tmp_n = boot_mem_desc->orig_mem_end - tmp_va;
		tmp_pa = vaddr_to_phys(tmp_va);

		pa = tee_mm_get_smem(mm);
		n = vaddr_to_phys(boot_mem_desc->mem_start) - pa;
		tee_mm_free(mm);
		DMSG("Carving out %#"PRIxPA"..%#"PRIxPA, pa, pa + n - 1);
		mm = nex_phys_mem_alloc2(pa, n);
		if (!mm)
			panic();
		mm = nex_phys_mem_alloc2(tmp_pa, tmp_n);
		if (!mm)
			panic();
	}

	/* Hand the free middle [va, tmp_va) over and close the allocator. */
	boot_mem_hand_over(va, tmp_va);
	boot_mem_stop_alloc(boot_mem_desc);
	return va;
}

/*
 * Hand the temporary allocations over and retire the boot allocator for good.
 * Like boot_mem_release_unused() this is a hand-off, not just a free: the
 * temporary sub-range [va, end_va) is handed over by boot_mem_hand_over(). va
 * is clamped to ROUNDUP(final_mem_start) so the page shared with the last
 * permanent allocation is never released. In a non-pager build end_va comes
 * from the temporary reservation looked up in the nexus physical memory pool.
 */
void boot_mem_release_tmp_alloc(void)
{
	tee_mm_entry_t *mm = NULL;
	vaddr_t end_va = 0;
	vaddr_t va = 0;
	paddr_t pa = 0;

	assert(boot_mem_desc &&
	       boot_mem_desc->mem_start == boot_mem_desc->mem_end);

	va = MAX(ROUNDDOWN(boot_mem_desc->mem_end, SMALL_PAGE_SIZE),
		 ROUNDUP(boot_mem_desc->final_mem_start, SMALL_PAGE_SIZE));

	if (IS_ENABLED(CFG_WITH_PAGER)) {
		end_va = ROUNDDOWN(boot_mem_desc->orig_mem_end,
				   SMALL_PAGE_SIZE);
	} else {
		/*
		 * The temporary sub-range is a reservation in the nexus pool.
		 */
		pa = vaddr_to_phys(va);
		mm = nex_phys_mem_mm_find(pa);
		if (!mm)
			panic();
		assert(pa == tee_mm_get_smem(mm));
		end_va = va + tee_mm_get_bytes(mm);
	}

	boot_mem_hand_over(va, end_va);

	/* Boot memory allocation is now done. */
	boot_mem_desc = NULL;
}
