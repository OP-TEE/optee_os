// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <arm.h>
#include <kernel/ffa_memory.h>
#include <mm/core_mmu.h>
#include <mm/fobj.h>
#include <trace.h>

#include "ffa_test.h"

/*
 * Test FF-A memory sharing between two OP-TEE partitions.
 *
 * Partition A allocates two secure pages, fills them with a known pattern
 * and shares them with partition B. It then sends the memory handle to B
 * in an FF-A direct request.
 *
 * Partition B retrieves the shared memory, verifies the pattern, inverts
 * each byte and relinquishes the memory before replying to A.
 *
 * Partition A verifies the modified contents, reclaims the memory and
 * releases the allocation.
 */

#define TEST_PAGES	2
#define TEST_SIZE	(TEST_PAGES * SMALL_PAGE_SIZE)

/* Keep the backing object until the SPMC confirms reclaim. */
static struct mobj *shared;
/* Partition A serializes all requests to the borrower. */
static struct mobj *borrowed;

enum page_op {
	FILL_PAGES,
	INVERT_PAGES,
	CHECK_PAGES,
};

static TEE_Result process_pages(uint8_t *buf, enum page_op op)
{
	size_t n = 0;
	TEE_Result res = TEE_SUCCESS;

	if (!buf)
		return TEE_ERROR_BAD_STATE;

	dsb_ish();
	for (n = 0; n < TEST_SIZE; n++) {
		uint8_t value = n + 0x53 * (n / SMALL_PAGE_SIZE);

		if (op == CHECK_PAGES)
			value ^= UINT8_MAX;

		if (op == FILL_PAGES) {
			buf[n] = value;
		} else if (buf[n] != value) {
			EMSG("FF-A memory mismatch at offset %#zx", n);
			res = TEE_ERROR_CORRUPT_OBJECT;
			break;
		} else if (op == INVERT_PAGES) {
			buf[n] ^= UINT8_MAX;
		}
	}
	dsb_ish();

	return res;
}

static TEE_Result invert_borrowed_pages(struct mobj *mobj)
{
	TEE_Result res = TEE_SUCCESS;

	if (!mobj_is_secure(mobj) || mobj_is_nonsec(mobj) ||
	    mobj_matches(mobj, CORE_MEM_REG_SHM))
		return TEE_ERROR_SECURITY;

	res = mobj_inc_map(mobj);
	if (res)
		return res;

	res = process_pages(mobj_get_va(mobj, 0, TEST_SIZE), INVERT_PAGES);
	mobj_dec_map(mobj);

	return res;
}

/* Entry for Partition B: */
TEE_Result ffa_test_receive_memory(uint16_t source, uint64_t handle,
				   uint64_t count)
{
	TEE_Result res = TEE_SUCCESS;
	TEE_Result rel = TEE_SUCCESS;

	if (count != TEST_PAGES)
		return TEE_ERROR_BAD_PARAMETERS;
	if (borrowed)
		return TEE_ERROR_BUSY;

	res = ffa_memory_retrieve(source, handle, FFA_TEST_MEMORY_TAG,
				  TEST_PAGES, true, &borrowed);
	if (res)
		return res;

	res = invert_borrowed_pages(borrowed);
	rel = ffa_memory_relinquish(borrowed);
	if (rel) {
		EMSG("FF-A memory relinquish failed: %#"PRIx32, rel);
		return rel;
	}

	borrowed = NULL;

	return res;
}

static TEE_Result reclaim_pages(uint64_t shared_handle)
{
	TEE_Result res = TEE_SUCCESS;

	res = ffa_memory_reclaim(shared_handle);
	if (res) {
		EMSG("FF-A memory reclaim failed: %#"PRIx32, res);
		return res;
	}

	mobj_put(shared);
	shared = NULL;

	return TEE_SUCCESS;
}

/* Entry for Partition A: */
TEE_Result ffa_test_memory(struct ffa_test_peer *peer)
{
	struct fobj *fobj = NULL;
	struct mobj *mobj = NULL;
	uint64_t shared_handle = 0;
	paddr_t pa = 0;
	uint8_t *buf = NULL;
	TEE_Result res = TEE_SUCCESS;
	TEE_Result reclaim = TEE_SUCCESS;

	/* A previous test failed to reclaim its shared memory. */
	if (shared)
		return TEE_ERROR_BAD_STATE;

	fobj = fobj_sec_mem_alloc(TEST_PAGES);
	mobj = mobj_with_fobj_alloc(fobj, NULL, TEE_MATTR_MEM_TYPE_CACHED);
	fobj_put(fobj);
	if (!mobj)
		return TEE_ERROR_OUT_OF_MEMORY;

	/* The sender already maps the contiguous secure allocation. */
	res = mobj_get_pa(mobj, 0, 0, &pa);
	if (res)
		goto err;
	buf = phys_to_virt(pa, MEM_AREA_SEC_RAM_OVERALL, TEST_SIZE);
	res = process_pages(buf, FILL_PAGES);
	if (res)
		goto err;

	res = ffa_memory_share(mobj, peer->id, peer->tag, true, &shared_handle);
	if (res)
		goto err;

	shared = mobj;

	/* Invoke Partition B to run the test: */
	res = ffa_test_call(peer, shared_handle, TEST_PAGES);
	if (peer->resume_target)
		return res;
	if (!res)
		res = process_pages(buf, CHECK_PAGES);

	reclaim = reclaim_pages(shared_handle);
	if (reclaim)
		res = reclaim;

	return res;

err:
	mobj_put(mobj);

	return res;
}
