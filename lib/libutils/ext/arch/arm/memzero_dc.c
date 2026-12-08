// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <arm_user_sysreg.h>
#include <string.h>
#include <string_ext.h>
#include <types_ext.h>
#include <util.h>

static void dc_zva(vaddr_t va)
{
	asm volatile ("dc zva, %0" : : "r" (va) : "memory");
}

static void clear_mem_dc_zva(vaddr_t va, size_t size, size_t dcsz)
{
	do {
		dc_zva(va);
		va += dcsz;
		size -= dcsz;
	} while (size);
}

void memzero_dc(void *s, size_t count)
{
	size_t dcsz = dczid_block_size();
	vaddr_t va = (vaddr_t)s;
	size_t mask = dcsz - 1;
	size_t n = 0;

	if (read_dczid_el0() & DCZID_EL0_DZP) {
		memset(s, 0, count);
		return;
	}

	if (va & mask) {
		n = MIN(dcsz - (va & mask), count);
		memset((void *)va, 0, n);
		va += n;
		count -= n;
	}
	n = count & ~mask;
	if (n) {
		clear_mem_dc_zva(va, n, dcsz);
		va += n;
		count -= n;
	}
	if (count)
		memset((void *)va, 0, count);
}
