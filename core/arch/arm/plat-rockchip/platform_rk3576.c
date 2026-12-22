// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Jiaxing Hu <huhuvmb88@outlook.com>
 */

#include <common.h>
#include <io.h>
#include <kernel/boot.h>
#include <kernel/panic.h>
#include <mm/core_memprot.h>
#include <platform.h>
#include <platform_config.h>
#include <string.h>
#include <string_ext.h>
#include <trace.h>
#include <util.h>
#include "rockchip_rkrng.h"

/* DDR firewall offsets (from TF-A rk3576/drivers/secure/firewall.h) */
#define FW_SGRF_DDR_RGN(i)		(0x0100 + (i) * 0x4)
#define FW_SGRF_DDR_RGN_CNT		16
#define FW_SGRF_DDR_CON			0x0168

/* base / (top - 1) encoded in 1 MB units, both clamped to 15 bits. */
#define RG_MAP_SECURE(top_mb, base_mb) \
	(((((top_mb) - 1) & 0x7fff) << 16) | ((base_mb) & 0x7fff))

register_phys_mem_pgdir(MEM_AREA_IO_SEC, SYS_SGRF_FW_BASE, SYS_SGRF_FW_SIZE);
register_phys_mem_pgdir(MEM_AREA_IO_SEC, RKRNG_S_BASE, RKRNG_S_SIZE);

int platform_secure_ddr_region(int rgn, paddr_t st, size_t sz)
{
	vaddr_t fw_base = (vaddr_t)phys_to_virt_io(SYS_SGRF_FW_BASE,
						   SYS_SGRF_FW_SIZE);
	paddr_t ed = st + sz;
	uint32_t st_mb = st / SIZE_M(1);
	uint32_t ed_mb = ed / SIZE_M(1);

	if (!fw_base)
		panic("SYS_SGRF_FW_BASE not mapped");

	assert(rgn >= 1 && rgn < FW_SGRF_DDR_RGN_CNT);
	assert(st < ed);
	assert(st % SIZE_M(1) == 0);
	assert(ed % SIZE_M(1) == 0);

	DMSG("protecting region %d: 0x%" PRIxPA "-0x%" PRIxPA,
	     rgn, st, ed);

	io_write32(fw_base + FW_SGRF_DDR_RGN(rgn),
		   RG_MAP_SECURE(ed_mb, st_mb));
	io_setbits32(fw_base + FW_SGRF_DDR_CON, BIT(rgn));

	return 0;
}

#ifdef CFG_RK3576_RKRNG
/*
 * core_init_mmu_map() runs in entry_a64.S before thread_init_canaries(), so
 * the RKRNG_S_BASE IO region is already mapped and phys_to_virt_io() works.
 * This override lets us disable the SW PRNG while still seeding canaries
 * from real hardware entropy.
 */
void plat_get_random_stack_canaries(void *buf, size_t ncan, size_t size)
{
	vaddr_t base = (vaddr_t)phys_to_virt_io(RKRNG_S_BASE, RKRNG_S_SIZE);
	uint32_t block[RKRNG_READ_WORDS] = { };
	size_t total = ncan * size;
	size_t chunk = 0;
	size_t off = 0;

	if (!base)
		panic("RK3576: RKRNG_S not mapped at canary init");

	while (off < total) {
		if (rkrng_read_block(base, block))
			panic("RK3576: RKRNG timeout at canary init");

		chunk = MIN(RKRNG_READ_LEN, total - off);
		memcpy((uint8_t *)buf + off, block, chunk);
		off += chunk;
	}

	memzero_explicit(block, sizeof(block));
}
#endif /* CFG_RK3576_RKRNG */
