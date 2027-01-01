// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Jiaxing Hu <huhuvmb88@outlook.com>
 */

#include <common.h>
#include <config.h>
#include <drivers/rockchip_otp.h>
#include <io.h>
#include <kernel/boot.h>
#include <kernel/mutex.h>
#include <kernel/panic.h>
#include <kernel/tee_common_otp.h>
#include <mm/core_memprot.h>
#include <platform.h>
#include <platform_config.h>
#include <stdlib_ext.h>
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
register_phys_mem_pgdir(MEM_AREA_IO_SEC, OTP_S_BASE, OTP_S_SIZE);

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

static struct mutex huk_mutex = MUTEX_INITIALIZER;
static struct tee_hw_unique_key *huk_cache;

static TEE_Result read_huk(struct tee_hw_unique_key *hwkey)
{
	uint32_t buf[ROCKCHIP_OTP_HUK_SIZE] = { };
	TEE_Result res = TEE_SUCCESS;
	size_t blank = 0;
	size_t i = 0;

	static_assert(sizeof(buf) == sizeof(hwkey->data));

	res = rockchip_otp_read_secure(buf, ROCKCHIP_OTP_HUK_INDEX,
				       ROCKCHIP_OTP_HUK_SIZE);
	if (res)
		goto out;

	for (i = 0; i < ARRAY_SIZE(buf); i++)
		if (!buf[i])
			blank++;

	if (blank == ARRAY_SIZE(buf)) {
		res = TEE_ERROR_NO_DATA;
	} else if (blank) {
		/* Words are fused in order, so the write was interrupted */
		EMSG("HUK in OTP is incomplete");
		res = TEE_ERROR_BAD_STATE;
	} else {
		memcpy(hwkey->data, buf, sizeof(hwkey->data));
	}

out:
	memzero_explicit(buf, sizeof(buf));
	return res;
}

TEE_Result tee_otp_get_hw_unique_key(struct tee_hw_unique_key *hwkey)
{
	TEE_Result res = TEE_SUCCESS;

	if (!hwkey)
		return TEE_ERROR_BAD_PARAMETERS;

	mutex_lock(&huk_mutex);

	if (huk_cache)
		goto out;

	huk_cache = malloc(sizeof(*huk_cache));
	if (!huk_cache) {
		res = TEE_ERROR_OUT_OF_MEMORY;
		goto out;
	}

	res = read_huk(huk_cache);
	if (res != TEE_ERROR_NO_DATA)
		goto out;

	if (IS_ENABLED(CFG_INSECURE)) {
		EMSG("WARNING: HUK not provisioned, using test key");
		memset(huk_cache->data, 0, sizeof(huk_cache->data));
		res = TEE_SUCCESS;
	} else {
		EMSG("HUK not provisioned");
	}

out:
	if (!res) {
		memcpy(hwkey->data, huk_cache->data, sizeof(hwkey->data));
	} else {
		EMSG("Failed to get HUK: %#"PRIx32, res);
		free_wipe(huk_cache);
		huk_cache = NULL;
	}

	mutex_unlock(&huk_mutex);

	return res;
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
