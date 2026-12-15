// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Angelo Compagnucci <angelo.compagnucci@gmail.com>
 *
 * Allwinner Crypto Engine (CE). The SoC has a non-secure CE, used by
 * Linux, and a secure CE that only the secure world can program. OP-TEE
 * uses the secure CE at boot only, before the DRAM firewall is set up and
 * before Linux drives the CE clocks: its TRNG gives the seed of the
 * software PRNG.
 */

#include <crypto/crypto.h>
#include <io.h>
#include <kernel/panic.h>
#include <mm/core_memprot.h>
#include <mm/core_mmu.h>
#include <platform_config.h>
#include <string.h>
#include <string_ext.h>
#include <tee/cache.h>
#include <tee/tee_cryp_utl.h>
#include <trace.h>
#include <util.h>

/* CE registers */
#define CE_TDA			0x00
#define CE_ICR			0x08
#define CE_ISR			0x0c
#define CE_TLR			0x10
#define CE_ESR			0x18

#define CE_CHAN			0
#define CE_TLR_LOAD		BIT(0)

/* Task descriptor fields */
#define CE_COMM_INT		BIT(31)
#define CE_COMM_ALG_MASK	GENMASK_32(6, 0)
#define CE_ALG_TRNG		0x30

/* CCU registers: the CE clock is shared by both CE instances */
#define CCU_CE_CLK		0x680
#define CCU_CE_CLK_EN		BIT(31)
#define CCU_CE_CLK_PERI_1X	SHIFT_U32(2, 24)
#define CCU_CE_CLK_DIV2		1
#define CCU_CE_BGR		0x68c
#define CCU_CE_BGR_GATE		BIT(0)
#define CCU_CE_BGR_RST		BIT(16)
#define CCU_MBUS_GATE		0x804
#define CCU_MBUS_GATE_CE	BIT(2)

#define CE_POLL_PERIOD_US	10
#define CE_POLL_TIMEOUT_US	100000

/*
 * The TRNG length must be a multiple of 8 words. The raw TRNG output is
 * biased: on the T113, about 16 % of the bits are set, which gives about
 * 2 bits of min-entropy per byte. The PRNG hashes the whole seed with
 * SHA-256, so the seed is much larger than the key.
 */
#define CE_TRNG_SEED_SIZE	2048

struct ce_sg {
	uint32_t addr;
	uint32_t len;
};

struct ce_task {
	uint32_t t_id;
	uint32_t common_ctl;
	uint32_t sym_ctl;
	uint32_t asym_ctl;
	uint32_t key;
	uint32_t iv;
	uint32_t ctr;
	uint32_t data_len;
	struct ce_sg src[8];
	struct ce_sg dst[8];
	uint32_t next;
	uint32_t reserved[3];
};

/* The CE reads the task and writes the result with DMA */
static struct {
	struct ce_task task;
	uint8_t out[CE_TRNG_SEED_SIZE] __aligned(64);
} ce_dma __aligned(64);

register_phys_mem_pgdir(MEM_AREA_IO_SEC, SUNXI_CE_S_BASE, SUNXI_CE_S_SIZE);

static TEE_Result ce_run(vaddr_t ce, size_t out_len)
{
	uint32_t alg = ce_dma.task.common_ctl & CE_COMM_ALG_MASK;
	uint32_t val = 0;
	uint32_t esr = 0;

	ce_dma.task.t_id = CE_CHAN;
	cache_operation(TEE_CACHEFLUSH, &ce_dma, sizeof(ce_dma));

	io_write32(ce + CE_ICR, 0);
	io_write32(ce + CE_ISR, BIT(CE_CHAN));
	io_write32(ce + CE_ESR, UINT32_MAX);
	io_write32(ce + CE_TDA, virt_to_phys(&ce_dma.task));

	if (IO_READ32_POLL_TIMEOUT(ce + CE_TLR, val, !(val & CE_TLR_LOAD),
				   CE_POLL_PERIOD_US, CE_POLL_TIMEOUT_US))
		return TEE_ERROR_BUSY;
	io_write32(ce + CE_TLR, CE_TLR_LOAD | SHIFT_U32(alg, 8));

	if (IO_READ32_POLL_TIMEOUT(ce + CE_ISR, val, val & BIT(CE_CHAN),
				   CE_POLL_PERIOD_US, CE_POLL_TIMEOUT_US)) {
		EMSG("CE task %#"PRIx32" timeout", alg);
		return TEE_ERROR_TIMEOUT;
	}
	io_write32(ce + CE_ISR, BIT(CE_CHAN));

	esr = (io_read32(ce + CE_ESR) >> (CE_CHAN * 4)) & 0xf;
	if (esr) {
		EMSG("CE task %#"PRIx32" error %#"PRIx32, alg, esr);
		return TEE_ERROR_GENERIC;
	}

	cache_operation(TEE_CACHEINVALIDATE, ce_dma.out, out_len);

	return TEE_SUCCESS;
}

/* Run the task in ce_dma with the CE at 300 MHz, then restore the clocks */
static TEE_Result ce_run_task(size_t out_len)
{
	vaddr_t ce = (vaddr_t)core_mmu_get_va(SUNXI_CE_S_BASE, MEM_AREA_IO_SEC,
					      SUNXI_CE_S_SIZE);
	vaddr_t ccu = (vaddr_t)core_mmu_get_va(SUNXI_CCU_BASE, MEM_AREA_IO_SEC,
					       SUNXI_CCU_REG_SIZE);
	uint32_t ce_clk = 0;
	uint32_t ce_bgr = 0;
	uint32_t mbus = 0;
	TEE_Result res = TEE_SUCCESS;

	if (!ce || !ccu)
		return TEE_ERROR_GENERIC;

	ce_clk = io_read32(ccu + CCU_CE_CLK);
	ce_bgr = io_read32(ccu + CCU_CE_BGR);
	mbus = io_read32(ccu + CCU_MBUS_GATE);
	io_write32(ccu + CCU_CE_CLK,
		   CCU_CE_CLK_EN | CCU_CE_CLK_PERI_1X | CCU_CE_CLK_DIV2);
	io_write32(ccu + CCU_CE_BGR, CCU_CE_BGR_GATE | CCU_CE_BGR_RST);
	io_write32(ccu + CCU_MBUS_GATE, mbus | CCU_MBUS_GATE_CE);

	res = ce_run(ce, out_len);

	io_write32(ccu + CCU_MBUS_GATE, mbus);
	io_write32(ccu + CCU_CE_BGR, ce_bgr);
	io_write32(ccu + CCU_CE_CLK, ce_clk);

	return res;
}

static void ce_wipe(void)
{
	memzero_explicit(&ce_dma, sizeof(ce_dma));
	cache_operation(TEE_CACHEFLUSH, &ce_dma, sizeof(ce_dma));
}

static bool is_all_zero(const uint8_t *buf, size_t len)
{
	size_t i = 0;

	for (i = 0; i < len; i++)
		if (buf[i])
			return false;

	return true;
}

static TEE_Result ce_trng_read(void)
{
	struct ce_task *task = &ce_dma.task;
	size_t words = sizeof(ce_dma.out) / sizeof(uint32_t);
	TEE_Result res = TEE_SUCCESS;

	memset(&ce_dma, 0, sizeof(ce_dma));
	task->common_ctl = CE_ALG_TRNG | CE_COMM_INT;
	task->data_len = words;
	task->dst[0].addr = virt_to_phys(ce_dma.out);
	task->dst[0].len = words;

	res = ce_run_task(sizeof(ce_dma.out));

	/* A DMA write blocked by the DRAM firewall leaves the buffer empty */
	if (!res && is_all_zero(ce_dma.out, sizeof(ce_dma.out))) {
		EMSG("CE TRNG returned no data");
		res = TEE_ERROR_NO_DATA;
	}

	return res;
}

void plat_init_soft_prng(void)
{
	TEE_Result res = ce_trng_read();

	if (!res)
		res = crypto_rng_init(ce_dma.out, sizeof(ce_dma.out));

	ce_wipe();

	if (res) {
#ifdef CFG_INSECURE
		IMSG("WARNING (insecure configuration): %s",
		     "no CE TRNG seed, seeding the PRNG from the time");
		__plat_init_insecure_soft_prng();
		return;
#else
		panic("No CE TRNG seed");
#endif
	}

	IMSG("PRNG seeded from the CE TRNG");
}
