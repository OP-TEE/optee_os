// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Angelo Compagnucci <angelo.compagnucci@gmail.com>
 *
 * Allwinner Crypto Engine (CE). The SoC has a non-secure CE, used by
 * Linux, and a secure CE that only the secure world can program. OP-TEE
 * uses the secure CE:
 * - at boot, before the DRAM firewall is set up: its TRNG gives the seed
 *   of the software PRNG.
 * - at run time, for the crypto driver: sunxi_ce_get(), sunxi_ce_run()
 *   and sunxi_ce_put().
 */

#include <assert.h>
#include <crypto/crypto.h>
#include <drivers/sunxi_ce.h>
#include <io.h>
#include <kernel/delay.h>
#include <kernel/mutex.h>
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

/* CCU registers: the CE clock is shared by both CE instances */
#define CCU_CE_CLK		0x680
#define CCU_CE_CLK_EN		BIT(31)
#define CCU_CE_CLK_PERI_1X	SHIFT_U32(2, 24)
#define CCU_CE_CLK_DIV2		1
#define CCU_CE_CLK_300M		(CCU_CE_CLK_EN | CCU_CE_CLK_PERI_1X | \
				 CCU_CE_CLK_DIV2)
#define CCU_CE_BGR		0x68c
#define CCU_CE_BGR_GATE		BIT(0)
#define CCU_CE_BGR_RST		BIT(16)
#define CCU_MBUS_GATE		0x804
#define CCU_MBUS_GATE_CE	BIT(2)

#define CE_POLL_PERIOD_US	10
#define CE_TIMEOUT_US		100000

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

/* The CE reads the task and the data with DMA */
struct ce_mem {
	struct ce_task task __aligned(64);
	/* The CE writes the next counter of a CTR task here */
	uint8_t ctr[16] __aligned(64);
	struct sunxi_ce_dma dma;
};

static struct ce_mem ce_mem __aligned(64);

static struct mutex ce_mutex = MUTEX_INITIALIZER;
/* Bytes of the src and dst buffers used since sunxi_ce_get() */
static size_t ce_src_used;
static size_t ce_dst_used;

register_phys_mem_pgdir(MEM_AREA_IO_SEC, SUNXI_CE_S_BASE, SUNXI_CE_S_SIZE);

static vaddr_t ce_base(void)
{
	return (vaddr_t)core_mmu_get_va(SUNXI_CE_S_BASE, MEM_AREA_IO_SEC,
					SUNXI_CE_S_SIZE);
}

static vaddr_t ccu_base(void)
{
	return (vaddr_t)core_mmu_get_va(SUNXI_CCU_BASE, MEM_AREA_IO_SEC,
					SUNXI_CCU_REG_SIZE);
}

/*
 * Run the CE at 300 MHz, out of reset. The clocks stay on. Linux has no
 * consumer for them and turns them off once, at the end of its boot:
 * check them before each use. The MBUS gate register is shared with other
 * devices: write it only when the CE bit is clear. That read-modify-write
 * can still race with Linux, but only after Linux turned the CE bit off.
 */
static void ce_clk_enable(vaddr_t ccu)
{
	uint32_t bgr = CCU_CE_BGR_GATE | CCU_CE_BGR_RST;

	if (io_read32(ccu + CCU_CE_CLK) != CCU_CE_CLK_300M)
		io_write32(ccu + CCU_CE_CLK, CCU_CE_CLK_300M);
	if ((io_read32(ccu + CCU_CE_BGR) & bgr) != bgr)
		io_write32(ccu + CCU_CE_BGR, bgr);
	if (!(io_read32(ccu + CCU_MBUS_GATE) & CCU_MBUS_GATE_CE))
		io_setbits32(ccu + CCU_MBUS_GATE, CCU_MBUS_GATE_CE);
}

static void ce_reset(vaddr_t ccu)
{
	io_clrbits32(ccu + CCU_CE_BGR, CCU_CE_BGR_RST);
	udelay(1);
	io_setbits32(ccu + CCU_CE_BGR, CCU_CE_BGR_RST);
}

static uint32_t ce_addr(const void *va)
{
	paddr_t pa = 0;

	if (!va)
		return 0;

	pa = virt_to_phys((void *)va);
	assert(pa);

	return pa;
}

static void ce_flush(const void *va, size_t len)
{
	if (va && len)
		cache_operation(TEE_CACHEFLUSH, (void *)va, len);
}

static TEE_Result ce_run(vaddr_t ce, const struct sunxi_ce_op *op)
{
	struct ce_task *task = &ce_mem.task;
	uint32_t alg = op->common_ctl & CE_COMM_ALG_MASK;
	size_t src_words = DIV_ROUND_UP(op->src_len, sizeof(uint32_t));
	size_t dst_words = DIV_ROUND_UP(op->dst_len, sizeof(uint32_t));
	uint64_t timeout = 0;
	uint32_t val = 0;
	uint32_t esr = 0;

	memset(task, 0, sizeof(*task));
	task->t_id = CE_CHAN;
	task->common_ctl = op->common_ctl | CE_COMM_INT;
	task->sym_ctl = op->sym_ctl;
	task->key = ce_addr(op->key);
	task->iv = ce_addr(op->iv);
	task->ctr = ce_addr(ce_mem.ctr);
	task->data_len = op->src ? src_words : dst_words;
	if (op->src) {
		task->src[0].addr = ce_addr(op->src);
		task->src[0].len = src_words;
	}
	task->dst[0].addr = ce_addr(op->dst);
	task->dst[0].len = dst_words;

	/* The task and ctr, then the key, IV and out buffers, then the data */
	ce_flush(&ce_mem, offsetof(struct ce_mem, dma));
	ce_flush(&ce_mem.dma, offsetof(struct sunxi_ce_dma, src));
	ce_flush(op->src, op->src_len);
	ce_flush(op->dst, op->dst_len);

	io_write32(ce + CE_ICR, 0);
	io_write32(ce + CE_ISR, BIT(CE_CHAN));
	io_write32(ce + CE_ESR, UINT32_MAX);
	io_write32(ce + CE_TDA, virt_to_phys(task));

	if (IO_READ32_POLL_TIMEOUT(ce + CE_TLR, val, !(val & CE_TLR_LOAD),
				   CE_POLL_PERIOD_US, CE_TIMEOUT_US))
		return TEE_ERROR_BUSY;
	io_write32(ce + CE_TLR, CE_TLR_LOAD | SHIFT_U32(alg, 8));

	/* Most tasks take a few microseconds: poll without delay */
	timeout = timeout_init_us(CE_TIMEOUT_US);
	while (!(io_read32(ce + CE_ISR) & BIT(CE_CHAN))) {
		if (timeout_elapsed(timeout) &&
		    !(io_read32(ce + CE_ISR) & BIT(CE_CHAN))) {
			DMSG("CE task %#"PRIx32" timeout", alg);
			return TEE_ERROR_TIMEOUT;
		}
	}
	io_write32(ce + CE_ISR, BIT(CE_CHAN));

	esr = (io_read32(ce + CE_ESR) >> (CE_CHAN * 4)) & 0xf;
	if (esr) {
		EMSG("CE task %#"PRIx32" error %#"PRIx32, alg, esr);
		return TEE_ERROR_GENERIC;
	}

	if (op->dst && op->dst_len)
		cache_operation(TEE_CACHEINVALIDATE, op->dst, op->dst_len);

	return TEE_SUCCESS;
}

struct sunxi_ce_dma *sunxi_ce_get(void)
{
	vaddr_t ccu = ccu_base();

	if (!ccu || !ce_base())
		return NULL;

	mutex_lock(&ce_mutex);
	ce_clk_enable(ccu);

	return &ce_mem.dma;
}

void sunxi_ce_put(void)
{
	struct sunxi_ce_dma *dma = &ce_mem.dma;

	/* Wipe the DRAM too, not only the cache */
	memzero_explicit(dma->key, sizeof(dma->key));
	memzero_explicit(dma->iv, sizeof(dma->iv));
	memzero_explicit(dma->out, sizeof(dma->out));
	memzero_explicit(dma->src, ce_src_used);
	memzero_explicit(dma->dst, ce_dst_used);
	ce_flush(dma, offsetof(struct sunxi_ce_dma, src));
	ce_flush(dma->src, ce_src_used);
	ce_flush(dma->dst, ce_dst_used);
	ce_src_used = 0;
	ce_dst_used = 0;
	mutex_unlock(&ce_mutex);
}

static void ce_buf_use(const uint8_t *buf, size_t *used, const void *va,
		       size_t len)
{
	vaddr_t start = (vaddr_t)buf;
	size_t end = 0;

	if (va && (vaddr_t)va >= start &&
	    (vaddr_t)va < start + SUNXI_CE_BUF_SIZE) {
		end = MIN((vaddr_t)va + len - start, SUNXI_CE_BUF_SIZE);
		*used = MAX(*used, end);
	}
}

static void ce_track(const void *va, size_t len)
{
	ce_buf_use(ce_mem.dma.src, &ce_src_used, va, len);
	ce_buf_use(ce_mem.dma.dst, &ce_dst_used, va, len);
}

TEE_Result sunxi_ce_run(const struct sunxi_ce_op *op)
{
	vaddr_t ccu = ccu_base();
	vaddr_t ce = ce_base();
	TEE_Result res = TEE_SUCCESS;

	assert(!op->src || !op->dst ||
	       (const uint8_t *)op->src + op->src_len <= (uint8_t *)op->dst ||
	       (uint8_t *)op->dst + op->dst_len <= (const uint8_t *)op->src);

	ce_track(op->src, op->src_len);
	ce_track(op->dst, op->dst_len);

	res = ce_run(ce, op);
	if (res == TEE_ERROR_TIMEOUT || res == TEE_ERROR_BUSY) {
		/*
		 * Linux may have turned the clocks off. The input is still
		 * there: try once more.
		 */
		ce_reset(ccu);
		ce_clk_enable(ccu);
		res = ce_run(ce, op);
		if (res)
			EMSG("CE task failed after a reset: %#"PRIx32, res);
	}

	return res;
}

#ifdef CFG_SUNXI_CE_TRNG
static bool is_all_zero(const uint8_t *buf, size_t len)
{
	size_t i = 0;

	for (i = 0; i < len; i++)
		if (buf[i])
			return false;

	return true;
}

/* At boot, on one CPU and before the threads: no lock */
static TEE_Result ce_trng_read(uint8_t *out)
{
	struct sunxi_ce_op op = {
		.common_ctl = SUNXI_CE_ALG_TRNG,
		.dst = out,
		.dst_len = CE_TRNG_SEED_SIZE,
	};
	vaddr_t ccu = ccu_base();
	vaddr_t ce = ce_base();
	TEE_Result res = TEE_SUCCESS;

	if (!ccu || !ce)
		return TEE_ERROR_GENERIC;

	ce_clk_enable(ccu);
	memset(out, 0, CE_TRNG_SEED_SIZE);
	res = ce_run(ce, &op);

	/* A DMA write blocked by the DRAM firewall leaves the buffer empty */
	if (!res && is_all_zero(out, CE_TRNG_SEED_SIZE)) {
		EMSG("CE TRNG returned no data");
		res = TEE_ERROR_NO_DATA;
	}

	return res;
}

void plat_init_soft_prng(void)
{
	uint8_t *seed = ce_mem.dma.dst;
	TEE_Result res = ce_trng_read(seed);

	if (!res)
		res = crypto_rng_init(seed, CE_TRNG_SEED_SIZE);

	memzero_explicit(seed, CE_TRNG_SEED_SIZE);
	ce_flush(seed, CE_TRNG_SEED_SIZE);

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
#endif /* CFG_SUNXI_CE_TRNG */
