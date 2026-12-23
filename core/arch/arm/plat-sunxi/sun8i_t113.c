// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Angelo Compagnucci <angelo.compagnucci@gmail.com>
 *
 * Allwinner T113 (R528) security setup: DRAM firewall, clock security
 * switches, and the security of the peripherals (SPC) and DMA channels.
 */

#include <config.h>
#include <drivers/tzc380.h>
#include <initcall.h>
#include <io.h>
#include <kernel/panic.h>
#include <mm/core_memprot.h>
#include <mm/core_mmu.h>
#include <platform_config.h>
#include <stdint.h>
#include <util.h>

/*
 * The SMC is a TZC380 with Allwinner registers for 96 bus masters:
 * - MST_BYP: a master with its bit set skips the checks (reset: all set).
 * - MST_ATTRI: a master with its bit set gets its security from MST_SEC,
 *   otherwise from the bus. The CPU is master 0 and uses the bus. The
 *   Crypto Engine is master 5 (found by probing). On the bus, a CE task
 *   has the security of the CPU write that started it (manual 10.1.3.16).
 *   Only the CE crypto driver needs it on the bus: its tasks then reach
 *   the TEE RAM, the tasks of the non-secure world still cannot.
 * - MST_SEC: 1 makes the master non-secure.
 * Region addresses are relative to the DRAM base.
 */
#define SMC_MST_BYP(n)		(0x70 + (n) * 4)
#define SMC_MST_SEC(n)		(0x80 + (n) * 4)
#define SMC_MST_ATTRI(n)	(0x90 + (n) * 4)
#define SMC_MST_WORDS		3
#define SMC_MST_CPU		BIT(0)
#define SMC_MST_CE		BIT(5)

#define CCU_SEC_SWITCH		0x0f00
#define CCU_SEC_SWITCH_NS	(BIT(0) | BIT(1) | BIT(2))
#define R_PRCM_SEC_SWITCH	0x0290
#define R_PRCM_SEC_SWITCH_NS	BIT(0)

/* SPC: one set (non-secure) and one clear (secure) register per port */
#define SPC_DECPORT_SET(n)	(0x04 + (n) * 0x10)
#define SPC_NUM_PORTS		13
#define DMA_SEC			0x20
#define DMA_SEC_NS		GENMASK_32(15, 0)

register_phys_mem_pgdir(MEM_AREA_IO_SEC, SUNXI_CCU_BASE, SUNXI_CCU_REG_SIZE);
register_phys_mem_pgdir(MEM_AREA_IO_SEC, SUNXI_R_PRCM_BASE,
			SUNXI_R_PRCM_REG_SIZE);
register_phys_mem_pgdir(MEM_AREA_IO_SEC, SUNXI_SPC_BASE, SUNXI_SPC_REG_SIZE);
register_phys_mem_pgdir(MEM_AREA_IO_SEC, SUNXI_DMA_BASE, SUNXI_DMA_REG_SIZE);

static TEE_Result smc_init(void)
{
	vaddr_t base = (vaddr_t)phys_to_virt_io(SUNXI_SMC_BASE,
						TZC400_REG_SIZE);
	uint32_t bus_masters = SMC_MST_CPU;
	uint8_t region = 1;
	unsigned int i = 0;

	if (!base)
		panic();

	tzc_init(base);

	/*
	 * Region 0 covers the whole bus address space. It must stay secure
	 * only (its reset value): the DRAM repeats above CFG_DRAM_SIZE and
	 * these aliases fall in region 0.
	 */
	if (tzc_verify_region0_secure())
		panic("SMC region 0 is not secure");

	region = tzc_auto_configure(0, CFG_DRAM_SIZE, TZC_ATTR_SP_NS_RW,
				    region);
	region = tzc_auto_configure(CFG_TZDRAM_START - CFG_DRAM_BASE,
				    CFG_TZDRAM_SIZE, TZC_ATTR_SP_S_RW, region);
	tzc_auto_configure(CFG_SHMEM_START - CFG_DRAM_BASE, CFG_SHMEM_SIZE,
			   TZC_ATTR_SP_ALL, region);

	/*
	 * The CPU, and the CE for the crypto driver, take their security
	 * from the bus. Every other master is non-secure. Then check them
	 * all.
	 */
	if (IS_ENABLED(CFG_SUNXI_CE_CRYPTO_DRIVER))
		bus_masters |= SMC_MST_CE;
	for (i = 0; i < SMC_MST_WORDS; i++) {
		io_write32(base + SMC_MST_SEC(i), UINT32_MAX);
		io_write32(base + SMC_MST_ATTRI(i),
			   i ? UINT32_MAX : ~bus_masters);
	}
	for (i = 0; i < SMC_MST_WORDS; i++)
		io_write32(base + SMC_MST_BYP(i), 0);

	tzc_dump_state();

	return TEE_SUCCESS;
}

driver_init(smc_init);

/*
 * After reset, the PLL, bus clock and MBUS registers of the CCU and the
 * R_PRCM bus clocks accept only secure accesses. Open them to the normal
 * world: U-Boot and Linux drive the clocks.
 *
 * The SPC (secure peripheral control) and the DMA controller also start
 * with every peripheral and DMA channel secure. They only check the
 * accesses on chips with the secure boot eFuse burnt. Open them to the
 * normal world too.
 */
static TEE_Result sec_switch_init(void)
{
	vaddr_t ccu = (vaddr_t)phys_to_virt_io(SUNXI_CCU_BASE,
					       SUNXI_CCU_REG_SIZE);
	vaddr_t r_prcm = (vaddr_t)phys_to_virt_io(SUNXI_R_PRCM_BASE,
						  SUNXI_R_PRCM_REG_SIZE);
	vaddr_t spc = (vaddr_t)phys_to_virt_io(SUNXI_SPC_BASE,
					       SUNXI_SPC_REG_SIZE);
	vaddr_t dma = (vaddr_t)phys_to_virt_io(SUNXI_DMA_BASE,
					       SUNXI_DMA_REG_SIZE);
	unsigned int i = 0;

	if (!ccu || !r_prcm || !spc || !dma)
		panic();

	io_write32(ccu + CCU_SEC_SWITCH, CCU_SEC_SWITCH_NS);
	io_write32(r_prcm + R_PRCM_SEC_SWITCH, R_PRCM_SEC_SWITCH_NS);

	for (i = 0; i < SPC_NUM_PORTS; i++)
		io_write32(spc + SPC_DECPORT_SET(i), UINT32_MAX);
	io_write32(dma + DMA_SEC, DMA_SEC_NS);

	return TEE_SUCCESS;
}

driver_init(sec_switch_init);
