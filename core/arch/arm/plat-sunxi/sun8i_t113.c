// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Angelo Compagnucci <angelo.compagnucci@gmail.com>
 *
 * Allwinner T113 (R528) security setup: DRAM firewall and clock security
 * switches.
 */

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
 *   otherwise from the bus. The CPU is master 0 and uses the bus.
 * - MST_SEC: 1 makes the master non-secure.
 * Region addresses are relative to the DRAM base.
 */
#define SMC_MST_BYP(n)		(0x70 + (n) * 4)
#define SMC_MST_SEC(n)		(0x80 + (n) * 4)
#define SMC_MST_ATTRI(n)	(0x90 + (n) * 4)
#define SMC_MST_WORDS		3
#define SMC_MST_CPU		BIT(0)

#define CCU_SEC_SWITCH		0x0f00
#define CCU_SEC_SWITCH_NS	(BIT(0) | BIT(1) | BIT(2))
#define R_PRCM_SEC_SWITCH	0x0290
#define R_PRCM_SEC_SWITCH_NS	BIT(0)

register_phys_mem_pgdir(MEM_AREA_IO_SEC, SUNXI_CCU_BASE, SUNXI_CCU_REG_SIZE);
register_phys_mem_pgdir(MEM_AREA_IO_SEC, SUNXI_R_PRCM_BASE,
			SUNXI_R_PRCM_REG_SIZE);

static TEE_Result smc_init(void)
{
	vaddr_t base = (vaddr_t)phys_to_virt_io(SUNXI_SMC_BASE,
						TZC400_REG_SIZE);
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

	/* Every master but the CPU is non-secure, then check them all */
	for (i = 0; i < SMC_MST_WORDS; i++) {
		io_write32(base + SMC_MST_SEC(i), UINT32_MAX);
		io_write32(base + SMC_MST_ATTRI(i),
			   i ? UINT32_MAX : ~SMC_MST_CPU);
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
 */
static TEE_Result sec_switch_init(void)
{
	vaddr_t ccu = (vaddr_t)phys_to_virt_io(SUNXI_CCU_BASE,
					       SUNXI_CCU_REG_SIZE);
	vaddr_t r_prcm = (vaddr_t)phys_to_virt_io(SUNXI_R_PRCM_BASE,
						  SUNXI_R_PRCM_REG_SIZE);

	if (!ccu || !r_prcm)
		panic();

	io_write32(ccu + CCU_SEC_SWITCH, CCU_SEC_SWITCH_NS);
	io_write32(r_prcm + R_PRCM_SEC_SWITCH, R_PRCM_SEC_SWITCH_NS);

	return TEE_SUCCESS;
}

driver_init(sec_switch_init);
