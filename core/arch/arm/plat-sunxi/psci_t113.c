// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Angelo Compagnucci <angelo.compagnucci@gmail.com>
 *
 * PSCI for the Allwinner T113 (R528). Both cores stay powered: a core
 * is started and stopped only through its reset bit.
 */

#include <arm32.h>
#include <io.h>
#include <kernel/boot.h>
#include <kernel/misc.h>
#include <kernel/panic.h>
#include <kernel/thread.h>
#include <mm/core_memprot.h>
#include <mm/core_mmu.h>
#include <platform_config.h>
#include <sm/psci.h>
#include <stdint.h>

#define CPUCFG_C0_RST_CTRL	0x0000
#define CPUCFG_C0_CTRL_REG0	0x0010
#define R_CPUCFG_SOFT_ENTRY	0x01c8

#define WDT_CTRL		0x10
#define WDT_CTRL_RESTART	(BIT(0) | SHIFT_U32(0xa57, 1))
#define WDT_CFG			0x14
#define WDT_CFG_SYS_RESET	BIT(0)
#define WDT_MODE		0x18
#define WDT_MODE_EN		BIT(0)
#define WDT_KEY			0x16aa0000

register_phys_mem_pgdir(MEM_AREA_IO_SEC, SUNXI_R_CPUCFG_BASE,
			SUNXI_R_CPUCFG_REG_SIZE);
register_phys_mem_pgdir(MEM_AREA_IO_SEC, SUNXI_WDT_BASE, SUNXI_WDT_REG_SIZE);

static vaddr_t io_va(paddr_t pa, size_t len)
{
	vaddr_t va = (vaddr_t)phys_to_virt_io(pa, len);

	if (!va)
		panic();

	return va;
}

static vaddr_t cpucfg_va(void)
{
	return io_va(SUNXI_CPUCFG_BASE, SUNXI_CPUCFG_REG_SIZE);
}

int psci_features(uint32_t psci_fid)
{
	switch (psci_fid) {
	case PSCI_PSCI_FEATURES:
	case PSCI_VERSION:
	case PSCI_CPU_ON:
	case PSCI_CPU_OFF:
	case PSCI_AFFINITY_INFO:
	case PSCI_SYSTEM_OFF:
	case PSCI_SYSTEM_RESET:
		return PSCI_RET_SUCCESS;
	default:
		return PSCI_RET_NOT_SUPPORTED;
	}
}

uint32_t psci_version(void)
{
	return PSCI_VERSION_1_0;
}

int psci_cpu_on(uint32_t core_idx, uint32_t entry, uint32_t context_id)
{
	vaddr_t cpucfg = cpucfg_va();
	vaddr_t r_cpucfg = io_va(SUNXI_R_CPUCFG_BASE, SUNXI_R_CPUCFG_REG_SIZE);
	size_t core = get_core_pos_mpidr(core_idx);

	if (core >= CFG_TEE_CORE_NB_CORE)
		return PSCI_RET_INVALID_PARAMETERS;
	/* Core 0 is never in reset, so it always ends here */
	if (io_read32(cpucfg + CPUCFG_C0_RST_CTRL) & BIT(core))
		return PSCI_RET_ALREADY_ON;

	boot_set_core_ns_entry(core, entry, context_id);

	/* The core starts in OP-TEE, which then jumps to entry */
	io_write32(r_cpucfg + R_CPUCFG_SOFT_ENTRY, TEE_LOAD_ADDR);
	dsb();

	/* Invalidate the L1 cache at reset */
	io_clrbits32(cpucfg + CPUCFG_C0_CTRL_REG0, BIT(core));
	io_setbits32(cpucfg + CPUCFG_C0_RST_CTRL, BIT(core));

	DMSG("core %zu on, entry 0x%" PRIx32, core, entry);

	return PSCI_RET_SUCCESS;
}

int psci_cpu_off(void)
{
	vaddr_t cpucfg = cpucfg_va();
	size_t core = get_core_pos();

	if (!core)
		return PSCI_RET_DENIED;

	DMSG("core %zu off", core);

	/* Clean the caches and leave coherency, then reset this core */
	psci_armv7_cpu_off();
	io_clrbits32(cpucfg + CPUCFG_C0_RST_CTRL, BIT(core));

	while (true)
		wfi();
}

int psci_affinity_info(uint32_t affinity, uint32_t lowest_affinity_level)
{
	size_t core = get_core_pos_mpidr(affinity);

	if (lowest_affinity_level || core >= CFG_TEE_CORE_NB_CORE)
		return PSCI_RET_INVALID_PARAMETERS;

	if (io_read32(cpucfg_va() + CPUCFG_C0_RST_CTRL) & BIT(core))
		return PSCI_AFFINITY_LEVEL_ON;

	return PSCI_AFFINITY_LEVEL_OFF;
}

void __noreturn psci_system_reset(void)
{
	vaddr_t wdt = io_va(SUNXI_WDT_BASE, SUNXI_WDT_REG_SIZE);

	/* Shortest timeout (0.5 s), whole system reset */
	io_write32(wdt + WDT_CFG, WDT_KEY | WDT_CFG_SYS_RESET);
	io_write32(wdt + WDT_MODE, WDT_KEY | WDT_MODE_EN);
	io_write32(wdt + WDT_CTRL, WDT_CTRL_RESTART);

	while (true)
		wfi();
}

void __noreturn psci_system_off(void)
{
	/* The SoC cannot turn its own supply off: just stop */
	thread_mask_exceptions(THREAD_EXCP_ALL);
	while (true)
		wfi();
}
