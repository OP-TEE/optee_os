// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2025, Linaro Limited
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <config.h>
#include <console.h>
#include <drivers/gic.h>
#include <drivers/qcom_geni_uart.h>
#include <kernel/boot.h>
#include <kernel/panic.h>
#include <mm/core_mmu.h>
#include <platform_config.h>
#include <qcom_common.h>

/*
 * Register the physical memory area for peripherals etc. Here we are
 * registering the UART console.
 */
register_phys_mem_pgdir(MEM_AREA_IO_NSEC, GENI_UART_REG_BASE,
			GENI_UART_REG_SIZE);

/* A DT, if there is one, gives the GIC bases and the DRAM */
#ifndef CFG_DT
register_phys_mem_pgdir(MEM_AREA_IO_SEC, GICD_BASE, GIC_DIST_REG_SIZE);
#ifdef _CFG_ARM_GIC_V3_OR_V4
register_phys_mem_pgdir(MEM_AREA_IO_SEC, GICR_BASE,
			GIC_REDIST_REG_SIZE * CFG_TEE_CORE_NB_CORE);
#else
register_phys_mem_pgdir(MEM_AREA_IO_SEC, GICC_BASE, GIC_CPU_REG_SIZE);
#endif

register_ddr(DRAM0_BASE, DRAM0_SIZE);
#ifdef DRAM1_BASE
register_ddr(DRAM1_BASE, DRAM1_SIZE);
#endif
#ifdef DRAM2_BASE
register_ddr(DRAM2_BASE, DRAM2_SIZE);
#endif
#endif /*!CFG_DT*/

#ifdef CFG_QCOM_TMEL_COM
/* Non-cacheable, so TME-Lite sees the IPC data without cache maintenance */
register_phys_mem(MEM_AREA_IO_SEC, TMEL_COM_IPC_BUF_ADDR,
		  CFG_TMEL_COM_IPCBUF_CARVEOUT_SIZE);
#endif

static struct qcom_geni_uart_data console_data __nex_bss;

void plat_trace_ext_puts(const char *str)
{
	qcom_diag_log_puts(str);
}

void plat_trace_init(void)
{
	qcom_diag_log_init();
}

void plat_console_init(void)
{
	if (IS_ENABLED(CFG_QCOM_GENI_UART)) {
		qcom_geni_uart_init(&console_data, GENI_UART_REG_BASE);
		register_serial_console(&console_data.chip);
	}
}

static TEE_Result platform_banner(void)
{
	IMSG("Platform Qualcomm: Flavor %s", TO_STR(PLATFORM_FLAVOR));

	return TEE_SUCCESS;
}

boot_final(platform_banner);

void boot_primary_init_intc(void)
{
#ifdef CFG_DT
	if (gic_init_from_dt())
		panic("No usable GIC node in the DT");
#elif defined(_CFG_ARM_GIC_V3_OR_V4)
	gic_init_v3(0, GICD_BASE, GICR_BASE);
#else
	gic_init(GICC_BASE, GICD_BASE);
#endif
	qcom_gicv2_el3_intr_delegation_init();
}

void boot_secondary_init_intc(void)
{
	gic_init_per_cpu();
	qcom_gicv2_el3_intr_delegation_init_per_cpu();
}
