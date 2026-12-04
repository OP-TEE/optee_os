// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

/*
 * Secure SPI-NOR flash of the QEMU virt machine run with
 * "-machine virt,secure=on,secure-spi=on": a PL022 SPI controller with a
 * 32 MiB W25Q256 flash on chip select 0, driven by line 0 of a dedicated
 * PL061, both mapped in the secure address space only. OP-TEE drives the
 * PL022 through the legacy spi-mem adapter and declares the flash
 * partitions here, as a secure DT would.
 */

#include <drivers/pl022_spi.h>
#include <drivers/pl061_gpio.h>
#include <drivers/spi_mem.h>
#include <drivers/spi_nor.h>
#include <initcall.h>
#include <kernel/dt.h>
#include <libfdt.h>
#include <mm/core_memprot.h>
#include <mm/core_mmu.h>
#include <trace.h>

#define QEMU_SPI_BASE		0x090d0000
#define QEMU_SPI_GPIO_BASE	0x090e0000
#define QEMU_SPI_CS_PIN		0
#define QEMU_SPI_CLK_HZ		24000000
#define QEMU_SPI_SPEED_HZ	12000000

/* SPI-NOR FS secure storage */
#define QEMU_SPI_NOR_FS_OFFSET		0x400000
#define QEMU_SPI_NOR_FS_SIZE		0x100000
/* Last 256 KiB of the flash, for the store and SPI-NOR self tests */
#define QEMU_SPI_NOR_FS_TEST_OFFSET	0x1fc0000
#define QEMU_SPI_NOR_FS_TEST_SIZE	0x20000
#define QEMU_SPI_NOR_TEST_OFFSET	0x1fe0000
#define QEMU_SPI_NOR_TEST_SIZE		0x20000

register_phys_mem_pgdir(MEM_AREA_IO_SEC, QEMU_SPI_BASE, PL022_REG_SIZE);
register_phys_mem_pgdir(MEM_AREA_IO_SEC, QEMU_SPI_GPIO_BASE, PL061_REG_SIZE);

static struct pl061_data gpio;
static struct pl022_data spi;

static TEE_Result add_partitions(struct spi_nor *nor)
{
	TEE_Result res = TEE_SUCCESS;

	if (IS_ENABLED(CFG_SPI_NOR_FS)) {
		res = spi_nor_add_partition(nor, "optee-fs",
					    QEMU_SPI_NOR_FS_OFFSET,
					    QEMU_SPI_NOR_FS_SIZE, NULL);
		if (res)
			return res;
	}

	if (IS_ENABLED(CFG_SPI_NOR_EMBEDDED_TEST) &&
	    IS_ENABLED(CFG_SPI_NOR_FS)) {
		res = spi_nor_add_partition(nor, "spinor-fs-test",
					    QEMU_SPI_NOR_FS_TEST_OFFSET,
					    QEMU_SPI_NOR_FS_TEST_SIZE, NULL);
		if (res)
			return res;
	}

	if (IS_ENABLED(CFG_SPI_NOR_EMBEDDED_TEST))
		res = spi_nor_add_partition(nor, "spi-nor-test",
					    QEMU_SPI_NOR_TEST_OFFSET,
					    QEMU_SPI_NOR_TEST_SIZE, NULL);

	return res;
}

/*
 * QEMU adds the controller only with secure-spi=on, and accessing it
 * otherwise aborts: look for its node, secure-status = "okay", in the DT
 * QEMU passes.
 */
static bool secure_spi_present(void)
{
	const void *fdt = get_external_dt();
	int offs = -1;

	if (!fdt)
		return false;

	while (true) {
		offs = fdt_node_offset_by_compatible(fdt, offs, "arm,pl022");
		if (offs < 0)
			return false;
		if (fdt_reg_base_address(fdt, offs) == QEMU_SPI_BASE &&
		    (fdt_get_status(fdt, offs) & DT_STATUS_OK_SEC))
			return true;
	}
}

static TEE_Result qemu_spi_nor_init(void)
{
	struct spi_mem *mem = NULL;
	struct spi_nor *nor = NULL;
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!secure_spi_present()) {
		IMSG("QEMU SPI-NOR: no secure SPI controller (secure-spi=on)");
		return TEE_SUCCESS;
	}

	pl061_init(&gpio);
	pl061_register(core_mmu_get_va(QEMU_SPI_GPIO_BASE, MEM_AREA_IO_SEC,
				       PL061_REG_SIZE), 0);

	spi.base = core_mmu_get_va(QEMU_SPI_BASE, MEM_AREA_IO_SEC,
				   PL022_REG_SIZE);
	spi.cs_control = PL022_CS_CTRL_AUTO_GPIO;
	spi.cs_data.gpio_data.chip = &gpio.chip;
	spi.cs_data.gpio_data.pin_num = QEMU_SPI_CS_PIN;
	spi.clk_hz = QEMU_SPI_CLK_HZ;
	spi.speed_hz = QEMU_SPI_SPEED_HZ;
	spi.mode = SPI_MODE0;
	spi.data_size_bits = 8;
	pl022_init(&spi);
	spi.chip.ops->configure(&spi.chip);

	res = spi_mem_legacy_get_dev(&spi.chip, &mem);
	if (res)
		return res;

	res = spi_nor_probe(mem, &nor);
	if (res) {
		EMSG("QEMU SPI-NOR: no flash found");
		spi_mem_legacy_free_dev(mem);
		return res;
	}

	return add_partitions(nor);
}

driver_init(qemu_spi_nor_init);
