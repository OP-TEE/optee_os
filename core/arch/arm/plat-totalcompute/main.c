// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2021, Arm Limited. All rights reserved.
 */

#include <arm.h>
#include <console.h>
#include <drivers/gic.h>
#include <drivers/pl011.h>
#include <initcall.h>
#include <kernel/boot.h>
#include <kernel/misc.h>
#include <kernel/panic.h>

#include <mm/core_mmu.h>
#include <platform_config.h>

#ifdef CFG_MHU_V3_DRIVERS_TEST
#include <stdint.h>
#include <string_ext.h>
#include <tee_api_types.h>
#include <trace.h>
#include <util.h>
#include <drivers/rse_comms.h>
#endif

static struct pl011_data console_data __nex_bss;

register_phys_mem_pgdir(MEM_AREA_IO_SEC, CONSOLE_UART_BASE, PL011_REG_SIZE);
#ifndef CFG_CORE_SEL2_SPMC
register_phys_mem_pgdir(MEM_AREA_IO_SEC, GICD_BASE, GIC_DIST_REG_SIZE);
#endif

register_ddr(DRAM0_BASE, DRAM0_SIZE);
register_ddr(DRAM1_BASE, DRAM1_SIZE);

#ifdef CFG_MHU_V3_DRIVERS
register_phys_mem_pgdir(MEM_AREA_IO_SEC, MHU_TX_BASE, MHU_REG_SIZE);
register_phys_mem_pgdir(MEM_AREA_IO_SEC, MHU_RX_BASE, MHU_REG_SIZE);
#endif

#ifndef CFG_CORE_SEL2_SPMC
void boot_primary_init_intc(void)
{
	gic_init(GIC_BASE + GICC_OFFSET, GIC_BASE + GICC_OFFSET);
}
#endif

void plat_console_init(void)
{
	pl011_init(&console_data, CONSOLE_UART_BASE, CONSOLE_UART_CLK_IN_HZ,
		   CONSOLE_UART_BAUDRATE);
	register_serial_console(&console_data.chip);
}

#ifdef CFG_MHU_V3_DRIVERS_TEST
#define RSE_TEST_HANDLE       0x40000100U
#define RSE_TEST_IPC_CALL     0
#define RSE_TEST_RANDOM_SIZE  32

/* Generated from local TF-A Crypto ABI */
static const uint8_t crypto_request[] = {
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

static TEE_Result rse_call_test(void)
{
	TEE_Result res = TEE_SUCCESS;
	int32_t psa_status = -1;
	uint8_t random[RSE_TEST_RANDOM_SIZE] __aligned(4) = { 0 };
	size_t len = sizeof(random);

	IMSG("================================");
	IMSG("OP-TEE<-> RSE TEST START");
	IMSG("Crypto request size=%zu", sizeof(crypto_request));

	res = rse_comms_init(MHU_TX_BASE, MHU_RX_BASE, MHU_REG_SIZE);
	if (res) {
		EMSG("RSE communication init failed: %#x", res);
		goto out;
	}

	res = rse_psa_call(RSE_TEST_HANDLE,
			   RSE_TEST_IPC_CALL,
			   crypto_request,
			   sizeof(crypto_request),
			   random, &len, &psa_status);
	if (res != TEE_SUCCESS) {
		EMSG("RSE transport failed: %#x", res);
		goto out;
	}

	if (psa_status != 0) {
		EMSG("RSE Crypto service failed: %d", psa_status);
		res = TEE_ERROR_GENERIC;
		goto out;
	}

	if (len != RSE_TEST_RANDOM_SIZE) {
		EMSG("RSE unexpected random size: %zu", len);
		res = TEE_ERROR_GENERIC;
		goto out;
	}

	IMSG("RSE communication test passed (%zu random bytes)", len);
out:
	memzero_explicit(random, sizeof(random));

	IMSG("================================");

	return res;
}
driver_init_late(rse_call_test);
#endif /* CFG_MHU_V3_DRIVERS_TEST */
