// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <io.h>
#include <mm/core_memprot.h>
#include <mm/core_mmu.h>
#include <platform_config.h>
#include <resource_table.h>
#include <stdint.h>

#include "dtb_chip_id.h"
#include "lpass.h"

#define LPASS_QDSP6SS_RST_EVB             0xc00010
#define LPASS_LPASS_EFUSE_Q6SS_EVB_SEL    0x12eb000

/*
 * DTB info is passed to the Q6 through LPASS_QDSP6SS_BOOT_PARAMS0..5, in the
 * LPASS QDSP6SS block. It lies inside the LPASS window mapped by
 * cacao/clock-pas.c, so io_pa_or_va() can resolve it.
 */
#define LPASS_DTB_BASE                    (LPASS_BASE + 0xc00000)
#define LPASS_DTB_SIZE                    UL(0x1000)

#define DTB_CONFIG_0_REG                  0x60
#define DTB_CONFIG_1_REG                  0x64
#define DTB_CONFIG_2_REG                  0x68
#define DTB_CONFIG_3_REG                  0x6c
#define DTB_CONFIG_5_REG                  0x74

static const struct fw_rsc_devmem lpass_mem_res[] = {
	/* Devmem windows to expose are to be decided later. */
};

DEFINE_RESOURCE_TABLE(LPASS, ARRAY_SIZE(lpass_mem_res));

static TEE_Result lpass_fw_start(struct qcom_pas_data *data)
{
	vaddr_t base = io_pa_or_va(&data->base, data->size);

	if (!base)
		return TEE_ERROR_GENERIC;

	io_write32(base + LPASS_QDSP6SS_RST_EVB, data->fw_base >> 4);
	io_write32(base + LPASS_LPASS_EFUSE_Q6SS_EVB_SEL, 0);
	dsb();

	return TEE_SUCCESS;
}

static TEE_Result lpass_fw_shutdown(struct qcom_pas_data *data)
{
	return qcom_clock_pas_reset(data->clk_group);
}

static TEE_Result lpass_get_resource_table(struct resource_table *rt,
					   size_t *rt_size)
{
	const struct fw_rsc_hdr header = {
		.type = RSC_DEVMEM,
	};
	static struct resource_table table = {
		.ver = 1,
		.num = LPASS_NUM_MEM_RESOURCES,
	};

	return get_mem_rsc(rt, rt_size, &table, &header, lpass_mem_res,
			   LPASS_RESOURCE_TABLE_HEADER_SIZE,
			   LPASS_RESOURCE_TABLE_SIZE);
}

const struct qcom_pas_ops lpass_ops = {
	.fw_start = lpass_fw_start,
	.fw_shutdown = lpass_fw_shutdown,
	.get_resource_table = lpass_get_resource_table,
};

static TEE_Result lpass_dtb_fw_start(struct qcom_pas_data *data)
{
	struct io_pa_va iopv = { .pa = LPASS_DTB_BASE };
	vaddr_t base = io_pa_or_va(&iopv, LPASS_DTB_SIZE);

	if (!data->fw_base || !data->fw_size)
		return TEE_ERROR_BAD_PARAMETERS;

	if (!base)
		return TEE_ERROR_GENERIC;

	io_write32(base + DTB_CONFIG_0_REG, (uint32_t)data->fw_base);
	io_write32(base + DTB_CONFIG_1_REG, (uint32_t)(data->fw_base >> 32));
	io_write32(base + DTB_CONFIG_2_REG, DTB_CHIP_FAMILY_ID);
	io_write32(base + DTB_CONFIG_3_REG, DTB_VERSION);
	io_write32(base + DTB_CONFIG_5_REG, (uint32_t)data->fw_size);
	dsb();

	return TEE_SUCCESS;
}

const struct qcom_pas_ops lpass_dtb_ops = {
	.fw_start = lpass_dtb_fw_start,
};
