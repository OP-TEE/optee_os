// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <inttypes.h>
#include <io.h>
#include <mm/core_memprot.h>
#include <mm/core_mmu.h>
#include <platform_config.h>
#include <resource_table.h>
#include <stdint.h>

#include <drivers/qcom/chipinfo/chipinfo.h>
#include <drivers/qcom/platforminfo/platforminfo.h>

#include "lpass.h"

/* Chip and Platform Info masks */
#define ChipFamilyIdMask                0x0000FFFF
#define ChipIdMask                      0x0000FFFF
#define ChipMinorVersionMask            0x000000FF
#define ChipVersionMask                 0x0000FFFF
#define PlatformTypeMask                0x000000FF
#define PlatformMinorVersionMask        0x000000FF
#define PlatformVersionMask             0x0000FFFF

#define LPASS_QDSP6SS_RST_EVB             0xc00010
#define LPASS_LPASS_EFUSE_Q6SS_EVB_SEL    0x12eb000

/*
 * LPASS_QDSP6SS module base = LPASS_BASE + 0xc00000 = 0x33C00000.
 * LPASS_QDSP6SS_BOOT_PARAMSi = 0x33C00060 + (0x4*i), offsets relative to
 * LPASS_QDSP6SS base. Falls within the LPASS window registered by clock-pas.c.
 */
#define LPASS_QDSP6SS_BASE                (LPASS_BASE + 0xc00000)
#define LPASS_QDSP6SS_SIZE                UL(0x1000)

#define DTB_CONFIG_0_REG                  0x60
#define DTB_CONFIG_1_REG                  0x64
#define DTB_CONFIG_2_REG                  0x68
#define DTB_CONFIG_3_REG                  0x6c
#define DTB_CONFIG_4_REG                  0x70
#define DTB_CONFIG_5_REG                  0x74

static const struct fw_rsc_devmem lpass_mem_res[] = {
	/* Devmem windows to expose are to be decided later. */
};

DEFINE_RESOURCE_TABLE(LPASS, ARRAY_SIZE(lpass_mem_res));

static TEE_Result lpass_fw_start(struct qcom_pas_data *data)
{
	vaddr_t base = io_pa_or_va(&data->base, data->size);

	if (!base)
		return TEE_ERROR_NO_DATA;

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
	/* DTB subsys entry is window-less; map QDSP6SS directly */
	struct io_pa_va iopv = { .pa = LPASS_QDSP6SS_BASE };
	vaddr_t base = io_pa_or_va(&iopv, LPASS_QDSP6SS_SIZE);
	enum chipinfo_family chip_family = chipinfo_get_chip_family();
	enum chipinfo_id chip_id = chipinfo_get_chip_id();
	uint32_t chip_ver = chipinfo_get_chip_version();
	struct platforminfo_info plat_info = { };
	TEE_Result ret = TEE_SUCCESS;
	uint16_t cversion = 0;
	uint16_t pversion = 0;

	if (!data->fw_base || !data->fw_size)
		return TEE_ERROR_BAD_PARAMETERS;

	if (!base)
		return TEE_ERROR_GENERIC;

	ret = platforminfo_get_platform_info(&plat_info);
	if (ret) {
		EMSG("lpass_dtb: failed to get platform info: %#"PRIx32, ret);
		ret = TEE_ERROR_NO_DATA;
	}

	if (chip_family == CHIPINFO_FAMILY_UNKNOWN) {
		EMSG("lpass_dtb: chip family unknown");
		ret = TEE_ERROR_NO_DATA;
	}

	if (chip_id == CHIPINFO_ID_UNKNOWN) {
		EMSG("lpass_dtb: chip id unknown");
		ret = TEE_ERROR_NO_DATA;
	}

	if (chip_ver == CHIPINFO_VERSION_UNKNOWN) {
		EMSG("lpass_dtb: chip version unknown");
		ret = TEE_ERROR_NO_DATA;
	}

	if (plat_info.platform == PLATFORMINFO_TYPE_UNKNOWN ||
	    plat_info.platform >= PLATFORMINFO_NUM_TYPES) {
		EMSG("lpass_dtb: platform type unknown or out of range");
		ret = TEE_ERROR_NO_DATA;
	}

	if (plat_info.version == PLATFORMINFO_VERSION_UNKNOWN) {
		EMSG("lpass_dtb: platform version unavailable");
		ret = TEE_ERROR_NO_DATA;
	}

	cversion = chip_ver >> 16;
	cversion = (cversion << 8) | (chip_ver & ChipMinorVersionMask);

	pversion = plat_info.version >> 16;
	pversion = (pversion << 8) | (plat_info.version & PlatformMinorVersionMask);

	io_write32(base + DTB_CONFIG_0_REG, (uint32_t)data->fw_base);
	io_write32(base + DTB_CONFIG_1_REG, (uint32_t)(data->fw_base >> 32));
	io_write32(base + DTB_CONFIG_2_REG,
		   ((chip_family & ChipFamilyIdMask) << 16) |
		   (chip_id & ChipIdMask));
	io_write32(base + DTB_CONFIG_3_REG, cversion & ChipVersionMask);
	io_write32(base + DTB_CONFIG_4_REG,
		   ((plat_info.platform & PlatformTypeMask) << 24) |
		   ((plat_info.subtype & PlatformTypeMask) << 16) |
		   (pversion & PlatformVersionMask));
	io_write32(base + DTB_CONFIG_5_REG, (uint32_t)data->fw_size);
	dsb();

	return ret;
}

const struct qcom_pas_ops lpass_dtb_ops = {
	.fw_start = lpass_dtb_fw_start,
};
