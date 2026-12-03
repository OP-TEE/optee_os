// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <io.h>

#include "pas_dtb.h"

#define DTB_CONFIG_0_REG	0x60
#define DTB_CONFIG_1_REG	0x64
#define DTB_CONFIG_2_REG	0x68
#define DTB_CONFIG_3_REG	0x6c
#define DTB_CONFIG_5_REG	0x74

TEE_Result qcom_pas_program_dtb(vaddr_t pub,
				const struct qcom_pas_data *data)
{
	if (!data->fw_base || !data->fw_size)
		return TEE_ERROR_BAD_PARAMETERS;

	io_write32(pub + DTB_CONFIG_0_REG, (uint32_t)data->fw_base);
	io_write32(pub + DTB_CONFIG_1_REG, (uint32_t)(data->fw_base >> 32));
	io_write32(pub + DTB_CONFIG_2_REG, DTB_CHIP_FAMILY_ID);
	io_write32(pub + DTB_CONFIG_3_REG, DTB_VERSION);
	io_write32(pub + DTB_CONFIG_5_REG, (uint32_t)data->fw_size);
	dsb();

	return TEE_SUCCESS;
}
