// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <drivers/qcom/clk/clk_pas.h>
#include <drivers/qcom_qdsp6ss.h>
#include <io.h>
#include <platform_config.h>
#include <stdint.h>

#include "lpass.h"

#define LPASS_QDSP6SS			0xc00000
#define LPASS_EFUSE_Q6SS_EVB_SEL	0x12eb000

static TEE_Result lpass_fw_start(struct qcom_pas_data *data)
{
	vaddr_t base = QCOM_IO_VA(data->base.pa, data->size);

	if (!base)
		return TEE_ERROR_GENERIC;

	io_write32(base + LPASS_QDSP6SS + QDSP6SS_RST_EVB, data->fw_base >> 8);
	io_write32(base + LPASS_EFUSE_Q6SS_EVB_SEL, 0);
	dsb();

	return TEE_SUCCESS;
}

const struct qcom_pas_ops lpass_ops = {
	.fw_start = lpass_fw_start,
};
