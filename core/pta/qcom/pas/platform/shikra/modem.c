// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <arm.h>
#include <drivers/clk_qcom.h>
#include <drivers/qcom_qdsp6ss.h>
#include <io.h>
#include <platform_config.h>
#include <stdint.h>

#include "modem.h"

static TEE_Result modem_fw_start(struct qcom_pas_data *data)
{
	vaddr_t base = io_pa_or_va(&data->base, data->size);

	if (!base)
		return TEE_ERROR_GENERIC;

	/*
	 * Program the firmware entry point. The Q6 is released later, once
	 * its PLL is configured, by qcom_clock_enable_pas_processor().
	 */
	io_write32(base + QDSP6SS_RST_EVB, QDSP6SS_EVB_ADDR(data->fw_base));
	dsb();

	return TEE_SUCCESS;
}

static TEE_Result modem_fw_shutdown(struct qcom_pas_data *data)
{
	return qcom_clock_pas_reset(data->clk_group);
}

const struct qcom_pas_ops modem_ops = {
	.fw_start = modem_fw_start,
	.fw_shutdown = modem_fw_shutdown,
};
