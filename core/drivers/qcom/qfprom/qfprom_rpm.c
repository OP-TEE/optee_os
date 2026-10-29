// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <drivers/qcom/rpm/rpm_client.h>
#include <stdbool.h>
#include <stdint.h>
#include <util.h>

#include "qfprom_rpm.h"

#define QFPROM_RPM_MODE_IPEAK		0
#define QFPROM_RPM_MODE_NPM		1
#define QFPROM_RPM_BYPASS_ALLOWED	0
#define QFPROM_RPM_BYPASS_DISALLOWED	1
#define QFPROM_RPM_TIMEOUT_US		10000

TEE_Result qfprom_rpm_vote_ldo(uint32_t id, uint32_t voltage_uv,
			       uint32_t current_ma, uint32_t headroom_uv,
			       bool enable)
{
	const uint32_t sw_enable = enable ? 1 : 0;
	const uint32_t mode = enable ? QFPROM_RPM_MODE_NPM :
				      QFPROM_RPM_MODE_IPEAK;
	const uint32_t pin_enable = 0;
	const uint32_t pin_mode = 0;
	const uint32_t voltage = enable ? voltage_uv : 0;
	const uint32_t current = enable ? current_ma : 0;
	const uint32_t headroom = enable ? headroom_uv : 0;
	const uint32_t bypass = enable ? QFPROM_RPM_BYPASS_DISALLOWED :
					 QFPROM_RPM_BYPASS_ALLOWED;
	/* Shikra's rail config sets the corner request to the voltage. */
	const uint32_t corner = enable ? voltage_uv : 0;
	const struct qcom_rpm_kvp kvps[] = {
		{ QCOM_RPM_KEY_SWEN, &sw_enable, sizeof(sw_enable) },
		{ QCOM_RPM_KEY_LSMD, &mode, sizeof(mode) },
		{ QCOM_RPM_KEY_PCEN, &pin_enable, sizeof(pin_enable) },
		{ QCOM_RPM_KEY_PCMD, &pin_mode, sizeof(pin_mode) },
		{ QCOM_RPM_KEY_UV, &voltage, sizeof(voltage) },
		{ QCOM_RPM_KEY_MA, &current, sizeof(current) },
		{ QCOM_RPM_KEY_HR, &headroom, sizeof(headroom) },
		{ QCOM_RPM_KEY_BYPA, &bypass, sizeof(bypass) },
		{ QCOM_RPM_KEY_CORN, &corner, sizeof(corner) },
	};
	uint32_t msg_id = 0;
	TEE_Result ret = TEE_SUCCESS;

	ret = qcom_rpm_post_request(QCOM_RPM_ACTIVE_SET, QCOM_RPM_LDO_A_REQ,
				    id, kvps, ARRAY_SIZE(kvps), &msg_id);
	if (ret)
		return ret;

	return qcom_rpm_barrier(msg_id, QFPROM_RPM_TIMEOUT_US);
}
