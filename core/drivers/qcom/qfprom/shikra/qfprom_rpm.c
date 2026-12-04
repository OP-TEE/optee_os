// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <drivers/qcom/rpm/rpm_client.h>
#include <util.h>

#include "qfprom_rpm.h"

/* Shikra's legacy RPM QFPROM rail is ldoa13. */
#define QFPROM_RPM_VREG_ID		13
/* Shikra QFPROM rail vote parameters. */
#define QFPROM_RPM_VOLTAGE_UV		1800000
#define QFPROM_RPM_CURRENT_MA		100
#define QFPROM_RPM_HEADROOM_UV		25
#define QFPROM_RPM_MODE_IPEAK		0
#define QFPROM_RPM_MODE_NPM		1
#define QFPROM_RPM_BYPASS_ALLOWED	0
#define QFPROM_RPM_BYPASS_DISALLOWED	1
#define QFPROM_RPM_TIMEOUT_US		10000

/*
 * Legacy RPM regulator KVPs: swen is software enable; lsmd is LDO mode;
 * pcen/pcmd enable and select pin control; uv is voltage in uV; ma is current
 * in mA; hr is voltage headroom in uV; bypa controls whether bypass is
 * allowed; corn is the corner-level request.
 */
#define QFPROM_RPM_KEY_ENABLE		QCOM_RPM_FOURCC('s', 'w', 'e', 'n')
#define QFPROM_RPM_KEY_MODE		QCOM_RPM_FOURCC('l', 's', 'm', 'd')
#define QFPROM_RPM_KEY_PIN_ENABLE	QCOM_RPM_FOURCC('p', 'c', 'e', 'n')
#define QFPROM_RPM_KEY_PIN_MODE		QCOM_RPM_FOURCC('p', 'c', 'm', 'd')
#define QFPROM_RPM_KEY_VOLTAGE		QCOM_RPM_FOURCC('u', 'v', '\0', '\0')
#define QFPROM_RPM_KEY_CURRENT		QCOM_RPM_FOURCC('m', 'a', '\0', '\0')
#define QFPROM_RPM_KEY_HEADROOM		QCOM_RPM_FOURCC('h', 'r', '\0', '\0')
#define QFPROM_RPM_KEY_BYPASS		QCOM_RPM_FOURCC('b', 'y', 'p', 'a')
#define QFPROM_RPM_KEY_CORNER		QCOM_RPM_FOURCC('c', 'o', 'r', 'n')

static TEE_Result qfprom_rpm_vote(bool enable)
{
	const uint32_t sw_enable = enable ? 1 : 0;
	const uint32_t mode = enable ? QFPROM_RPM_MODE_NPM :
				      QFPROM_RPM_MODE_IPEAK;
	const uint32_t pin_enable = 0;
	const uint32_t pin_mode = 0;
	const uint32_t voltage = enable ? QFPROM_RPM_VOLTAGE_UV : 0;
	const uint32_t current = enable ? QFPROM_RPM_CURRENT_MA : 0;
	const uint32_t headroom = enable ? QFPROM_RPM_HEADROOM_UV : 0;
	const uint32_t bypass = enable ? QFPROM_RPM_BYPASS_DISALLOWED :
					 QFPROM_RPM_BYPASS_ALLOWED;
	const uint32_t corner = enable ? QFPROM_RPM_VOLTAGE_UV : 0;
	const struct qcom_rpm_kvp kvps[] = {
		{ QFPROM_RPM_KEY_ENABLE, &sw_enable, sizeof(sw_enable) },
		{ QFPROM_RPM_KEY_MODE, &mode, sizeof(mode) },
		{ QFPROM_RPM_KEY_PIN_ENABLE, &pin_enable, sizeof(pin_enable) },
		{ QFPROM_RPM_KEY_PIN_MODE, &pin_mode, sizeof(pin_mode) },
		{ QFPROM_RPM_KEY_VOLTAGE, &voltage, sizeof(voltage) },
		{ QFPROM_RPM_KEY_CURRENT, &current, sizeof(current) },
		{ QFPROM_RPM_KEY_HEADROOM, &headroom, sizeof(headroom) },
		{ QFPROM_RPM_KEY_BYPASS, &bypass, sizeof(bypass) },
		{ QFPROM_RPM_KEY_CORNER, &corner, sizeof(corner) },
	};
	uint32_t msg_id = 0;
	TEE_Result ret = TEE_SUCCESS;

	ret = qcom_rpm_post_request(QCOM_RPM_ACTIVE_SET,
				    QCOM_RPM_LDO_A_REQ, QFPROM_RPM_VREG_ID,
				    kvps, ARRAY_SIZE(kvps), &msg_id);
	if (ret)
		return ret;

	return qcom_rpm_barrier(msg_id, QFPROM_RPM_TIMEOUT_US);
}

TEE_Result qfprom_rpm_enable(void)
{
	return qfprom_rpm_vote(true);
}

TEE_Result qfprom_rpm_disable(void)
{
	return qfprom_rpm_vote(false);
}
