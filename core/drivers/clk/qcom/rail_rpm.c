// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <drivers/clk_qcom.h>
#include <drivers/qcom/rpm/rpm_client.h>
#include <string.h>
#include <tee_api_types.h>
#include <util.h>

#include "clk_cfg.h"
#include "rail_vote.h"

#define RPM_RAIL_TIMEOUT_US	10000
#define RPM_CLK_TIMEOUT_US	10000

#define RPM_RAIL_RWCX_ID	0

static const uint16_t rpm_rail_corners[] = {
	RAIL_VOLTAGE_LEVEL_LOW_SVS,
	RAIL_VOLTAGE_LEVEL_SVS,
	RAIL_VOLTAGE_LEVEL_NOM,
};

static struct rpm_rail {
	uint16_t applied_corner;
} rpm_rail;

TEE_Result rail_vote_backend_corner_to_idx(uint16_t corner, size_t *idx)
{
	size_t i = 0;

	for (i = 0; i < ARRAY_SIZE(rpm_rail_corners); i++) {
		if (rpm_rail_corners[i] == corner) {
			*idx = i;
			return TEE_SUCCESS;
		}
	}

	return TEE_ERROR_BAD_PARAMETERS;
}

uint16_t rail_vote_backend_idx_to_corner(size_t idx)
{
	return rpm_rail_corners[idx];
}

uint16_t rail_vote_backend_empty_corner(void)
{
	return RAIL_VOLTAGE_LEVEL_OFF;
}

TEE_Result rail_vote_backend_apply(uint16_t corner)
{
	uint32_t vlvl = corner;
	struct qcom_rpm_kvp kvp = {
		.key = QCOM_RPM_KEY_VLVL,
		.data = &vlvl,
		.len = sizeof(vlvl),
	};
	uint32_t msg_id = 0;
	TEE_Result res = TEE_SUCCESS;

	if (corner == rpm_rail.applied_corner)
		return TEE_SUCCESS;

	res = qcom_rpm_post_request(QCOM_RPM_ACTIVE_SET, QCOM_RPM_RWCX_REQ,
				    RPM_RAIL_RWCX_ID, &kvp, 1, &msg_id);
	if (res)
		return res;

	res = qcom_rpm_barrier(msg_id, RPM_RAIL_TIMEOUT_US);
	if (!res)
		rpm_rail.applied_corner = corner;

	return res;
}

TEE_Result rail_vote_backend_init(size_t *num_corners)
{
	*num_corners = ARRAY_SIZE(rpm_rail_corners);

	return TEE_SUCCESS;
}

TEE_Result qcom_clk_rpm_get_id(const char *name,
			       const struct qcom_clk_rpm_resource **id)
{
	const struct clk_cfg *cfg = clk_get_cfg();
	size_t i = 0;

	if (!name || !id || !cfg || !cfg->rpm_resources)
		return TEE_ERROR_BAD_PARAMETERS;

	for (i = 0; i < cfg->n_rpm_resources; i++) {
		const struct qcom_clk_rpm_resource *rpm =
			cfg->rpm_resources + i;

		if (!strcmp(name, rpm->name)) {
			*id = rpm;
			return TEE_SUCCESS;
		}
	}

	return TEE_ERROR_ITEM_NOT_FOUND;
}

TEE_Result qcom_clk_rpm_request(const struct qcom_clk_rpm_resource *id,
				uint32_t request)
{
	uint32_t msg_id = 0;
	struct qcom_rpm_kvp kvp = { };
	TEE_Result res = TEE_SUCCESS;

	if (!id)
		return TEE_ERROR_BAD_PARAMETERS;

	kvp.key = id->key;
	kvp.data = &request;
	kvp.len = sizeof(request);

	/* Secure clock clients only need the active-set RPM vote to persist. */
	res = qcom_rpm_post_request(QCOM_RPM_ACTIVE_SET, id->resource,
				    id->id, &kvp, 1, &msg_id);
	if (res)
		return res;

	return qcom_rpm_barrier(msg_id, RPM_CLK_TIMEOUT_US);
}
