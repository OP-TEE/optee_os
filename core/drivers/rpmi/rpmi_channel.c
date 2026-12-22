// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright 2026 NXP
 */

#include <drivers/rpmi.h>
#include <drivers/rpmi_channel.h>
#include <inttypes.h>
#include <io.h>
#include <scattered_array.h>
#include <stdbool.h>
#include <tee_api_types.h>
#include <trace.h>

static TEE_Result rpmi_status_to_tee_result(int32_t status)
{
	switch (status) {
	case RPMI_SUCCESS:
		return TEE_SUCCESS;
	case RPMI_ERR_NOTSUPP:
		return TEE_ERROR_NOT_SUPPORTED;
	case RPMI_ERR_INVALID_PARAM:
	case RPMI_ERR_INVALID_ADDR:
	case RPMI_ERR_BAD_RANGE:
		return TEE_ERROR_BAD_PARAMETERS;
	case RPMI_ERR_DENIED:
		return TEE_ERROR_ACCESS_DENIED;
	case RPMI_ERR_BUSY:
		return TEE_ERROR_BUSY;
	case RPMI_ERR_ALREADY:
	case RPMI_ERR_INVALID_STATE:
		return TEE_ERROR_BAD_STATE;
	case RPMI_ERR_TIMEOUT:
		return TEE_ERROR_TIMEOUT;
	case RPMI_ERR_IO:
		return TEE_ERROR_COMMUNICATION;
	case RPMI_ERR_NO_DATA:
		return TEE_ERROR_NO_DATA;
	default:
		return TEE_ERROR_GENERIC;
	}
}

TEE_Result rpmi_channel_register(struct rpmi_channel *chan)
{
	const struct rpmi_driver *drv = NULL;
	TEE_Result res = TEE_ERROR_GENERIC;
	bool bound = false;

	if (!chan || !chan->ops || !chan->ops->send_with_response)
		return TEE_ERROR_BAD_PARAMETERS;

	SCATTERED_ARRAY_FOREACH(drv, rpmi_drivers, struct rpmi_driver) {
		if (drv->servicegroup_id != chan->servicegroup_id)
			continue;

		res = drv->probe(chan);
		if (res)
			EMSG("Failed to probe RPMI driver %s: %#"PRIx32,
			     drv->name, res);
		else
			bound = true;
	}

	if (!bound)
		return TEE_ERROR_ITEM_NOT_FOUND;

	return TEE_SUCCESS;
}

TEE_Result rpmi_channel_call(struct rpmi_channel *chan, uint32_t service_id,
			     const void *req, size_t req_len, void *resp,
			     size_t max_resp_len, size_t min_resp_len,
			     size_t *resp_len)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	int32_t status = 0;
	size_t len = 0;

	if (!chan || (!req && req_len) || req_len > chan->max_data_len ||
	    !resp || max_resp_len < sizeof(status) ||
	    min_resp_len > max_resp_len)
		return TEE_ERROR_BAD_PARAMETERS;

	res = chan->ops->send_with_response(chan, service_id, req, req_len,
					    resp, max_resp_len, &len);
	if (res)
		return res;

	if (len < sizeof(status) || len > max_resp_len)
		return TEE_ERROR_COMMUNICATION;

	status = get_unaligned_le32(resp);
	if (status)
		return rpmi_status_to_tee_result(status);

	if (len < min_resp_len)
		return TEE_ERROR_COMMUNICATION;

	if (resp_len)
		*resp_len = len;

	return TEE_SUCCESS;
}
