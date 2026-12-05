// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright 2026 NXP
 */

#include <drivers/rpmi_channel.h>
#include <rpmi.h>
#include <sys/queue.h>
#include <tee_api_types.h>

static SLIST_HEAD(, rpmi_channel) rpmi_channels =
	SLIST_HEAD_INITIALIZER(rpmi_channels);

TEE_Result rpmi_channel_register(struct rpmi_channel *chan)
{
	struct rpmi_channel *prev = NULL;
	struct rpmi_channel *c = NULL;

	if (!chan || !chan->ops || !chan->ops->send_with_response)
		return TEE_ERROR_BAD_PARAMETERS;

	/* Keep the channels sorted by increasing identifier */
	SLIST_FOREACH(c, &rpmi_channels, link) {
		if (c->id > chan->id)
			break;
		if (c->id == chan->id &&
		    c->servicegroup_id == chan->servicegroup_id)
			return TEE_ERROR_BAD_STATE;
		prev = c;
	}

	if (prev)
		SLIST_INSERT_AFTER(prev, chan, link);
	else
		SLIST_INSERT_HEAD(&rpmi_channels, chan, link);

	return TEE_SUCCESS;
}

struct rpmi_channel *rpmi_channel_find(uint16_t servicegroup_id, size_t index)
{
	struct rpmi_channel *chan = NULL;

	SLIST_FOREACH(chan, &rpmi_channels, link) {
		if (chan->servicegroup_id != servicegroup_id)
			continue;
		if (!index)
			return chan;
		index--;
	}

	return NULL;
}

TEE_Result rpmi_channel_send_with_response(struct rpmi_channel *chan,
					   uint32_t service_id,
					   const void *req, size_t req_len,
					   void *resp, size_t max_resp_len,
					   size_t *resp_len)
{
	if (!chan || !resp_len || (!req && req_len) ||
	    (!resp && max_resp_len))
		return TEE_ERROR_BAD_PARAMETERS;

	if (req_len > chan->max_msg_len)
		return TEE_ERROR_BAD_PARAMETERS;

	return chan->ops->send_with_response(chan, service_id, req, req_len,
					     resp, max_resp_len, resp_len);
}

TEE_Result rpmi_status_to_tee_result(int32_t status)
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
