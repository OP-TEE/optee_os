// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright 2026 NXP
 */

#include <assert.h>
#include <drivers/rpmi.h>
#include <drivers/rpmi_channel.h>
#include <drivers/rpmi_reqfwd.h>
#include <kernel/misc.h>
#include <kernel/thread.h>
#include <stdlib.h>
#include <string.h>
#include <tee_api_types.h>
#include <trace.h>
#include <util.h>

#include "rpmi_reqfwd_private.h"

/*
 * Largest RPMI message: the header and the largest data, a multiple of
 * 4 bytes, the datalen of the header can describe
 */
#define REQFWD_MSG_MAX_SIZE	(sizeof(struct rpmi_message_header) + \
				 ROUNDDOWN(UINT16_MAX, sizeof(uint32_t)))

static struct rpmi_channel *reqfwd_chan;

/* Buffer of each hart for the response to RETRIEVE_CURRENT_MESSAGE */
static void *reqfwd_resp_bufs[CFG_TEE_CORE_NB_CORE];

/* Response buffer of the calling hart, to be called with exceptions masked */
static void *reqfwd_get_resp_buf(void)
{
	assert((thread_get_exceptions() & THREAD_EXCP_ALL) == THREAD_EXCP_ALL);

	return reqfwd_resp_bufs[get_core_pos()];
}

TEE_Result rpmi_reqfwd_retrieve_message(struct rpmi_message *msg,
					size_t msg_size, size_t *msg_len)
{
	struct rpmi_reqfwd_retrieve_current_message_resp *resp = NULL;
	struct rpmi_reqfwd_retrieve_current_message_req req = { };
	struct rpmi_channel *chan = reqfwd_chan;
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t exceptions = 0;
	size_t resp_len = 0;
	size_t total = 0;

	if (!msg || !msg_len)
		return TEE_ERROR_BAD_PARAMETERS;

	*msg_len = 0;

	if (!chan)
		return TEE_ERROR_NOT_SUPPORTED;

	/* The parts of a message are to be retrieved on the same hart */
	exceptions = thread_mask_exceptions(THREAD_EXCP_ALL);
	resp = reqfwd_get_resp_buf();

	do {
		res = rpmi_channel_call(chan,
					RPMI_REQFWD_RETRIEVE_CURRENT_MESSAGE,
					&req, sizeof(req), resp,
					chan->max_data_len, sizeof(*resp),
					&resp_len);
		if (res)
			goto out;

		res = TEE_ERROR_COMMUNICATION;
		if (!resp->returned ||
		    resp->returned > resp_len - sizeof(*resp) ||
		    resp->returned > REQFWD_MSG_MAX_SIZE ||
		    resp->remaining > REQFWD_MSG_MAX_SIZE - resp->returned)
			goto out;

		if (!req.start_index) {
			total = resp->returned + resp->remaining;
			if (total < sizeof(msg->header))
				goto out;

			if (total > msg_size) {
				*msg_len = total;
				res = TEE_ERROR_SHORT_BUFFER;
				goto out;
			}
		}

		/* The size of the current message must not change */
		if (resp->returned + resp->remaining !=
		    total - req.start_index)
			goto out;

		memcpy((uint8_t *)msg + req.start_index, resp->request_message,
		       resp->returned);
		req.start_index += resp->returned;
	} while (resp->remaining);

	/*
	 * The data the header describes must be part of the message, and
	 * its size a multiple of 4 bytes.
	 */
	if (!IS_ALIGNED(msg->header.datalen, sizeof(uint32_t)) ||
	    msg->header.datalen > total - sizeof(msg->header)) {
		res = TEE_ERROR_BAD_FORMAT;
		goto out;
	}

	*msg_len = total;
	res = TEE_SUCCESS;
out:
	thread_unmask_exceptions(exceptions);

	return res;
}

TEE_Result rpmi_reqfwd_complete_message(const void *resp, size_t resp_len,
					uint32_t *num_messages)
{
	struct rpmi_reqfwd_complete_current_message_resp rsp = { };
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!resp || resp_len < sizeof(uint32_t) ||
	    !IS_ALIGNED(resp_len, sizeof(uint32_t)))
		return TEE_ERROR_BAD_PARAMETERS;

	if (!reqfwd_chan)
		return TEE_ERROR_NOT_SUPPORTED;

	res = rpmi_channel_call(reqfwd_chan,
				RPMI_REQFWD_COMPLETE_CURRENT_MESSAGE, resp,
				resp_len, &rsp, sizeof(rsp), sizeof(rsp), NULL);
	if (res)
		return res;

	if (num_messages)
		*num_messages = rsp.num_messages;

	return TEE_SUCCESS;
}

static TEE_Result reqfwd_probe(struct rpmi_channel *chan)
{
	size_t n = 0;

	/* A single channel reaches the service group */
	if (reqfwd_chan)
		return TEE_ERROR_BAD_STATE;

	/*
	 * The channel must implement version 1.0 of the RPMI specification
	 * and of the service group, and its messages must be large enough
	 * for a response to carry a part of a forwarded message.
	 */
	if (chan->spec_version < RPMI_VERSION(1, 0) ||
	    chan->servicegroup_version < RPMI_VERSION(1, 0) ||
	    chan->max_data_len <=
	    sizeof(struct rpmi_reqfwd_retrieve_current_message_resp))
		return TEE_ERROR_NOT_SUPPORTED;

	for (n = 0; n < ARRAY_SIZE(reqfwd_resp_bufs); n++) {
		reqfwd_resp_bufs[n] = calloc(1, chan->max_data_len);
		if (!reqfwd_resp_bufs[n])
			goto err;
	}

	reqfwd_chan = chan;
	DMSG("RPMI REQUEST_FORWARD: up to %zu bytes of data per message",
	     chan->max_data_len);

	return TEE_SUCCESS;
err:
	while (n--) {
		free(reqfwd_resp_bufs[n]);
		reqfwd_resp_bufs[n] = NULL;
	}

	return TEE_ERROR_OUT_OF_MEMORY;
}

DEFINE_RPMI_DRIVER(rpmi_reqfwd) = {
	.name = "rpmi-reqfwd",
	.servicegroup_id = RPMI_SRVGRP_REQUEST_FORWARD,
	.probe = reqfwd_probe,
};
