// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright 2026 NXP
 */

#include <drivers/rpmi_channel.h>
#include <drivers/rpmi_reqfwd.h>
#include <initcall.h>
#include <inttypes.h>
#include <kernel/misc.h>
#include <kernel/thread.h>
#include <rpmi.h>
#include <stdlib.h>
#include <string.h>
#include <trace.h>
#include <util.h>

/* Largest RPMI message: the header and the data its datalen can describe */
#define REQFWD_MSG_MAX_LEN	(sizeof(struct rpmi_message_header) + \
				 UINT16_MAX)

/*
 * A single channel serves all the harts. With one channel per hart, the
 * channels sorted by increasing identifier follow the core positions.
 */
static struct rpmi_channel *reqfwd_channels[CFG_TEE_CORE_NB_CORE];
static size_t reqfwd_channel_count;

static SLIST_HEAD(, rpmi_reqfwd_handler) reqfwd_handlers =
	SLIST_HEAD_INITIALIZER(reqfwd_handlers);

/* Channel of the calling hart, to be called with exceptions masked */
static struct rpmi_channel *reqfwd_get_channel(void)
{
	size_t pos = get_core_pos();

	if (reqfwd_channel_count == 1)
		return reqfwd_channels[0];
	if (pos < reqfwd_channel_count)
		return reqfwd_channels[pos];

	return NULL;
}

/*
 * Call a service of the REQUEST_FORWARD service group. On success @resp
 * holds at least @min_resp_len bytes and starts with RPMI_SUCCESS.
 */
static TEE_Result reqfwd_call(struct rpmi_channel *chan, uint32_t service_id,
			      const void *req, size_t req_len, void *resp,
			      size_t max_resp_len, size_t min_resp_len,
			      size_t *resp_len)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	int32_t status = 0;
	size_t len = 0;

	res = rpmi_channel_send_with_response(chan, service_id, req, req_len,
					      resp, max_resp_len, &len);
	if (res)
		return res;

	if (len < sizeof(status))
		return TEE_ERROR_COMMUNICATION;
	memcpy(&status, resp, sizeof(status));
	if (status)
		return rpmi_status_to_tee_result(status);

	if (len < min_resp_len)
		return TEE_ERROR_COMMUNICATION;
	if (resp_len)
		*resp_len = len;

	return TEE_SUCCESS;
}

TEE_Result rpmi_reqfwd_register_handler(struct rpmi_reqfwd_handler *handler)
{
	struct rpmi_reqfwd_handler *h = NULL;

	if (!handler || !handler->handle)
		return TEE_ERROR_BAD_PARAMETERS;

	SLIST_FOREACH(h, &reqfwd_handlers, link)
		if (h->servicegroup_id == handler->servicegroup_id)
			return TEE_ERROR_BAD_STATE;

	SLIST_INSERT_HEAD(&reqfwd_handlers, handler, link);

	return TEE_SUCCESS;
}

static TEE_Result reqfwd_retrieve_message(struct rpmi_channel *chan,
					  struct rpmi_message **msg,
					  size_t *msg_len)
{
	struct rpmi_reqfwd_retrieve_current_message_resp *resp = NULL;
	struct rpmi_reqfwd_retrieve_current_message_req req = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	size_t resp_len = 0;
	size_t total = 0;
	uint8_t *buf = NULL;

	resp = malloc(chan->max_msg_len);
	if (!resp)
		return TEE_ERROR_OUT_OF_MEMORY;

	do {
		res = reqfwd_call(chan,
				  RPMI_REQFWD_SRV_RETRIEVE_CURRENT_MESSAGE,
				  &req, sizeof(req), resp, chan->max_msg_len,
				  sizeof(*resp), &resp_len);
		if (res)
			goto out;

		res = TEE_ERROR_COMMUNICATION;
		if (!resp->returned ||
		    resp->returned > resp_len - sizeof(*resp) ||
		    resp->returned > REQFWD_MSG_MAX_LEN ||
		    resp->remaining > REQFWD_MSG_MAX_LEN - resp->returned)
			goto out;

		if (!buf) {
			total = resp->returned + resp->remaining;
			if (total < sizeof(struct rpmi_message_header))
				goto out;
			buf = malloc(total);
			if (!buf) {
				res = TEE_ERROR_OUT_OF_MEMORY;
				goto out;
			}
		}

		/* The size of the current message must not change */
		if (resp->returned + resp->remaining !=
		    total - req.start_index)
			goto out;

		memcpy(buf + req.start_index, resp->request_message,
		       resp->returned);
		req.start_index += resp->returned;
	} while (resp->remaining);

	*msg = (struct rpmi_message *)buf;
	*msg_len = total;
	buf = NULL;
	res = TEE_SUCCESS;
out:
	free(buf);
	free(resp);

	return res;
}

static TEE_Result reqfwd_complete_message(struct rpmi_channel *chan,
					  const void *resp, size_t resp_len,
					  uint32_t *num_messages)
{
	struct rpmi_reqfwd_complete_current_message_resp rsp = { };
	TEE_Result res = TEE_ERROR_GENERIC;

	res = reqfwd_call(chan, RPMI_REQFWD_SRV_COMPLETE_CURRENT_MESSAGE,
			  resp, resp_len, &rsp, sizeof(rsp), sizeof(rsp),
			  NULL);
	if (!res && num_messages)
		*num_messages = rsp.num_messages;

	return res;
}

static struct rpmi_reqfwd_handler *reqfwd_find_handler(uint16_t servicegroup_id)
{
	struct rpmi_reqfwd_handler *h = NULL;

	SLIST_FOREACH(h, &reqfwd_handlers, link)
		if (h->servicegroup_id == servicegroup_id)
			return h;

	return NULL;
}

static TEE_Result reqfwd_process_message(struct rpmi_channel *chan,
					 uint32_t *num_messages)
{
	struct rpmi_reqfwd_handler *handler = NULL;
	TEE_Result res = TEE_ERROR_GENERIC;
	struct rpmi_message *msg = NULL;
	int32_t status = RPMI_ERR_NOTSUPP;
	size_t resp_len = 0;
	size_t msg_len = 0;
	void *resp = NULL;

	resp = calloc(1, chan->max_msg_len);
	if (!resp)
		return TEE_ERROR_OUT_OF_MEMORY;

	res = reqfwd_retrieve_message(chan, &msg, &msg_len);
	if (res)
		goto out;

	resp_len = chan->max_msg_len;
	if (msg->header.datalen <= msg_len - sizeof(msg->header))
		handler = reqfwd_find_handler(msg->header.servicegroup_id);
	else
		status = RPMI_ERR_INVALID_PARAM;

	if (handler)
		handler->handle(msg, resp, &resp_len);

	if (!handler || resp_len < sizeof(status) ||
	    resp_len > chan->max_msg_len) {
		if (handler)
			status = RPMI_ERR_FAILED;
		memcpy(resp, &status, sizeof(status));
		resp_len = sizeof(status);
	}

	res = reqfwd_complete_message(chan, resp, resp_len, num_messages);
out:
	free(msg);
	free(resp);

	return res;
}

TEE_Result rpmi_reqfwd_enable_notification(bool enable)
{
	struct rpmi_enable_notification_resp resp = { };
	struct rpmi_enable_notification_req req = {
		.event_id = RPMI_REQFWD_EVENT_NEW_MESSAGE,
		.req_state = RPMI_NOTIFICATION_DISABLE,
	};
	TEE_Result res = TEE_ERROR_NOT_SUPPORTED;
	struct rpmi_channel *chan = NULL;
	uint32_t exceptions = 0;

	if (enable)
		req.req_state = RPMI_NOTIFICATION_ENABLE;

	exceptions = thread_mask_exceptions(THREAD_EXCP_ALL);
	chan = reqfwd_get_channel();
	if (chan)
		res = reqfwd_call(chan, RPMI_REQFWD_SRV_ENABLE_NOTIFICATION,
				  &req, sizeof(req), &resp, sizeof(resp),
				  sizeof(resp), NULL);
	thread_unmask_exceptions(exceptions);

	return res;
}

TEE_Result rpmi_reqfwd_retrieve_message(struct rpmi_message **msg,
					size_t *msg_len)
{
	TEE_Result res = TEE_ERROR_NOT_SUPPORTED;
	struct rpmi_channel *chan = NULL;
	uint32_t exceptions = 0;

	if (!msg || !msg_len)
		return TEE_ERROR_BAD_PARAMETERS;

	exceptions = thread_mask_exceptions(THREAD_EXCP_ALL);
	chan = reqfwd_get_channel();
	if (chan)
		res = reqfwd_retrieve_message(chan, msg, msg_len);
	thread_unmask_exceptions(exceptions);

	return res;
}

TEE_Result rpmi_reqfwd_complete_message(const void *resp, size_t resp_len,
					uint32_t *num_messages)
{
	TEE_Result res = TEE_ERROR_NOT_SUPPORTED;
	struct rpmi_channel *chan = NULL;
	uint32_t exceptions = 0;

	if (!resp || resp_len < sizeof(int32_t))
		return TEE_ERROR_BAD_PARAMETERS;

	exceptions = thread_mask_exceptions(THREAD_EXCP_ALL);
	chan = reqfwd_get_channel();
	if (chan)
		res = reqfwd_complete_message(chan, resp, resp_len,
					      num_messages);
	thread_unmask_exceptions(exceptions);

	return res;
}

TEE_Result rpmi_reqfwd_process_message(uint32_t *num_messages)
{
	TEE_Result res = TEE_ERROR_NOT_SUPPORTED;
	struct rpmi_channel *chan = NULL;
	uint32_t exceptions = 0;

	/*
	 * Stay on this hart from the retrieval to the completion, the
	 * channel and its current message may be specific to the hart.
	 */
	exceptions = thread_mask_exceptions(THREAD_EXCP_ALL);
	chan = reqfwd_get_channel();
	if (chan)
		res = reqfwd_process_message(chan, num_messages);
	thread_unmask_exceptions(exceptions);

	return res;
}

static bool reqfwd_channel_is_usable(struct rpmi_channel *chan)
{
	return chan->spec_version >= RPMI_VERSION(1, 0) &&
	       chan->servicegroup_version >= RPMI_VERSION(1, 0) &&
	       chan->max_msg_len >
	       sizeof(struct rpmi_reqfwd_retrieve_current_message_resp);
}

static TEE_Result rpmi_reqfwd_init(void)
{
	struct rpmi_channel *chan = NULL;
	size_t n = 0;

	for (n = 0; n < ARRAY_SIZE(reqfwd_channels); n++) {
		chan = rpmi_channel_find(RPMI_SRVGRP_REQUEST_FORWARD, n);
		if (!chan)
			break;

		if (!reqfwd_channel_is_usable(chan)) {
			EMSG("Unusable RPMI REQUEST_FORWARD channel %#"PRIx32,
			     chan->id);
			return TEE_SUCCESS;
		}

		reqfwd_channels[n] = chan;
	}

	if (!n) {
		DMSG("No RPMI REQUEST_FORWARD channel");
		return TEE_SUCCESS;
	}

	reqfwd_channel_count = n;
	IMSG("RPMI REQUEST_FORWARD: %zu channel(s)", n);

	return TEE_SUCCESS;
}

driver_init(rpmi_reqfwd_init);
