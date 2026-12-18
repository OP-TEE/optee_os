// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright 2025-2026 NXP
 */

#include <drivers/rpmi.h>
#include <drivers/rpmi_channel.h>
#include <initcall.h>
#include <inttypes.h>
#include <kernel/misc.h>
#include <kernel/thread.h>
#include <riscv.h>
#include <sbi.h>
#include <sbi_mpxy.h>
#include <sbi_mpxy_rpmi.h>
#include <stdlib.h>
#include <string.h>
#include <tee_api_types.h>
#include <trace.h>
#include <util.h>

/*
 * struct mpxy_rpmi_channel - RPMI channel carried by the SBI MPXY extension
 * @chan:   RPMI channel registered for the service group
 * @mpxy:   MPXY channel the harts share or, by core position, the MPXY
 *          channel of each hart
 * @count:  Number of MPXY channels in @mpxy
 */
struct mpxy_rpmi_channel {
	struct rpmi_channel chan;
	struct sbi_mpxy_rpmi_channel *mpxy[CFG_TEE_CORE_NB_CORE];
	size_t count;
};

struct sbi_mpxy_rpmi_context *sbi_mpxy_rpmi_ctx;

/**
 * @brief Probes available MPXY channels supporting the RPMI protocol.
 *
 * This function initializes the global RPMI context by identifying available
 * MPXY channels with the RPMI protocol, reading their attributes, and
 * allocating memory for handling notifications. The result is stored in a
 * global context (sbi_mpxy_rpmi_ctx). If probing fails, the context is set to
 * NULL.
 */
void sbi_mpxy_rpmi_probe_channels(void)
{
	struct sbi_mpxy_rpmi_channel *channel = NULL;
	uint32_t *channel_ids = NULL;
	unsigned long mpxy_shmem_size = 0;
	uint32_t valid_channels = 0;
	uint32_t i = 0;
	int ret = 0;
	uint32_t channel_id = 0;

	if (sbi_mpxy_rpmi_ctx) {
		EMSG("RPMI/MPXY context already initialized");
		return;
	}

	ret = sbi_mpxy_get_shmem_size(&mpxy_shmem_size);
	if (ret) {
		EMSG("Failed to get MPXY shared memory size (ret=%d)", ret);
		goto error;
	}

	sbi_mpxy_rpmi_ctx = calloc(1, sizeof(*sbi_mpxy_rpmi_ctx));
	if (!sbi_mpxy_rpmi_ctx) {
		EMSG("Out of memory for RPMI context");
		goto error;
	}

	ret = sbi_mpxy_get_channel_count(&sbi_mpxy_rpmi_ctx->channel_count);
	if (ret || !sbi_mpxy_rpmi_ctx->channel_count) {
		EMSG("Failed to get MPXY channel count (ret=%d)", ret);
		goto error;
	}

	channel_ids =
		calloc(sbi_mpxy_rpmi_ctx->channel_count, sizeof(*channel_ids));
	if (!channel_ids) {
		EMSG("Failed to allocate channel ID list");
		goto error;
	}

	ret = sbi_mpxy_get_channel_ids(sbi_mpxy_rpmi_ctx->channel_count,
				       channel_ids);
	if (ret) {
		EMSG("Failed to fetch channel IDs (ret=%d)", ret);
		goto error;
	}

	sbi_mpxy_rpmi_ctx->channels =
		calloc(sbi_mpxy_rpmi_ctx->channel_count,
		       sizeof(*sbi_mpxy_rpmi_ctx->channels));
	if (!sbi_mpxy_rpmi_ctx->channels) {
		EMSG("Failed to allocate channel table");
		goto error;
	}

	for (i = 0; i < sbi_mpxy_rpmi_ctx->channel_count; i++) {
		channel_id = channel_ids[i];
		channel = &sbi_mpxy_rpmi_ctx->channels[valid_channels];
		channel->channel_id = channel_id;

		ret = sbi_mpxy_read_attributes(channel_id,
					       SBI_MPXY_ATTR_MSG_PROT_ID,
					       sizeof(channel->attrs) /
						       sizeof(uint32_t),
					       &channel->attrs);
		if (ret) {
			EMSG("Failed to read MPXY attributes for channel %u",
			     channel_id);
			continue;
		}

		if (channel->attrs.msg_proto_id != SBI_MPXY_MSGPROTO_RPMI_ID) {
			DMSG("Channel %u is not RPMI (proto_id=%u), skipping",
			     channel_id, channel->attrs.msg_proto_id);
			continue;
		}

		ret = sbi_mpxy_rpmi_read_attributes(channel);
		if (ret) {
			EMSG("Failed to read RPMI attributes for channel %u",
			     channel_id);
			continue;
		}

		channel->notif = malloc(mpxy_shmem_size);
		if (!channel->notif) {
			EMSG("No memory for channel %u notif buffer",
			     channel_id);
			goto error;
		}

		memset(channel->notif, 0, mpxy_shmem_size);
		valid_channels++;
	}

	free(channel_ids);
	channel_ids = NULL;

	if (!valid_channels) {
		EMSG("No usable RPMI channels found");
		goto error;
	}

	sbi_mpxy_rpmi_ctx->channel_count = valid_channels;
	return;

error:
	if (channel_ids)
		free(channel_ids);

	if (sbi_mpxy_rpmi_ctx) {
		if (sbi_mpxy_rpmi_ctx->channels) {
			for (i = 0; i < valid_channels; i++)
				free(sbi_mpxy_rpmi_ctx->channels[i].notif);
			free(sbi_mpxy_rpmi_ctx->channels);
		}
		free(sbi_mpxy_rpmi_ctx);
		sbi_mpxy_rpmi_ctx = NULL;
	}
}

/**
 * @brief Reads RPMI-specific attributes from a given MPXY channel.
 *
 * This function queries and fills the RPMI-specific attribute structure
 * (rpmi_attrs) for the specified channel using the SBI MPXY interface.
 *
 * @param channel Pointer to the RPMI channel instance to query.
 *
 * @return 0 on success, or a negative SBI error code on failure.
 */
int sbi_mpxy_rpmi_read_attributes(struct sbi_mpxy_rpmi_channel *channel)
{
	return sbi_mpxy_read_attributes(channel->channel_id,
					SBI_MPXY_ATTR_MSGPROTO_ATTR_START,
					sizeof(channel->rpmi_attrs) /
						sizeof(uint32_t),
					&channel->rpmi_attrs);
}

/**
 * @brief Sends a raw RPMI message over an MPXY channel.
 *
 * This function transmits a message to the associated platform microcontroller
 * (PuC) using the given RPMI-enabled MPXY channel.
 *
 * @param channel Pointer to the RPMI channel used for transmission.
 * @param data Pointer to the message payload to send. It must be a
 *             properly initialized RPMI message structure.
 *
 * @return 0 on success, or a negative RPMI or SBI error code on failure.
 */
int sbi_mpxy_rpmi_send_data(struct sbi_mpxy_rpmi_channel *channel, void *data)
{
	struct sbi_mpxy_rpmi_message *message = data;
	int ret = 0;

	if (channel->attrs.msg_proto_id != SBI_MPXY_MSGPROTO_RPMI_ID)
		return RPMI_ERR_NOTSUPP;

	switch (message->type) {
	case SBI_MPXY_RPMI_MSG_TYPE_GET_ATTRIBUTE:
		switch (message->attribute.id) {
		case SBI_MPXY_RPMI_ATTR_SERVICEGROUP_ID:
			message->attribute.value =
				channel->rpmi_attrs.servicegroup_id;
			break;
		case SBI_MPXY_RPMI_ATTR_SERVICEGROUP_VERSION:
			message->attribute.value =
				channel->rpmi_attrs.servicegroup_version;
			break;
		case SBI_MPXY_RPMI_ATTR_IMPLEMENTATION_ID:
			message->attribute.value =
				channel->rpmi_attrs.implementation_id;
			break;
		case SBI_MPXY_RPMI_ATTR_IMPLEMENTATION_VERSION:
			message->attribute.value =
				channel->rpmi_attrs.implementation_version;
			break;
		default:
			ret = RPMI_ERR_NOTSUPP;
			break;
		}
		break;
	case SBI_MPXY_RPMI_MSG_TYPE_SET_ATTRIBUTE:
		/*
		 * All RPMI Message Protocol Attributes of an SBI MPXY Channel
		 * are RO.
		 */
		ret = RPMI_ERR_NOTSUPP;
		break;
	case SBI_MPXY_RPMI_MSG_TYPE_SEND_WITH_RESPONSE:
		if ((!message->data.request && message->data.request_len) ||
		    (!message->data.response &&
		     message->data.max_response_len)) {
			ret = RPMI_ERR_INVALID_PARAM;
			break;
		}
		if (!(channel->attrs.capability &
		      SBI_MPXY_CHAN_CAP_SEND_WITH_RESP)) {
			ret = RPMI_ERR_IO;
			break;
		}
		ret = sbi_mpxy_send_message_with_response(channel->channel_id
		      , message->data.service_id, message->data.request,
		      message->data.request_len, message->data.response,
		      message->data.max_response_len,
		      &message->data.response_len);
		break;
	case SBI_MPXY_RPMI_MSG_TYPE_SEND_WITHOUT_RESPONSE:
		if (!message->data.request && message->data.request_len) {
			ret = RPMI_ERR_INVALID_PARAM;
			break;
		}
		if (!(channel->attrs.capability &
		      SBI_MPXY_CHAN_CAP_SEND_WITHOUT_RESP)) {
			ret = RPMI_ERR_IO;
			break;
		}
		ret = sbi_mpxy_send_message_without_response(channel->channel_id
		      , message->data.service_id, message->data.request,
		      message->data.request_len);
		break;
	default:
		ret = RPMI_ERR_NOTSUPP;
		break;
	}

	message->error = ret;

	return RPMI_SUCCESS;
}

static TEE_Result
mpxy_rpmi_send_with_response(struct rpmi_channel *chan, uint32_t service_id,
			     const void *req, size_t req_len, void *resp,
			     size_t max_resp_len, size_t *resp_len)
{
	struct mpxy_rpmi_channel *c =
		container_of(chan, struct mpxy_rpmi_channel, chan);
	unsigned long len = 0;
	uint32_t exceptions = 0;
	int ret = SBI_ERR_FAILURE;
	size_t pos = 0;

	/*
	 * With one MPXY channel per hart, the hart must not change between
	 * the choice of its channel and the call.
	 */
	exceptions = thread_mask_exceptions(THREAD_EXCP_ALL);
	if (c->count > 1)
		pos = get_core_pos();
	ret = sbi_mpxy_send_message_with_response(c->mpxy[pos]->channel_id,
						  service_id, req, req_len,
						  resp, max_resp_len, &len);
	thread_unmask_exceptions(exceptions);
	if (ret)
		return sbi_mpxy_to_tee_result(ret);

	*resp_len = len;

	return TEE_SUCCESS;
}

static const struct rpmi_channel_ops mpxy_rpmi_channel_ops = {
	.send_with_response = mpxy_rpmi_send_with_response,
};

static bool mpxy_rpmi_channel_is_usable(struct sbi_mpxy_rpmi_channel *channel)
{
	if (!(channel->attrs.capability & SBI_MPXY_CHAN_CAP_SEND_WITH_RESP))
		return false;

	if (channel->rpmi_attrs.servicegroup_id > UINT16_MAX) {
		EMSG("MPXY channel %#"PRIx32": bad RPMI service group %#"PRIx32,
		     channel->channel_id, channel->rpmi_attrs.servicegroup_id);
		return false;
	}

	return true;
}

/* Add @channel to @c, which keeps its first MPXY channels by increasing ID */
static void mpxy_rpmi_add_channel(struct mpxy_rpmi_channel *c,
				  struct sbi_mpxy_rpmi_channel *channel)
{
	size_t n = c->count;

	if (c->count < ARRAY_SIZE(c->mpxy))
		c->count++;

	while (n && c->mpxy[n - 1]->channel_id > channel->channel_id) {
		if (n < ARRAY_SIZE(c->mpxy))
			c->mpxy[n] = c->mpxy[n - 1];
		n--;
	}

	if (n < ARRAY_SIZE(c->mpxy))
		c->mpxy[n] = channel;
}

/* The harts must find the same service group behind their MPXY channel */
static bool mpxy_rpmi_channels_match(struct sbi_mpxy_rpmi_channel *a,
				     struct sbi_mpxy_rpmi_channel *b)
{
	return a->attrs.msg_proto_version == b->attrs.msg_proto_version &&
	       a->attrs.msg_max_len == b->attrs.msg_max_len &&
	       a->rpmi_attrs.servicegroup_version ==
	       b->rpmi_attrs.servicegroup_version;
}

/* Let the RPMI drivers reach the service group of the MPXY channels of @c */
static void mpxy_rpmi_register_channel(struct mpxy_rpmi_channel *c,
				       unsigned long shmem_size)
{
	struct sbi_mpxy_rpmi_channel *channel = c->mpxy[0];
	struct rpmi_channel *chan = &c->chan;
	size_t n = 0;

	for (n = 0; n < c->count; n++) {
		if (!mpxy_rpmi_channels_match(c->mpxy[n], channel)) {
			EMSG("MPXY channels %#"PRIx32" and %#"PRIx32" differ",
			     c->mpxy[n]->channel_id, channel->channel_id);
			goto err;
		}
	}

	/* A message is limited by both the shared memory and the channel */
	chan->ops = &mpxy_rpmi_channel_ops;
	chan->servicegroup_id = channel->rpmi_attrs.servicegroup_id;
	chan->spec_version = channel->attrs.msg_proto_version;
	chan->servicegroup_version = channel->rpmi_attrs.servicegroup_version;
	chan->max_data_len = MIN(shmem_size, channel->attrs.msg_max_len);

	if (!rpmi_channel_register(chan))
		return;

	EMSG("MPXY channel %#"PRIx32": failed to register RPMI channel",
	     channel->channel_id);
err:
	free(c);
}

/*
 * The REQUEST_FORWARD service group keeps a current message per hart. It
 * comes with one MPXY channel the harts share or with one per hart, which
 * then follow the core positions by increasing channel ID.
 */
static TEE_Result mpxy_rpmi_register_channels(void)
{
	struct sbi_mpxy_rpmi_channel *channel = NULL;
	struct mpxy_rpmi_channel *reqfwd = NULL;
	struct mpxy_rpmi_channel *c = NULL;
	unsigned long shmem_size = 0;
	size_t reqfwd_count = 0;
	bool is_reqfwd = false;
	uint32_t i = 0;

	if (!sbi_mpxy_rpmi_ctx || sbi_mpxy_get_shmem_size(&shmem_size))
		return TEE_SUCCESS;

	for (i = 0; i < sbi_mpxy_rpmi_ctx->channel_count; i++) {
		channel = &sbi_mpxy_rpmi_ctx->channels[i];
		if (!mpxy_rpmi_channel_is_usable(channel))
			continue;

		is_reqfwd = channel->rpmi_attrs.servicegroup_id ==
			    RPMI_SRVGRP_REQUEST_FORWARD;
		if (is_reqfwd && reqfwd) {
			c = reqfwd;
		} else {
			c = calloc(1, sizeof(*c));
			if (!c) {
				free(reqfwd);
				return TEE_ERROR_OUT_OF_MEMORY;
			}
		}

		mpxy_rpmi_add_channel(c, channel);
		if (is_reqfwd) {
			reqfwd = c;
			reqfwd_count++;
		} else {
			mpxy_rpmi_register_channel(c, shmem_size);
		}
	}

	if (!reqfwd)
		return TEE_SUCCESS;

	if (reqfwd_count > 1 && reqfwd_count < hartids_count) {
		EMSG("%zu RPMI REQUEST_FORWARD channels for %zu harts",
		     reqfwd_count, hartids_count);
		free(reqfwd);
		return TEE_SUCCESS;
	}

	mpxy_rpmi_register_channel(reqfwd, shmem_size);

	return TEE_SUCCESS;
}

driver_init(mpxy_rpmi_register_channels);
