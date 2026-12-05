/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright 2026 NXP
 */

#ifndef __DRIVERS_RPMI_CHANNEL_H
#define __DRIVERS_RPMI_CHANNEL_H

#include <stddef.h>
#include <stdint.h>
#include <sys/queue.h>
#include <tee_api_types.h>

struct rpmi_channel;

/*
 * struct rpmi_channel_ops - Operations of an RPMI transport
 * @send_with_response:  Send the request data @req to the service
 *                       @service_id and store the response data in @resp
 *                       and its size in @resp_len
 */
struct rpmi_channel_ops {
	TEE_Result (*send_with_response)(struct rpmi_channel *chan,
					 uint32_t service_id, const void *req,
					 size_t req_len, void *resp,
					 size_t max_resp_len,
					 size_t *resp_len);
};

/*
 * struct rpmi_channel - Channel to an RPMI service group
 * @ops:                   Operations of the transport behind the channel
 * @id:                    Identifier of the channel for its transport
 * @spec_version:          Version of the RPMI specification implemented
 * @servicegroup_id:       RPMI service group reached through the channel
 * @servicegroup_version:  Version of the service group
 * @max_msg_len:           Largest request or response data, in bytes
 * @link:                  Link in the list of registered channels
 */
struct rpmi_channel {
	const struct rpmi_channel_ops *ops;
	uint32_t id;
	uint32_t spec_version;
	uint16_t servicegroup_id;
	uint32_t servicegroup_version;
	size_t max_msg_len;
	SLIST_ENTRY(rpmi_channel) link;
};

/* Register @chan, to be called by a transport during initialization only */
TEE_Result rpmi_channel_register(struct rpmi_channel *chan);

/*
 * Return a channel to the service group @servicegroup_id, NULL if none.
 * Several channels may reach a service group, @index selects one of them by
 * increasing channel identifier.
 */
struct rpmi_channel *rpmi_channel_find(uint16_t servicegroup_id, size_t index);

/*
 * Send a request to the service @service_id of the channel's service group
 * and wait for its response. The RPMI status carried by the response data is
 * left to the caller.
 */
TEE_Result rpmi_channel_send_with_response(struct rpmi_channel *chan,
					   uint32_t service_id,
					   const void *req, size_t req_len,
					   void *resp, size_t max_resp_len,
					   size_t *resp_len);

/* Convert an RPMI error code */
TEE_Result rpmi_status_to_tee_result(int32_t status);

#endif /*__DRIVERS_RPMI_CHANNEL_H*/
