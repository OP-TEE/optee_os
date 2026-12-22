/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright 2026 NXP
 */

#ifndef __DRIVERS_RPMI_CHANNEL_H
#define __DRIVERS_RPMI_CHANNEL_H

#include <scattered_array.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>

struct rpmi_channel;

/*
 * struct rpmi_channel_ops - Operations of an RPMI transport
 * @send_with_response:  Send the request data @req to the service
 *                       @service_id and store the response data in @resp
 *                       and its size in @resp_len
 *
 * The operations are called from any hart, possibly with all exceptions
 * masked, so they must not sleep.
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
 * @spec_version:          Version of the RPMI specification implemented,
 *                         as RPMI_VERSION() encodes it
 * @servicegroup_version:  Version of the service group, encoded likewise
 * @servicegroup_id:       RPMI service group reached through the channel
 * @max_data_len:          Largest request or response data, in bytes
 */
struct rpmi_channel {
	const struct rpmi_channel_ops *ops;
	uint32_t spec_version;
	uint32_t servicegroup_version;
	uint16_t servicegroup_id;
	size_t max_data_len;
};

/*
 * struct rpmi_driver - Driver of an RPMI service group
 * @name:             Name of the driver
 * @servicegroup_id:  RPMI service group the driver handles
 * @probe:            Binds the driver to a channel to its service group
 */
struct rpmi_driver {
	const char *name;
	uint16_t servicegroup_id;
	TEE_Result (*probe)(struct rpmi_channel *chan);
};

/* Declare the driver @name, the drivers are probed in the order of names */
#define DEFINE_RPMI_DRIVER(name) \
	SCATTERED_ARRAY_DEFINE_PG_ITEM_ORDERED(rpmi_drivers, name, \
					       struct rpmi_driver)

/*
 * Register @chan and probe the drivers of its service group with it. To be
 * called by a transport, during initialization only, once the channel can
 * carry messages.
 *
 * Returns TEE_ERROR_ITEM_NOT_FOUND when no driver is bound to @chan, which
 * the transport may then release.
 */
TEE_Result rpmi_channel_register(struct rpmi_channel *chan);

/*
 * Call the service @service_id of the channel's service group: send the
 * request data @req and wait for the response data. The response data
 * starts with an RPMI status: an error status is converted and returned,
 * otherwise the response data must hold at least @min_resp_len bytes.
 * @resp_len may be NULL.
 */
TEE_Result rpmi_channel_call(struct rpmi_channel *chan, uint32_t service_id,
			     const void *req, size_t req_len, void *resp,
			     size_t max_resp_len, size_t min_resp_len,
			     size_t *resp_len);

#endif /*__DRIVERS_RPMI_CHANNEL_H*/
