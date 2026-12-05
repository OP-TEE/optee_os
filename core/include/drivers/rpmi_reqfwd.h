/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright 2026 NXP
 */

#ifndef __DRIVERS_RPMI_REQFWD_H
#define __DRIVERS_RPMI_REQFWD_H

#include <compiler.h>
#include <rpmi.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/queue.h>
#include <tee_api_types.h>

/*
 * struct rpmi_reqfwd_handler - Handler of forwarded RPMI messages
 * @servicegroup_id:  RPMI service group the handler serves
 * @handle:           Serves the forwarded request @req and writes the
 *                    response data, starting with the RPMI status word, to
 *                    @resp. @resp_len holds the size of @resp on entry and
 *                    the size of the response data on return.
 * @link:             Link in the list of registered handlers
 *
 * @handle is called with all exceptions masked.
 */
struct rpmi_reqfwd_handler {
	uint16_t servicegroup_id;
	void (*handle)(const struct rpmi_message *req, void *resp,
		       size_t *resp_len);
	SLIST_ENTRY(rpmi_reqfwd_handler) link;
};

/*
 * The REQUEST_FORWARD channel and its current message may be specific to a
 * hart: a forwarded message is to be completed on the hart that retrieved it.
 */
#if defined(CFG_RISCV_RPMI_REQFWD)
/*
 * Register @handler for the messages forwarded to its service group. To be
 * called during initialization only.
 */
TEE_Result rpmi_reqfwd_register_handler(struct rpmi_reqfwd_handler *handler);

/* Enable or disable the REQFWD_NEW_MESSAGE notification event */
TEE_Result rpmi_reqfwd_enable_notification(bool enable);

/*
 * Retrieve the current forwarded message, header included. On success @msg
 * is to be released with free(). Returns TEE_ERROR_NO_DATA when no forwarded
 * message is available.
 */
TEE_Result rpmi_reqfwd_retrieve_message(struct rpmi_message **msg,
					size_t *msg_len);

/*
 * Complete the current forwarded message with the response data @resp.
 * @num_messages, if not NULL, receives the number of forwarded messages still
 * available for retrieval.
 */
TEE_Result rpmi_reqfwd_complete_message(const void *resp, size_t resp_len,
					uint32_t *num_messages);

/*
 * Retrieve the current forwarded message, have the handler registered for its
 * service group serve it and complete it. Returns TEE_ERROR_NO_DATA when no
 * forwarded message is available.
 */
TEE_Result rpmi_reqfwd_process_message(uint32_t *num_messages);
#else
static inline TEE_Result
rpmi_reqfwd_register_handler(struct rpmi_reqfwd_handler *handler __unused)
{
	return TEE_ERROR_NOT_SUPPORTED;
}

static inline TEE_Result rpmi_reqfwd_enable_notification(bool enable __unused)
{
	return TEE_ERROR_NOT_SUPPORTED;
}

static inline TEE_Result
rpmi_reqfwd_retrieve_message(struct rpmi_message **msg __unused,
			     size_t *msg_len __unused)
{
	return TEE_ERROR_NOT_SUPPORTED;
}

static inline TEE_Result
rpmi_reqfwd_complete_message(const void *resp __unused,
			     size_t resp_len __unused,
			     uint32_t *num_messages __unused)
{
	return TEE_ERROR_NOT_SUPPORTED;
}

static inline TEE_Result
rpmi_reqfwd_process_message(uint32_t *num_messages __unused)
{
	return TEE_ERROR_NOT_SUPPORTED;
}
#endif /*defined(CFG_RISCV_RPMI_REQFWD)*/
#endif /*__DRIVERS_RPMI_REQFWD_H*/
