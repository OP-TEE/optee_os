/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright 2026 NXP
 */

#ifndef __DRIVERS_RPMI_REQFWD_H
#define __DRIVERS_RPMI_REQFWD_H

#include <compiler.h>
#include <drivers/rpmi.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>

/*
 * A forwarded message is completed on the hart that retrieved it, and the
 * caller must stay on that hart in between. This holds whether the SBI
 * implementation keeps one current message for the queue or one per hart.
 */
#if defined(CFG_RISCV_RPMI_REQFWD)
/*
 * Retrieve the current forwarded message, header included, into @msg of
 * @msg_size bytes and store its size in @msg_len.
 *
 * Returns TEE_ERROR_NO_DATA when no forwarded message is available, and
 * TEE_ERROR_SHORT_BUFFER with the size of the message in @msg_len when
 * @msg is too small. A message that could not be retrieved is still the
 * current one: it is to be completed for the next one to be forwarded.
 */
TEE_Result rpmi_reqfwd_retrieve_message(struct rpmi_message *msg,
					size_t msg_size, size_t *msg_len);

/*
 * Complete the current forwarded message with the response data @resp,
 * which starts with an RPMI status and is a multiple of 4 bytes long.
 * @num_messages, if not NULL, receives the number of forwarded messages
 * still available for retrieval.
 */
TEE_Result rpmi_reqfwd_complete_message(const void *resp, size_t resp_len,
					uint32_t *num_messages);
#else
static inline TEE_Result
rpmi_reqfwd_retrieve_message(struct rpmi_message *msg __unused,
			     size_t msg_size __unused,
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
#endif /*defined(CFG_RISCV_RPMI_REQFWD)*/
#endif /*__DRIVERS_RPMI_REQFWD_H*/
