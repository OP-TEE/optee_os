/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright 2026 NXP
 */

#ifndef __RPMI_REQFWD_PRIVATE_H
#define __RPMI_REQFWD_PRIVATE_H

#include <stdint.h>

/* Services of the RPMI REQUEST_FORWARD service group */
enum rpmi_reqfwd_service_id {
	RPMI_REQFWD_RETRIEVE_CURRENT_MESSAGE = 0x02,
	RPMI_REQFWD_COMPLETE_CURRENT_MESSAGE = 0x03,
};

struct rpmi_reqfwd_retrieve_current_message_req {
	uint32_t start_index;
};

/*
 * struct rpmi_reqfwd_retrieve_current_message_resp - Part of the current
 * forwarded message
 * @status:           RPMI error code
 * @remaining:        Bytes of the message left after this part
 * @returned:         Bytes of the message carried in @request_message
 * @request_message:  Part of the forwarded RPMI message, header included,
 *                    starting at the requested index
 */
struct rpmi_reqfwd_retrieve_current_message_resp {
	int32_t status;
	uint32_t remaining;
	uint32_t returned;
	uint8_t request_message[];
};

/*
 * struct rpmi_reqfwd_complete_current_message_resp - Result of completing
 * the current forwarded message
 * @status:           RPMI error code
 * @num_messages:     Forwarded messages still available for retrieval
 */
struct rpmi_reqfwd_complete_current_message_resp {
	int32_t status;
	uint32_t num_messages;
};

#endif /*__RPMI_REQFWD_PRIVATE_H*/
