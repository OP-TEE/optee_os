/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright 2025 NXP
 */

#ifndef __RPMI_H
#define __RPMI_H

#ifndef __ASSEMBLER__

#include <compiler.h>
#include <stdint.h>

/* RPMI specification and service group version encoding */
#define RPMI_VERSION(major, minor) \
	(((uint32_t)(major) << 16) | ((uint32_t)(minor) & 0xffff))

/* RPMI error codes */
enum rpmi_error_codes {
	RPMI_SUCCESS			= 0,
	RPMI_ERR_FAILED			= -1,
	RPMI_ERR_NOTSUPP		= -2,
	RPMI_ERR_INVALID_PARAM		= -3,
	RPMI_ERR_DENIED			= -4,
	RPMI_ERR_INVALID_ADDR		= -5,
	RPMI_ERR_ALREADY		= -6,
	RPMI_ERR_EXTENSION		= -7,
	RPMI_ERR_HW_FAULT		= -8,
	RPMI_ERR_BUSY			= -9,
	RPMI_ERR_INVALID_STATE		= -10,
	RPMI_ERR_BAD_RANGE		= -11,
	RPMI_ERR_TIMEOUT		= -12,
	RPMI_ERR_IO			= -13,
	RPMI_ERR_NO_DATA		= -14,
	RPMI_ERR_RESERVED_START		= -15,
	RPMI_ERR_RESERVED_END		= -127,
	RPMI_ERR_VENDOR_START		= -128,
};

/*
 * struct rpmi_message_header - Header of an RPMI message
 * @servicegroup_id:  Identifier for the service group
 * @service_id:       Identifier for the service within the group
 * @flags:            Message flags (e.g., request/response indicators)
 * @datalen:          Length of the message data in bytes
 * @token:            Message token used for matching responses
 */
struct rpmi_message_header {
	uint16_t servicegroup_id;
	uint8_t service_id;
	uint8_t flags;
	uint16_t datalen;
	uint16_t token;
} __packed;

/*
 * struct rpmi_message - RPMI message including header and payload
 * @header:           RPMI message header
 * @data:             Payload of the message (variable length)
 *
 * This structure represents a full RPMI message. The @data buffer
 * follows immediately after the header and its size is defined by
 * @header.datalen.
 */
struct rpmi_message {
	struct rpmi_message_header header;
	uint8_t data[];
} __packed;

/*
 * struct rpmi_notification_event - Notification message for events
 * @event_datalen:    Size of the event data payload in bytes
 * @event_id:         Identifier for the event type within the service group
 * @reserved:         Reserved byte (must be zero)
 * @event_data:       Event-specific payload (variable length)
 *
 * This structure defines the format of a notification event sent
 * by RPMI-enabled services through MPXY.
 */
struct rpmi_notification_event {
	uint16_t event_datalen;
	uint8_t event_id;
	uint8_t reserved;
	uint8_t event_data[];
};

/* RPMI Messages Types */
enum rpmi_message_type {
	/* Normal request backed with ack */
	RPMI_MSG_NORMAL_REQUEST = 0x0,
	/* Request without any ack */
	RPMI_MSG_POSTED_REQUEST = 0x1,
	/* Acknowledgment for normal request message */
	RPMI_MSG_ACKNOWLEDGEMENT = 0x2,
	/* Notification message */
	RPMI_MSG_NOTIFICATION = 0x3,
};

/* RPMI ServiceGroups IDs */
enum rpmi_servicegroup_id {
	RPMI_SRVGRP_ID_MIN = 0,
	RPMI_SRVGRP_BASE = 0x0001,
	RPMI_SRVGRP_SYSTEM_MSI = 0x0002,
	RPMI_SRVGRP_SYSTEM_RESET = 0x0003,
	RPMI_SRVGRP_SYSTEM_SUSPEND = 0x0004,
	RPMI_SRVGRP_HSM = 0x0005,
	RPMI_SRVGRP_CPPC = 0x0006,
	RPMI_SRVGRP_VOLTAGE = 0x0007,
	RPMI_SRVGRP_CLOCK = 0x0008,
	RPMI_SRVGRP_DEVICE_POWER = 0x0009,
	RPMI_SRVGRP_PERFORMANCE = 0x000A,
	RPMI_SRVGRP_MANAGEMENT_MODE = 0x000B,
	RPMI_SRVGRP_RAS_AGENT = 0x000C,
	RPMI_SRVGRP_REQUEST_FORWARD = 0x000D,
	RPMI_SRVGRP_ID_MAX_COUNT,

	/* Reserved range for service groups */
	RPMI_SRVGRP_RESERVED_START = RPMI_SRVGRP_ID_MAX_COUNT,
	RPMI_SRVGRP_RESERVED_END = 0x7BFF,

	/* Experimental service groups range */
	RPMI_SRVGRP_EXPERIMENTAL_START = 0x7C00,
	RPMI_SRVGRP_EXPERIMENTAL_END = 0x7FFF,

	/* Vendor/Implementation-specific service groups range */
	RPMI_SRVGRP_VENDOR_START = 0x8000,
	RPMI_SRVGRP_VENDOR_END = 0xFFFF,
};

/* Notification states used by the ENABLE_NOTIFICATION service of a group */
#define RPMI_NOTIFICATION_DISABLE	0
#define RPMI_NOTIFICATION_ENABLE	1
#define RPMI_NOTIFICATION_GET_STATE	2

struct rpmi_enable_notification_req {
	uint32_t event_id;
	uint32_t req_state;
};

struct rpmi_enable_notification_resp {
	int32_t status;
	uint32_t current_state;
};

/* RPMI REQUEST_FORWARD service group */
enum rpmi_reqfwd_service_id {
	RPMI_REQFWD_SRV_ENABLE_NOTIFICATION = 0x01,
	RPMI_REQFWD_SRV_RETRIEVE_CURRENT_MESSAGE = 0x02,
	RPMI_REQFWD_SRV_COMPLETE_CURRENT_MESSAGE = 0x03,
};

enum rpmi_reqfwd_event_id {
	RPMI_REQFWD_EVENT_NEW_MESSAGE = 0x01,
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

#endif /*__ASSEMBLER__*/
#endif /*__RPMI_H*/
