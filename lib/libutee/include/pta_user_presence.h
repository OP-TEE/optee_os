/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, Deadband Inc.
 */

#ifndef __PTA_USER_PRESENCE_H
#define __PTA_USER_PRESENCE_H

/*
 * The user presence PTA lets a trusted application ask the user to confirm
 * an operation by pressing a button. While a request is pending, only the
 * secure world can read the button GPIO.
 *
 * Only trusted applications can open a session.
 *
 * A TA arms a request, then polls it until the user presses the button or
 * the request expires. The PTA only accepts a press that starts after the
 * request was armed. If the user already holds the button when the TA arms
 * the request, the user must release the button and press it again. Only one
 * request can be pending at a time, system-wide.
 */
#define PTA_USER_PRESENCE_UUID { 0xb60575b6, 0xd482, 0x4f95, \
		{ 0xaf, 0x99, 0x65, 0x41, 0xdf, 0xbf, 0x1f, 0xfa } }

/*
 * Arm a user presence request
 *
 * [in]  value[0].a: Request lifetime in milliseconds,
 *                   from 1 to CFG_USER_PRESENCE_MAX_TIMEOUT_MS
 *
 * Return codes:
 * TEE_SUCCESS - Request armed
 * TEE_ERROR_BUSY - Another session has a request that has not expired
 * TEE_ERROR_BAD_PARAMETERS - Incorrect parameters
 */
#define PTA_USER_PRESENCE_CMD_ARM		0x0

/*
 * Poll the pending request of this session
 *
 * Returns immediately. The PTA releases the request once the user confirms it
 * or it expires. The PTA reads the button only when polled by the TA, therefore
 * a press shorter than the polling period can be missed.
 *
 * Return codes:
 * TEE_SUCCESS - The user confirmed the request
 * TEE_ERROR_NO_DATA - The request is still pending
 * TEE_ERROR_TIMEOUT - The request expired
 * TEE_ERROR_BAD_STATE - No request armed by this session
 * TEE_ERROR_BAD_PARAMETERS - Incorrect parameters
 */
#define PTA_USER_PRESENCE_CMD_POLL		0x1

/*
 * Release the pending request of this session
 *
 * Closing the session also releases it.
 *
 * Return codes:
 * TEE_SUCCESS - This session has no pending request
 * TEE_ERROR_BAD_PARAMETERS - Incorrect parameters
 */
#define PTA_USER_PRESENCE_CMD_DISARM		0x2

#endif /* __PTA_USER_PRESENCE_H */
