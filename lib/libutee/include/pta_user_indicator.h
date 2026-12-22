/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, Deadband Inc.
 */

#ifndef __PTA_USER_INDICATOR_H
#define __PTA_USER_INDICATOR_H

/*
 * Trusted applications control one indicator at a time
 * Normal world cannot change it while active
 * Closing a session deactivates it
 */
#define PTA_USER_INDICATOR_UUID { 0x5b1e8c3a, 0x7d42, 0x4f6e, \
		{ 0x9a, 0x13, 0x2c, 0x8e, 0x41, 0xd7, 0x06, 0xb5 } }

/*
 * Activate indicator for this session
 *
 * Return codes:
 * TEE_SUCCESS: Active, including already controlling it
 * TEE_ERROR_BUSY: Another session controls it
 */
#define PTA_USER_INDICATOR_CMD_ACTIVATE		0x0

/*
 * Deactivate indicator controlled by this session
 *
 * Return codes:
 * TEE_SUCCESS: Deactivated, or not controlling it
 */
#define PTA_USER_INDICATOR_CMD_DEACTIVATE	0x1

#endif /* __PTA_USER_INDICATOR_H */
