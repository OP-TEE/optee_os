/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __DRIVERS_QCOM_QDSP6SS_H
#define __DRIVERS_QCOM_QDSP6SS_H

#include <tee_api_types.h>
#include <types_ext.h>
#include <util.h>

/* QDSP6SS boot registers, relative to the QDSP6SS block of a subsystem */
#define QDSP6SS_RST_EVB			0x010
#define QDSP6SS_DBG_CFG			0x018
#define QDSP6SS_RET_CFG			0x01c
#define QDSP6SS_BOOT_CORE_START		0x400
#define QDSP6SS_BOOT_CMD		0x404
#define QDSP6SS_BOOT_STATUS		0x408

#define QDSP6SS_RET_CFG_RET_ARES_ENA	BIT(0)
#define QDSP6SS_RET_CFG_NRET_ARES_ENA	BIT(1)

/* An EVB address register holds the entry address >> 4 in bits [27:4] */
#define QDSP6SS_EVB_ADDR_MASK		GENMASK_32(27, 4)
#define QDSP6SS_EVB_ADDR(addr)		(((addr) >> 4) & QDSP6SS_EVB_ADDR_MASK)

/* Covers a cold start, where the FSM powers up the QDSP6 memories (>10 ms) */
#define QDSP6SS_BOOT_FSM_TIMEOUT_US	1000000

/* Release the QDSP6 core from its stop-core state */
void qcom_qdsp6ss_core_start(vaddr_t qdsp6ss);

/*
 * qcom_qdsp6ss_boot_fsm() - Run the QDSP6SS boot FSM and wait for it to finish
 *
 * The entry address must already be programmed. The core may be released
 * before or after this call, as the subsystem requires.
 *
 * @qdsp6ss:    VA of the QDSP6SS block
 * @timeout_us: Time allowed for BOOT_STATUS to report completion
 * Return TEE_ERROR_TIMEOUT if the FSM does not finish in time
 */
TEE_Result qcom_qdsp6ss_boot_fsm(vaddr_t qdsp6ss, uint32_t timeout_us);

#endif /* __DRIVERS_QCOM_QDSP6SS_H */
