/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef ARCH_CONFIG_H
#define ARCH_CONFIG_H

#define AOP_MSG_RAM_BASE                UL(0x0C300000)
#define AOP_MSG_RAM_SIZE                UL(0x00100000)
#define AOP_BOOT_COOKIE_SECTION         UL(0xf)

#define IMEM_DIAG_OFFSET                UL(0x00000720)
#define DIAG_SIZE                       UL(0x00003000)
#define DIAG_BASE                       (IMEM_BASE + IMEM_SIZE - DIAG_SIZE)
#define DIAG_LOG_START_INFO             (IMEM_BASE + IMEM_DIAG_OFFSET)
#define TCSR_BOOT_MISC_DETECT           UL(0x01fd9000)

#endif /* ARCH_CONFIG_H */
