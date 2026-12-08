/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef TARGET_CONFIG_H
#define TARGET_CONFIG_H

#define TCSR_BOOT_MISC_DETECT           UL(0x1FD9000)

#define IMEM_BASE                       UL(0x14680000)
#define IMEM_SIZE                       UL(0x27000)
#define IMEM_DIAG_OFFSET                UL(0x720)
#define DIAG_SIZE                       UL(0x3000)
#define DIAG_BASE                       (IMEM_BASE + IMEM_SIZE - DIAG_SIZE)
#define DIAG_LOG_START_INFO             (IMEM_BASE + IMEM_DIAG_OFFSET)

#define GICD_BASE			UL(0x17200000)
#define GICR_BASE			UL(0x17260000)

#define GCC_BASE			UL(0x00100000)
#define GCC_SIZE			UL(0x001f0000)

#define DRAM0_BASE			UL(0x80000000)
#define DRAM0_SIZE			UL(0x10000000)

#define GENI_UART_REG_BASE		UL(0xa94000)
#define QCOM_RNG_REG_BASE		UL(0x010c1000)

#endif /* TARGET_CONFIG_H */
