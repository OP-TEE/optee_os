/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2024, Linaro Limited
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef ARCH_CONFIG_H
#define ARCH_CONFIG_H

/* The targets with a DT take these from it */
#ifndef CFG_DT
#define GICD_BASE			UL(0x17a00000)
#define GICR_BASE			UL(0x17a60000)
#endif

#define AOP_MSG_RAM_BASE		UL(0x0C300000)
#define AOP_MSG_RAM_SIZE		UL(0x00100000)

#define RPMH_BASE_ADDR			UL(0x18200000)
#define RPMH_RSC_SIZE			UL(0x40000)
#define MSG_RAM_SECTION_SIZE            UL(0x00010000)
#define AOP_BOOT_COOKIE_SECTION         UL(0xf)

#define SECURITY_CONTROL_BASE		UL(0x00780000)
#define SECURITY_CONTROL_SIZE		UL(0x10000)

#define TCSR_MUTEX_BASE			UL(0x01F40000)
#define TCSR_MUTEX_SIZE			UL(0x40000)

#define HWKM_MASTER_BASE		UL(0x010c0000)
#define HWKM_MASTER_SIZE		UL(0x00020000)

#define HWKM_UFS_MEM_ICE_BASE		UL(0x01d88000)
#define HWKM_UFS_MEM_ICE_SIZE		UL(0x00018000)

#define HWKM_SDC1_SDCC_ICE_BASE		UL(0x087c8000)
#define HWKM_SDC1_SDCC_ICE_SIZE		UL(0x00018000)

#define PERIPH_SS_SDC1_SDCC_ICE_LUT_KEYS       UL(0x087cc000)
#define PERIPH_SS_SDC1_SDCC_ICE_LUT_KEYS_SIZE  UL(0x00003000)

#define UFS_MEM_ICE_LUT_KEYS            UL(0x01d8c000)
#define UFS_MEM_ICE_LUT_KEYS_SIZE       UL(0x00003000)

#define IMEM_DIAG_OFFSET		UL(0x720)
#define DIAG_SIZE			UL(0x3000)
#define DIAG_BASE			(IMEM_BASE + IMEM_SIZE - DIAG_SIZE)
#define DIAG_LOG_START_INFO		(IMEM_BASE + IMEM_DIAG_OFFSET)
#define TCSR_BOOT_MISC_DETECT		UL(0x1FD3000)

#endif /* ARCH_CONFIG_H */
