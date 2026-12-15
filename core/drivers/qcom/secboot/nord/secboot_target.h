/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __SECBOOT_TARGET_H__
#define __SECBOOT_TARGET_H__

#include <platform_config.h>
#include <util.h>

#define SECURE_BOOT_APPS_OFFSET			0x0704
#define SECURE_BOOT_AUTH_EN_BMSK		BIT(5)
#define SECURE_BOOT_USE_SERIAL_NUM_BMSK		BIT(6)
#define SECBOOT_ROOT_OF_TRUST_SENSE_OFFSET	0x0608
#define SECBOOT_ROOT_OF_TRUST_SENSE_REG_COUNT	14

#define SECBOOT_ROOT_OF_TRUST_BYTE_SIZE		48

#define OEM_ID_OFFSET				0x0800
#define OEM_ID_BMSK				GENMASK_32(15, 0)
#define OEM_ID_SHFT				0
#define MODEL_ID_OFFSET				0x0804
#define MODEL_ID_BMSK				GENMASK_32(15, 0)
#define MODEL_ID_SHFT				0
#define JTAG_ID_OFFSET				0x0844
#define JTAG_ID_AUTH_BMSK			GENMASK_32(27, 0)
#define JTAG_ID_AUTH_SHFT			0
#define SERIAL_NUM_OFFSET			0x0710
#define SERIAL_NUM_HI_OFFSET			0x0714

#define TCSR_SOC_HW_VERSION_ADDR		0x01FC8000
#define SOC_HW_VERSION_FAM_DEV_BMSK		0xffff0000
#define SOC_HW_VERSION_FAM_DEV_SHFT		16

#define OEM_CONFIG2_OFFSET			0x0308
#define EKU_ENFORCEMENT_EN_SHFT			30

#define SEGMENT_HASH_FUNCTION_SELECT0_SHFT	0

#endif /* __SECBOOT_TARGET_H__ */
