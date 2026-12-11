/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __SECBOOT_TARGET_H__
#define __SECBOOT_TARGET_H__

#include <platform_config.h>
#include <util.h>

/*
 * Offsets are relative to SECURITY_CONTROL_BASE and follow the Wildcat
 * fuse range layout shared with Nord.
 */
#define SECURE_BOOT_APPS_OFFSET			0x0704
#define SECURE_BOOT_AUTH_EN_BMSK		0x20
#define SECURE_BOOT_USE_SERIAL_NUM_BMSK		0x40
#define SECBOOT_ROOT_OF_TRUST_SENSE_OFFSET	0x0608
#define SECBOOT_ROOT_OF_TRUST_SENSE_REG_COUNT	14

#define SECBOOT_ROOT_OF_TRUST_BYTE_SIZE		48

#define OEM_ID_OFFSET				0x0800
#define OEM_ID_BMSK				0x0000ffff
#define OEM_ID_SHFT				0
#define MODEL_ID_OFFSET				0x0804
#define MODEL_ID_BMSK				0x0000ffff
#define MODEL_ID_SHFT				0
#define JTAG_ID_OFFSET				0x0844
#define JTAG_ID_AUTH_BMSK			0x0fffffff
#define JTAG_ID_AUTH_SHFT			0
#define SERIAL_NUM_OFFSET			0x0710

#define TCSR_SOC_HW_VERSION_ADDR		0x01FC8000
#define SOC_HW_VERSION_FAM_DEV_BMSK		0xffff0000
#define SOC_HW_VERSION_FAM_DEV_SHFT		16

#define OEM_CONFIG2_OFFSET			0x0308
#define EKU_ENFORCEMENT_EN_SHFT			30

/*
 * OEM_CONFIG5 carries one anti-rollback enable bit per image class, in
 * ANTI_ROLLBACK_FEATURE_EN[7:0].
 */
#define OEM_CONFIG5_OFFSET			0x0314
#define PIL_ANTI_ROLL_EN_BMSK			0x00000004

#define SEGMENT_HASH_FUNCTION_SELECT0_SHFT	0

#endif /* __SECBOOT_TARGET_H__ */
