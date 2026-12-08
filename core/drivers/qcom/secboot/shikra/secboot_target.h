/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __SECBOOT_TARGET_H__
#define __SECBOOT_TARGET_H__

#include <platform_config.h>
#include <util.h>

#define OEM_CONFIG2_OFFSET			0x6048
#define EKU_ENFORCEMENT_EN_SHFT			30

/*
 * This SoC does not have a segment hash selection fuse and supports
 * SHA-384 only. The segment hash selection code is compiled out unless
 * CFG_QCOM_SEGMENT_HASH_SELECT is enabled.
 */
#define SEGMENT_HASH_FUNCTION_SELECT0_SHFT	0

/*
 * The QFPROM driver's MRC code reads this row too and describes it in
 * qfprom/shikra/qfprom_target.h; neither driver includes the other's header.
 */
#define SECURE_BOOT_APPS_OFFSET			0x607c
#define SECURE_BOOT_AUTH_EN_BMSK		BIT(5)
#define SECURE_BOOT_USE_SERIAL_NUM_BMSK		BIT(6)

#define JTAG_ID_OFFSET				0x6130
#define JTAG_ID_AUTH_BMSK			GENMASK_32(27, 0)
#define JTAG_ID_AUTH_SHFT			0

#define SERIAL_NUM_OFFSET			0x6134

#define OEM_ID_OFFSET				0x6138
#define OEM_ID_BMSK				GENMASK_32(31, 16)
#define OEM_ID_SHFT				16
#define MODEL_ID_BMSK				GENMASK_32(15, 0)
#define MODEL_ID_SHFT				0

#define PK_HASH0_OFFSET				0x6190
#define SECBOOT_ROOT_OF_TRUST_BYTE_SIZE		48

#define TCSR_SOC_HW_VERSION_ADDR		0x003C8000
#define SOC_HW_VERSION_FAM_DEV_BMSK		0xffff0000
#define SOC_HW_VERSION_FAM_DEV_SHFT		16

#endif /* __SECBOOT_TARGET_H__ */
