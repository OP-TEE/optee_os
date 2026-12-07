/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __SECBOOT_IMG_ARB_TABLE_H__
#define __SECBOOT_IMG_ARB_TABLE_H__

#include <qcom_sw_type.h>
#include <stdint.h>

/*
 * Anti-rollback fuse row shared by all the PIL images: QFPROM_RAW_ANTIROLLBACK
 * _ROW24, a 32-bit LSB word at 0x360c0388 followed by a 32-bit MSB word at
 * 0x360c038c. Together they count up to 64 versions.
 */
#define IMG_ARB_ROW_PIL		0x360c0388

struct img_arb_row {
	uint32_t sw_id;
	uint32_t row_addr;
};

/*
 * SW_ID of an image to its anti-rollback fuse row. A SW_ID that is not listed
 * has no anti-rollback fuse bank.
 */
static const struct img_arb_row img_arb_rows[] = {
	/* ADSP and the four CDSP instances, with their DTBs */
	{ SECBOOT_ADSP_SW_TYPE, IMG_ARB_ROW_PIL },
	{ SECBOOT_Q6_ADSP_DTB_SW_TYPE, IMG_ARB_ROW_PIL },
	{ SECBOOT_TURING_SW_TYPE, IMG_ARB_ROW_PIL },
	{ SECBOOT_TURING1_SW_TYPE, IMG_ARB_ROW_PIL },
	{ SECBOOT_CDSP2_SW_TYPE, IMG_ARB_ROW_PIL },
	{ SECBOOT_CDSP3_SW_TYPE, IMG_ARB_ROW_PIL },
	{ SECBOOT_Q6_CDSP_DTB_SW_TYPE, IMG_ARB_ROW_PIL },
	{ SECBOOT_Q6_CDSP1_DTB_SW_TYPE, IMG_ARB_ROW_PIL },
	{ SECBOOT_Q6_CDSP2_DTB_SW_TYPE, IMG_ARB_ROW_PIL },
	{ SECBOOT_Q6_CDSP3_DTB_SW_TYPE, IMG_ARB_ROW_PIL },
};

#endif /* __SECBOOT_IMG_ARB_TABLE_H__ */
