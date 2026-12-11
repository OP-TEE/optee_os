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
 * _ROW9, a 32-bit LSB word at 0x221c0280 followed by a 32-bit MSB word at
 * 0x221c0284.
 *
 * Unlike the single-owner rows of other targets, only part of this row
 * belongs to the PIL images: the PIL counter is PIL_15_0 in LSB[31:16]
 * followed by PIL_47_16 in the whole MSB word, 48 versions in all, and
 * LSB[15:0] is the OEM_TME_FW counter of another image.
 *
 * The generic reader counts and programs both words in full, so
 * CFG_QCOM_PAS_ARB_SEP_BANK must stay off for this target until it masks
 * the row to those 48 bits: it would otherwise count the OEM_TME_FW bits as
 * PIL versions and blow them while raising the PIL version.
 */
#define IMG_ARB_ROW_PIL		0x221c0280

struct img_arb_row {
	uint32_t sw_id;
	uint32_t row_addr;
};

/*
 * SW_ID of an image to its anti-rollback fuse row. A SW_ID that is not listed
 * has no anti-rollback fuse bank.
 */
static const struct img_arb_row img_arb_rows[] = {
	/* LPASS and the two LMCU instances, with their DTBs */
	{ SECBOOT_ADSP_SW_TYPE, IMG_ARB_ROW_PIL },
	{ SECBOOT_LPAICP_MISSION_MODE_SW_TYPE, IMG_ARB_ROW_PIL },
	{ SECBOOT_LPAICP_DTB_SW_TYPE, IMG_ARB_ROW_PIL },
};

#endif /* __SECBOOT_IMG_ARB_TABLE_H__ */
