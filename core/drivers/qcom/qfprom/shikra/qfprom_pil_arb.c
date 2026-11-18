// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

/*
 * The rollback version is a saturating unary counter in word 0 of
 * ANTI_ROLLBACK_2 (32 bits): the version is the number of bits set. Word 1
 * is not part of the counter and is written back as read.
 */

#include <qfprom_target.h>
#include <util.h>

#include "qfprom_priv.h"

#define PIL_VERSION_BITS	U(32)

TEE_Result qfprom_get_pil_arb_enabled(bool *enabled)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t row[2] = { };

	res = qfprom_read_row_locked(PIL_ARB_EN_RAW_ADDR,
				     QFPROM_ADDR_SPACE_CORR, row);
	if (res)
		return res;

	*enabled = (row[1] & PIL_ARB_EN_BMSK) != 0;

	return TEE_SUCCESS;
}

TEE_Result qfprom_get_pil_arb_version(uint32_t *version)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t row[2] = { };

	res = qfprom_read_row_locked(ANTI_ROLLBACK_2_ADDR,
				     QFPROM_ADDR_SPACE_CORR, row);
	if (res)
		return res;

	*version = popcount32(row[0]);

	return TEE_SUCCESS;
}

TEE_Result qfprom_blow_pil_arb_version(uint32_t version)
{
	uint32_t target = MIN(version, PIL_VERSION_BITS);
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t row[2] = { };
	uint32_t cur = 0;

	res = qfprom_read_row(ANTI_ROLLBACK_2_ADDR, QFPROM_ADDR_SPACE_CORR,
			      row);
	if (res)
		return res;

	cur = popcount32(row[0]);
	if (cur == target)
		return TEE_SUCCESS;

	/* Fuse bits can only be blown, never cleared */
	if (cur > target)
		return TEE_ERROR_BAD_STATE;

	/*
	 * A counter with a gap, e.g. 0b1001 after a partially failed blow,
	 * would end up above the requested version: refuse it rather than
	 * raise the floor past that version.
	 */
	if ((uint32_t)popcount32(row[0] | unary_mask(target)) != target)
		return TEE_ERROR_BAD_STATE;

	/* Saturate at the counter capacity */
	row[0] |= unary_mask(target);
	return qfprom_write_row(ANTI_ROLLBACK_2_ADDR, row);
}
