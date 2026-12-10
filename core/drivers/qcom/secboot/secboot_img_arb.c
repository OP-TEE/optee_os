// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

/*
 * Image anti-rollback kept in fuse rows. The version of an image is the
 * number of bits set in its row, so it only ever goes up.
 * The rows are read and programmed through TME. The platform's
 * secboot_img_arb_table.h maps an image's SW_ID to its row.
 */

#include <drivers/qcom/secboot/secboot.h>
#include <drivers/qcom/tme/tme_intf.h>
#include <inttypes.h>
#include <trace.h>
#include <util.h>

#include "secboot_priv.h"
#include <secboot_img_arb_table.h>

#define IMG_ARB_ROW_WORDS	TME_QFPROM_FUSE_DATA_WORDS
#define IMG_ARB_ROW_BITS	(IMG_ARB_ROW_WORDS * 32)

static const struct img_arb_row *find_row(uint32_t sw_id)
{
	size_t i = 0;

	for (i = 0; i < ARRAY_SIZE(img_arb_rows); i++)
		if (img_arb_rows[i].sw_id == sw_id)
			return &img_arb_rows[i];

	return NULL;
}

static uint32_t count_bits(uint32_t val)
{
	uint32_t count = 0;

	for (; val; val &= val - 1)
		count++;

	return count;
}

static TEE_Result read_row(const struct img_arb_row *row, uint32_t *data)
{
	uint32_t status = TME_QFPROM_STATUS_UNSET;
	TEE_Result res = TEE_ERROR_GENERIC;

	res = tme_fuse_read(TME_QFPROM_ADDR_SPACE_CORR, row->row_addr, data,
			    &status);
	if (res) {
		EMSG("Image ARB: TME read of row %#"PRIx32" failed: %#"PRIx32,
		     row->row_addr, res);
		return res;
	}
	if (status != TME_QFPROM_NO_ERR) {
		EMSG("Image ARB: TME read of row %#"PRIx32" status %#"PRIx32,
		     row->row_addr, status);
		return TEE_ERROR_GENERIC;
	}

	return TEE_SUCCESS;
}

static uint32_t row_version(const uint32_t *data)
{
	return count_bits(data[0]) + count_bits(data[1]);
}

TEE_Result qcom_secboot_get_image_arb_version(uint32_t sw_id,
					      uint32_t *version, bool *valid)
{
	const struct img_arb_row *row = find_row(sw_id);
	uint32_t data[IMG_ARB_ROW_WORDS] = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	bool enabled = false;

	if (!version || !valid)
		return TEE_ERROR_BAD_PARAMETERS;

	*version = 0;
	*valid = false;

	/* No fuse bank for this image: nothing to enforce */
	if (!row)
		return TEE_SUCCESS;

	res = secboot_image_arb_enabled(&enabled);
	if (res)
		return res;
	if (!enabled)
		return TEE_SUCCESS;

	res = read_row(row, data);
	if (res)
		return res;

	*version = row_version(data);
	*valid = true;

	return TEE_SUCCESS;
}

TEE_Result qcom_secboot_blow_image_arb_version(uint32_t sw_id,
					       uint32_t version)
{
	const struct img_arb_row *row = find_row(sw_id);
	uint32_t data[IMG_ARB_ROW_WORDS] = { };
	uint32_t status = TME_QFPROM_STATUS_UNSET;
	struct tme_fuse fuse = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t cur_ver = 0;
	bool enabled = false;
	uint32_t lsb = 0;
	uint32_t msb = 0;

	/* No fuse bank for this image: nothing to advance */
	if (!row)
		return TEE_SUCCESS;

	res = secboot_image_arb_enabled(&enabled);
	if (res)
		return res;
	if (!enabled)
		return TEE_SUCCESS;

	res = read_row(row, data);
	if (res)
		return res;

	cur_ver = row_version(data);
	if (cur_ver > version) {
		EMSG("Image ARB: row %#"PRIx32" is %"PRIu32", not %"PRIu32,
		     row->row_addr, cur_ver, version);
		return TEE_ERROR_SECURITY;
	}
	if (cur_ver == version)
		return TEE_SUCCESS;

	/* The counter saturates at the capacity of the row */
	if (version > IMG_ARB_ROW_BITS)
		version = IMG_ARB_ROW_BITS;

	/* The version is the number of low bits set, LSB word first */
	if (version >= 32) {
		lsb = UINT32_MAX;
		msb = version == IMG_ARB_ROW_BITS ?
		      UINT32_MAX : BIT32(version - 32) - 1;
	} else {
		lsb = BIT32(version) - 1;
	}

	/* Only add bits, a blown fuse never clears */
	fuse.addr = row->row_addr;
	fuse.data[0] = data[0] | lsb;
	fuse.data[1] = data[1] | msb;

	res = tme_fuse_write_multiple(&fuse, 1, &status);
	if (res || status != TME_QFPROM_NO_ERR) {
		EMSG("Image ARB: row %#"PRIx32" write: %#"PRIx32" %#"PRIx32,
		     row->row_addr, res, status);
		EMSG("Image ARB: row may be partially programmed");
		return res ? res : TEE_ERROR_GENERIC;
	}

	return TEE_SUCCESS;
}
