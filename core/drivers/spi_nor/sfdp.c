// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <inttypes.h>
#include <io.h>
#include <string.h>
#include <tee_api_types.h>
#include <trace.h>
#include <util.h>

#include "spi_nor_priv.h"

/*
 * Serial Flash Discoverable Parameters, JEDEC JESD216.
 *
 * The SFDP space starts with an 8-byte header, followed by 8-byte parameter
 * headers. The first parameter header describes the Basic Flash Parameter
 * Table (BFPT), which carries the geometry used here. A flash larger than
 * 16 MiB may also have a 4-byte Address Instruction Table (4BAIT), listing
 * the opcodes that take a 4-byte address whatever the address mode.
 */
#define SFDP_SIGNATURE		0x50444653	/* "SFDP", little-endian */
#define SFDP_HDR_SIZE		8
#define SFDP_PARAM_HDR_SIZE	8
#define SFDP_BFPT_ID		0xff00
#define SFDP_4BAIT_ID		0xff84
#define SFDP_MAX_PARAM_HDRS	8

/* BFPT length in dwords: 9 in JESD216, 16 from JESD216B */
#define BFPT_MIN_DWORDS		9
#define BFPT_MAX_DWORDS		16

/* BFPT dword indexes and fields, dword 1 being index 0 */
#define BFPT_DW1		0
#define BFPT_DW1_ERASE_4K_MASK	GENMASK_32(1, 0)
#define BFPT_DW1_ERASE_4K	0x1
#define BFPT_DW1_ADDR_BYTES	GENMASK_32(18, 17)
#define BFPT_DW1_ADDR_3B	0x0
#define BFPT_DW1_ADDR_3B_4B	0x1
#define BFPT_DW1_ADDR_4B	0x2
#define BFPT_DW2		1
#define BFPT_DW2_EXP		BIT32(31)
#define BFPT_DW8		7
#define BFPT_DW9		8
#define BFPT_DW11		10
#define BFPT_DW11_PAGE_EXP	GENMASK_32(7, 4)

/*
 * 4BAIT: dword 1 says which 4-byte address opcodes the flash supports,
 * dword 2 gives the 4-byte erase opcode of each BFPT erase type
 */
#define BAIT_DWORDS		2
#define BAIT_DW1_READ		BIT32(0)	/* READ 0x13 */
#define BAIT_DW1_PP		BIT32(6)	/* PP 0x12 */
#define BAIT_DW1_ERASE(n)	BIT32(9 + (n))	/* Erase type n + 1 */

#define SPI_NOR_DEFAULT_PAGE_SIZE	256

struct sfdp_param_hdr {
	uint16_t id;
	uint8_t len_dwords;
	uint32_t ptr;
};

static void decode_param_hdr(const uint8_t *raw, struct sfdp_param_hdr *hdr)
{
	hdr->id = (raw[7] << 8) | raw[0];
	hdr->len_dwords = raw[3];
	hdr->ptr = raw[4] | (raw[5] << 8) | (raw[6] << 16);
}

/* Find the BFPT, and the 4BAIT if there is one (its length is 0 if not) */
static TEE_Result find_tables(sfdp_read_func read, void *ctx,
			      struct sfdp_param_hdr *bfpt,
			      struct sfdp_param_hdr *bait)
{
	uint8_t raw[SFDP_HDR_SIZE] = { };
	struct sfdp_param_hdr hdr = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	bool found = false;
	unsigned int nph = 0;
	unsigned int n = 0;

	res = read(ctx, 0, raw, sizeof(raw));
	if (res)
		return res;

	if (get_le32(raw) != SFDP_SIGNATURE)
		return TEE_ERROR_ITEM_NOT_FOUND;

	/* Byte 6 is the number of parameter headers minus one */
	nph = MIN(raw[6] + 1U, (unsigned int)SFDP_MAX_PARAM_HDRS);

	*bait = (struct sfdp_param_hdr){ };
	for (n = 0; n < nph; n++) {
		res = read(ctx, SFDP_HDR_SIZE + n * SFDP_PARAM_HDR_SIZE, raw,
			   SFDP_PARAM_HDR_SIZE);
		if (res)
			return res;

		decode_param_hdr(raw, &hdr);
		if (hdr.id == SFDP_BFPT_ID && !found) {
			*bfpt = hdr;
			found = true;
		} else if (hdr.id == SFDP_4BAIT_ID && !bait->len_dwords) {
			*bait = hdr;
		}
	}

	return found ? TEE_SUCCESS : TEE_ERROR_BAD_FORMAT;
}

static TEE_Result decode_density(uint32_t dw2, uint64_t *size)
{
	uint32_t val = dw2 & ~BFPT_DW2_EXP;

	if (dw2 & BFPT_DW2_EXP) {
		/* Density is 2^val bits */
		if (val < 3)
			return TEE_ERROR_BAD_FORMAT;
		/* 4-byte addresses reach 4 GiB, 2^35 bits */
		if (val > 35)
			return TEE_ERROR_NOT_SUPPORTED;
		*size = BIT64(val - 3);
	} else {
		/* Density is val + 1 bits */
		*size = ((uint64_t)val + 1) / 8;
	}

	return *size ? TEE_SUCCESS : TEE_ERROR_BAD_FORMAT;
}

static void add_erase_type(struct spi_nor_geometry *geo, uint8_t size_exp,
			   uint8_t opcode)
{
	struct spi_nor_erase_type et = { };
	unsigned int n = 0;

	/* A size exponent of 0 marks an unused erase type */
	if (!size_exp || size_exp > 31)
		return;

	et.size = BIT32(size_exp);
	et.opcode = opcode;

	/* Insert sorted by increasing size, skip duplicates */
	for (n = 0; n < SPI_NOR_MAX_ERASE_TYPES; n++) {
		if (geo->erase[n].size == et.size)
			return;
		if (!geo->erase[n].size || geo->erase[n].size > et.size) {
			struct spi_nor_erase_type tmp = geo->erase[n];

			geo->erase[n] = et;
			et = tmp;
			if (!et.size)
				return;
		}
	}
}

/*
 * Add the BFPT erase types, with their 4BAIT opcodes if @bait is set:
 * erase types without a 4-byte opcode are then left out.
 */
static void add_erase_types(struct spi_nor_geometry *geo, const uint32_t *dw,
			    const uint32_t *bait)
{
	unsigned int n = 0;

	memset(geo->erase, 0, sizeof(geo->erase));

	for (n = 0; n < SPI_NOR_MAX_ERASE_TYPES; n++) {
		uint32_t erase = dw[BFPT_DW8 + n / 2] >> (16 * (n % 2));
		uint8_t opcode = (erase >> 8) & 0xff;

		if (bait) {
			if (!(bait[0] & BAIT_DW1_ERASE(n)))
				continue;
			opcode = (bait[1] >> (8 * n)) & 0xff;
		}
		add_erase_type(geo, erase & 0xff, opcode);
	}

	/* Older tables may only describe the 4 KiB erase in dword 1 */
	if (!bait && !geo->erase[0].size &&
	    (dw[BFPT_DW1] & BFPT_DW1_ERASE_4K_MASK) == BFPT_DW1_ERASE_4K)
		add_erase_type(geo, 12, (dw[BFPT_DW1] >> 8) & 0xff);
}

static void set_opcodes(struct spi_nor_geometry *geo, uint8_t addr_nbytes,
			uint8_t read_opcode, uint8_t pp_opcode)
{
	geo->addr_nbytes = addr_nbytes;
	geo->read_opcode = read_opcode;
	geo->pp_opcode = pp_opcode;
}

/* 3-byte addresses: a larger flash is used up to 16 MiB */
static void use_3b_addr(struct spi_nor_geometry *geo, const uint32_t *dw)
{
	set_opcodes(geo, 3, SPI_NOR_OP_READ, SPI_NOR_OP_PP);
	add_erase_types(geo, dw, NULL);

	if (geo->size > SPI_NOR_3B_ADDR_MAX) {
		IMSG("SFDP: no 4-byte address opcodes, using 16 of %"PRIu64
		     " MiB", geo->size / (1024 * 1024));
		geo->size = SPI_NOR_3B_ADDR_MAX;
	}
}

/*
 * Use the 4BAIT opcodes if the flash has a 4BAIT with 4-byte read, page
 * program and at least one erase type
 */
static TEE_Result use_4bait(sfdp_read_func read, void *ctx,
			    const struct sfdp_param_hdr *hdr,
			    const uint32_t *dw, struct spi_nor_geometry *geo,
			    bool *used)
{
	uint8_t raw[BAIT_DWORDS * 4] = { };
	uint32_t bait[BAIT_DWORDS] = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t need = BAIT_DW1_READ | BAIT_DW1_PP;

	*used = false;
	if (hdr->len_dwords < BAIT_DWORDS)
		return TEE_SUCCESS;

	res = read(ctx, hdr->ptr, raw, sizeof(raw));
	if (res)
		return res;

	bait[0] = get_le32(raw);
	bait[1] = get_le32(raw + 4);
	if ((bait[0] & need) != need)
		return TEE_SUCCESS;

	add_erase_types(geo, dw, bait);
	if (!geo->erase[0].size)
		return TEE_SUCCESS;

	set_opcodes(geo, 4, SPI_NOR_OP_READ_4B, SPI_NOR_OP_PP_4B);
	*used = true;

	return TEE_SUCCESS;
}

TEE_Result spi_nor_sfdp_parse(sfdp_read_func read, void *ctx,
			      struct spi_nor_geometry *geo)
{
	uint8_t raw[BFPT_MAX_DWORDS * 4] = { };
	struct sfdp_param_hdr bfpt = { };
	struct sfdp_param_hdr bait = { };
	uint32_t dw[BFPT_MAX_DWORDS] = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t addr_bytes = 0;
	bool used_4bait = false;
	unsigned int ndw = 0;
	unsigned int n = 0;

	res = find_tables(read, ctx, &bfpt, &bait);
	if (res)
		return res;

	if (bfpt.len_dwords < BFPT_MIN_DWORDS)
		return TEE_ERROR_BAD_FORMAT;

	ndw = MIN(bfpt.len_dwords, (uint8_t)BFPT_MAX_DWORDS);
	res = read(ctx, bfpt.ptr, raw, ndw * 4);
	if (res)
		return res;

	for (n = 0; n < ndw; n++)
		dw[n] = get_le32(raw + n * 4);

	memset(geo, 0, sizeof(*geo));

	res = decode_density(dw[BFPT_DW2], &geo->size);
	if (res)
		return res;

	addr_bytes = (dw[BFPT_DW1] & BFPT_DW1_ADDR_BYTES) >> 17;
	if (addr_bytes == BFPT_DW1_ADDR_4B) {
		/* The flash only takes 4-byte addresses */
		set_opcodes(geo, 4, SPI_NOR_OP_READ, SPI_NOR_OP_PP);
		add_erase_types(geo, dw, NULL);
	} else if (addr_bytes == BFPT_DW1_ADDR_3B ||
		   addr_bytes == BFPT_DW1_ADDR_3B_4B) {
		if (addr_bytes == BFPT_DW1_ADDR_3B_4B &&
		    geo->size > SPI_NOR_3B_ADDR_MAX) {
			res = use_4bait(read, ctx, &bait, dw, geo,
					&used_4bait);
			if (res)
				return res;
		}
		if (!used_4bait)
			use_3b_addr(geo, dw);
	} else {
		return TEE_ERROR_BAD_FORMAT;
	}

	if (!geo->erase[0].size || geo->erase[0].size > geo->size)
		return TEE_ERROR_BAD_FORMAT;

	if (ndw > BFPT_DW11)
		geo->page_size = BIT32((dw[BFPT_DW11] & BFPT_DW11_PAGE_EXP) >>
				       4);
	else
		geo->page_size = SPI_NOR_DEFAULT_PAGE_SIZE;

	if (geo->page_size > geo->erase[0].size) {
		EMSG("SFDP: page size %"PRIu32" above erase size %"PRIu32,
		     geo->page_size, geo->erase[0].size);
		return TEE_ERROR_BAD_FORMAT;
	}

	return TEE_SUCCESS;
}
