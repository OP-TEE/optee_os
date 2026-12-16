// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

/*
 * SPI-NOR self tests, run with the core self tests (xtest 1001) when
 * CFG_SPI_NOR_EMBEDDED_TEST is enabled. The SFDP parser tests need no flash.
 * The flash tests erase and program the partition labelled
 * SPI_NOR_TEST_PARTITION, on whichever flash declares it, and nothing else.
 * Without that partition they are skipped.
 */

#include <drivers/spi_nor.h>
#include <inttypes.h>
#include <io.h>
#include <string.h>
#include <tee_api_types.h>
#include <trace.h>
#include <util.h>

#include "spi_nor_priv.h"

#define SPI_NOR_TEST_PARTITION	"spi-nor-test"

/* Room for the partition tests: five units of the smallest erase size */
#define TEST_PART_MIN_UNITS	5

static unsigned int failures;

static void check(bool cond, const char *what, int line)
{
	if (!cond) {
		EMSG("SPI-NOR self test failed at line %d: %s", line, what);
		failures++;
	}
}

#define CHECK(cond)	check((cond), #cond, __LINE__)

/* SFDP header, BFPT and 4BAIT parameter headers, BFPT, 4BAIT */
#define IMG_BFPT	0x20
#define IMG_BAIT	(IMG_BFPT + 16 * 4)

struct sfdp_image {
	uint8_t data[IMG_BAIT + 2 * 4];
};

static TEE_Result image_read(void *ctx, uint32_t addr, void *buf, size_t len)
{
	struct sfdp_image *img = ctx;

	if (addr > sizeof(img->data) || len > sizeof(img->data) - addr)
		return TEE_ERROR_BAD_PARAMETERS;

	memcpy(buf, img->data + addr, len);

	return TEE_SUCCESS;
}

/*
 * 8 MiB, 4 KiB (type 2) and 64 KiB (type 1) erase, 256-byte pages, 3 or
 * 4-byte addresses. The 4BAIT, listed if @bait, has 4-byte read, page
 * program and both erase types.
 */
static void make_image(struct sfdp_image *img, uint8_t bfpt_dwords, bool bait)
{
	uint8_t *bfpt = img->data + IMG_BFPT;

	memset(img, 0, sizeof(*img));
	put_le32(img->data, 0x50444653);
	img->data[5] = 1;
	img->data[6] = bait ? 1 : 0;
	img->data[7] = 0xff;
	img->data[11] = bfpt_dwords;
	img->data[12] = IMG_BFPT;
	img->data[15] = 0xff;

	put_le32(bfpt, 0x1 | (0x20 << 8) | (0x1 << 17));
	put_le32(bfpt + 4, 8 * 1024 * 1024 * 8 - 1);
	put_le32(bfpt + 7 * 4, 16 | (0xd8 << 8) | (12 << 16) | (0x20 << 24));
	put_le32(bfpt + 10 * 4, 8 << 4);

	img->data[0x10] = 0x84;
	img->data[0x12] = 1;
	img->data[0x13] = 2;
	img->data[0x14] = IMG_BAIT;
	img->data[0x17] = 0xff;
	put_le32(img->data + IMG_BAIT, BIT(0) | BIT(6) | BIT(9) | BIT(10));
	put_le32(img->data + IMG_BAIT + 4, 0xdc | (0x21 << 8));
}

static void set_size(struct sfdp_image *img, uint32_t log2_bits)
{
	put_le32(img->data + IMG_BFPT + 4, BIT32(31) | log2_bits);
}

static void test_sfdp(void)
{
	struct spi_nor_geometry geo = { };
	struct sfdp_image img = { };

	make_image(&img, 16, false);
	CHECK(!spi_nor_sfdp_parse(image_read, &img, &geo));
	CHECK(geo.size == 8 * 1024 * 1024);
	CHECK(geo.page_size == 256);
	CHECK(geo.addr_nbytes == 3);
	CHECK(geo.read_opcode == 0x03 && geo.pp_opcode == 0x02);
	/* Erase types come out sorted by size whatever the table order */
	CHECK(geo.erase[0].size == 0x1000 && geo.erase[0].opcode == 0x20);
	CHECK(geo.erase[1].size == 0x10000 && geo.erase[1].opcode == 0xd8);
	CHECK(!geo.erase[2].size);

	/* Up to 16 MiB the 4BAIT is not used */
	make_image(&img, 16, true);
	set_size(&img, 27);
	CHECK(!spi_nor_sfdp_parse(image_read, &img, &geo));
	CHECK(geo.size == 16 * 1024 * 1024 && geo.addr_nbytes == 3);

	/* Above 16 MiB: the 4-byte opcodes of the 4BAIT */
	set_size(&img, 28);
	CHECK(!spi_nor_sfdp_parse(image_read, &img, &geo));
	CHECK(geo.size == 32 * 1024 * 1024);
	CHECK(geo.addr_nbytes == 4);
	CHECK(geo.read_opcode == 0x13 && geo.pp_opcode == 0x12);
	CHECK(geo.erase[0].size == 0x1000 && geo.erase[0].opcode == 0x21);
	CHECK(geo.erase[1].size == 0x10000 && geo.erase[1].opcode == 0xdc);

	/* An erase type without a 4-byte opcode is left out */
	put_le32(img.data + IMG_BAIT, BIT(0) | BIT(6) | BIT(10));
	CHECK(!spi_nor_sfdp_parse(image_read, &img, &geo));
	CHECK(geo.erase[0].size == 0x1000 && geo.erase[0].opcode == 0x21);
	CHECK(!geo.erase[1].size);

	/* No 4-byte page program: the first 16 MiB, 3-byte addresses */
	put_le32(img.data + IMG_BAIT, BIT(0) | BIT(9) | BIT(10));
	CHECK(!spi_nor_sfdp_parse(image_read, &img, &geo));
	CHECK(geo.size == 16 * 1024 * 1024 && geo.addr_nbytes == 3);
	CHECK(geo.read_opcode == 0x03 && geo.erase[0].opcode == 0x20);

	/* Same without a 4BAIT */
	make_image(&img, 16, false);
	set_size(&img, 28);
	CHECK(!spi_nor_sfdp_parse(image_read, &img, &geo));
	CHECK(geo.size == 16 * 1024 * 1024 && geo.addr_nbytes == 3);

	/* A flash that only takes 4-byte addresses, with the usual opcodes */
	make_image(&img, 16, false);
	put_le32(img.data + IMG_BFPT, 0x1 | (0x20 << 8) | (0x2 << 17));
	CHECK(!spi_nor_sfdp_parse(image_read, &img, &geo));
	CHECK(geo.addr_nbytes == 4 && geo.read_opcode == 0x03);

	/* JESD216 9-dword table: no page size field, default 256 */
	make_image(&img, 9, false);
	CHECK(!spi_nor_sfdp_parse(image_read, &img, &geo));
	CHECK(geo.page_size == 256);

	make_image(&img, 16, false);
	img.data[0] = 'X';
	CHECK(spi_nor_sfdp_parse(image_read, &img, &geo) ==
	      TEE_ERROR_ITEM_NOT_FOUND);

	make_image(&img, 8, false);
	CHECK(spi_nor_sfdp_parse(image_read, &img, &geo) ==
	      TEE_ERROR_BAD_FORMAT);

	/* 4 GiB is the largest size 4-byte addresses reach */
	make_image(&img, 16, true);
	set_size(&img, 35);
	CHECK(!spi_nor_sfdp_parse(image_read, &img, &geo));
	CHECK(geo.size == BIT64(32) && geo.addr_nbytes == 4);
	set_size(&img, 36);
	CHECK(spi_nor_sfdp_parse(image_read, &img, &geo) ==
	      TEE_ERROR_NOT_SUPPORTED);

	/* No erase type and no 4 KiB erase in dword 1 */
	make_image(&img, 16, false);
	put_le32(img.data + IMG_BFPT, 0);
	put_le32(img.data + IMG_BFPT + 7 * 4, 0);
	CHECK(spi_nor_sfdp_parse(image_read, &img, &geo) ==
	      TEE_ERROR_BAD_FORMAT);
}

static bool all_bytes(const uint8_t *buf, size_t len, uint8_t val)
{
	size_t n = 0;

	for (n = 0; n < len; n++)
		if (buf[n] != val)
			return false;

	return true;
}

static void test_nor(struct spi_nor *nor, uint64_t base, uint64_t size)
{
	struct spi_nor_info info = { };
	uint8_t data[64] = { };
	uint8_t buf[64] = { };
	uint64_t offs = 0;
	uint8_t byte = 0;
	size_t n = 0;

	spi_nor_get_info(nor, &info);
	CHECK(info.size >= base + size);
	CHECK(info.page_size >= sizeof(data));
	CHECK(info.erase_size > 2 * info.page_size);

	/*
	 * Erase the whole partition: the core picks the largest erase unit
	 * the alignment allows, so an aligned partition mixes erase sizes.
	 */
	CHECK(!spi_nor_erase(nor, base, size));
	CHECK(!spi_nor_read(nor, base + size - sizeof(buf), buf, sizeof(buf)));
	CHECK(all_bytes(buf, sizeof(buf), 0xff));

	/* A write across a page boundary is split and verified */
	for (n = 0; n < sizeof(data); n++)
		data[n] = n;
	offs = base + info.page_size - 20;
	CHECK(!spi_nor_write(nor, offs, data, sizeof(data)));
	CHECK(!spi_nor_read(nor, offs, buf, sizeof(buf)));
	CHECK(!memcmp(buf, data, sizeof(data)));

	/* Programming only clears bits: 0xf0 then 0x0f leaves 0x00 */
	offs = base + 2 * info.page_size;
	byte = 0xf0;
	CHECK(!spi_nor_write(nor, offs, &byte, 1));
	byte = 0x0f;
	CHECK(spi_nor_write(nor, offs, &byte, 1) ==
	      TEE_ERROR_STORAGE_NOT_AVAILABLE);
	CHECK(!spi_nor_read(nor, offs, &byte, 1));
	CHECK(byte == 0x00);

	/* Erase restores 0xff */
	CHECK(!spi_nor_erase(nor, base, info.erase_size));
	CHECK(!spi_nor_read(nor, offs, &byte, 1));
	CHECK(byte == 0xff);

	/* Misaligned and out-of-range requests are rejected */
	CHECK(spi_nor_erase(nor, base + info.page_size, info.erase_size) ==
	      TEE_ERROR_BAD_PARAMETERS);
	CHECK(spi_nor_erase(nor, base, info.page_size) ==
	      TEE_ERROR_BAD_PARAMETERS);
	CHECK(spi_nor_erase(nor, info.size, info.erase_size) ==
	      TEE_ERROR_BAD_PARAMETERS);
	CHECK(!spi_nor_read(nor, info.size - 1, &byte, 1));
	CHECK(spi_nor_read(nor, info.size, &byte, 1) ==
	      TEE_ERROR_BAD_PARAMETERS);
}

/*
 * Partition bookkeeping, within the range of the test partition: the caller
 * has removed that partition, so the test partitions cannot clash with it.
 */
static void test_partitions(struct spi_nor *nor, uint64_t base)
{
	struct spi_nor_partition *a = NULL;
	struct spi_nor_partition *b = NULL;
	struct spi_nor_info info = { };
	uint64_t u = 0;

	spi_nor_get_info(nor, &info);
	u = info.erase_size;

	CHECK(!spi_nor_add_partition(nor, "st-a", base, 2 * u, &a));
	CHECK(spi_nor_find_partition("st-a") == a);
	CHECK(a && a->nor == nor && a->offs == base && a->size == 2 * u);

	/* Overlaps, duplicate labels and bad ranges are rejected */
	CHECK(spi_nor_add_partition(nor, "st-b", base + u, 2 * u, &b) ==
	      TEE_ERROR_BAD_PARAMETERS);
	CHECK(spi_nor_add_partition(nor, "st-a", base + 4 * u, u, &b) ==
	      TEE_ERROR_BAD_PARAMETERS);
	CHECK(spi_nor_add_partition(nor, "st-b", base + 2 * u + info.page_size,
				    u, &b) == TEE_ERROR_BAD_PARAMETERS);
	CHECK(spi_nor_add_partition(nor, "st-b", base + 2 * u, 0, &b) ==
	      TEE_ERROR_BAD_PARAMETERS);
	CHECK(spi_nor_add_partition(nor, "", base + 2 * u, u, &b) ==
	      TEE_ERROR_BAD_PARAMETERS);
	CHECK(spi_nor_add_partition(nor, "st-b", info.size - u, 2 * u, &b) ==
	      TEE_ERROR_BAD_PARAMETERS);
	CHECK(!spi_nor_find_partition("st-b"));

	/* Adjacent is fine */
	CHECK(!spi_nor_add_partition(nor, "st-b", base + 2 * u, u, &b));
	CHECK(spi_nor_find_partition("st-b") == b);

	if (a)
		spi_nor_del_partition(a);
	if (b)
		spi_nor_del_partition(b);
	CHECK(!spi_nor_find_partition("st-a"));
	CHECK(!spi_nor_find_partition("st-b"));
}

static void test_flash(struct spi_nor_partition *part)
{
	struct spi_nor *nor = part->nor;
	struct spi_nor_info info = { };
	uint64_t base = part->offs;
	uint64_t size = part->size;

	spi_nor_get_info(nor, &info);
	if (size < TEST_PART_MIN_UNITS * info.erase_size) {
		EMSG("SPI-NOR self test: partition \"%s\" < %u erase units",
		     SPI_NOR_TEST_PARTITION, TEST_PART_MIN_UNITS);
		failures++;
		return;
	}

	IMSG("SPI-NOR self test on \"%s\" %#"PRIx64" + %#"PRIx64,
	     SPI_NOR_TEST_PARTITION, base, size);
	test_nor(nor, base, size);

	spi_nor_del_partition(part);
	test_partitions(nor, base);
	CHECK(!spi_nor_add_partition(nor, SPI_NOR_TEST_PARTITION, base, size,
				     NULL));
}

TEE_Result spi_nor_self_test(void)
{
	struct spi_nor_partition *part = NULL;

	failures = 0;
	test_sfdp();

	part = spi_nor_find_partition(SPI_NOR_TEST_PARTITION);
	if (part)
		test_flash(part);
	else
		IMSG("SPI-NOR self test: no \"%s\" partition, skip flash tests",
		     SPI_NOR_TEST_PARTITION);

	return failures ? TEE_ERROR_GENERIC : TEE_SUCCESS;
}
