// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <drivers/qcom/chipinfo.h>
#include <drivers/qcom/platforminfo.h>
#include <drivers/qcom/smem.h>
#include <initcall.h>
#include <io.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <tee_api_types.h>
#include <util.h>

/*
 * Layout of the socinfo SMEM item populated by the boot firmware. This is a
 * fixed firmware ABI.
 *
 * Each format version appends fields at the end of the structure, and boot
 * firmware only populates fields up to the version it reports.
 */

/*
 * SMEM_HW_SW_BUILD_ID - SMEM item ID for the socinfo item. This value is
 * part of a fixed hardware/firmware ABI and must not be changed.
 */
#define SMEM_HW_SW_BUILD_ID	137U

/* First format version defining a field */
#define SOCINFO_FORMAT_V1	1U	/* chip_id, chip_version */
#define SOCINFO_FORMAT_V6	6U	/* platform_type, version and subtype */
#define SOCINFO_FORMAT_V12	12U	/* chip_family */

#define SOCINFO_BUILD_ID_LENGTH		32
#define SOCINFO_MAX_PMIC_DEVICES	3

struct socinfo_pmic {
	uint32_t pmic_model;
	uint32_t pmic_version;
};

struct socinfo {
	uint32_t format;
	uint32_t chip_id;
	uint32_t chip_version;
	char build_id[SOCINFO_BUILD_ID_LENGTH];
	uint32_t raw_chip_id;
	uint32_t raw_chip_version;
	uint32_t platform_type;
	uint32_t platform_version;
	uint32_t fusion;
	uint32_t platform_subtype;
	struct socinfo_pmic pmic_info[SOCINFO_MAX_PMIC_DEVICES];
	uint32_t foundry_id;
	uint32_t chip_serial;
	uint32_t num_pmics;
	uint32_t pmic_array_offset;
	uint32_t chip_family;
	uint32_t raw_device_family;
	uint32_t raw_device_number;
};

/* Minimum item size holding @field */
#define SOCINFO_SIZE_TO(field) \
	(offsetof(struct socinfo, field) + MEMBER_SIZE(struct socinfo, field))

/*
 * The format version says which fields the layout defines, not that the
 * item is large enough to hold them, so check both before reading a field.
 */
#define SOCINFO_HAS(si, size, fmt, field) \
	((si)->format >= (fmt) && (size) >= SOCINFO_SIZE_TO(field))

struct socinfo_ctxt {
	bool initialized;
	enum chipinfo_id chip_id;
	uint32_t chip_version;
	enum chipinfo_family chip_family;
	bool platform_valid;
	struct platforminfo platform;
};

static struct socinfo_ctxt socinfo_ctxt;

uint32_t chipinfo_get_chip_version(void)
{
	return socinfo_ctxt.chip_version;
}

enum chipinfo_id chipinfo_get_chip_id(void)
{
	return socinfo_ctxt.chip_id;
}

enum chipinfo_family chipinfo_get_chip_family(void)
{
	return socinfo_ctxt.chip_family;
}

TEE_Result platforminfo_get_info(struct platforminfo *info)
{
	if (!info)
		return TEE_ERROR_BAD_PARAMETERS;
	if (!socinfo_ctxt.initialized)
		return TEE_ERROR_BAD_STATE;
	if (!socinfo_ctxt.platform_valid)
		return TEE_ERROR_ITEM_NOT_FOUND;

	*info = socinfo_ctxt.platform;

	return TEE_SUCCESS;
}

/*
 * SMEM is device memory that the normal world can write: copy the item once
 * with aligned 32-bit reads and parse only the copy. @len is set to the
 * number of bytes copied, at most sizeof(*si).
 */
static TEE_Result socinfo_read(vaddr_t src, size_t size, struct socinfo *si,
			       size_t *len)
{
	uint32_t v = 0;
	size_t n = 0;

	if (!IS_ALIGNED(src, sizeof(uint32_t)))
		return TEE_ERROR_BAD_FORMAT;

	*len = ROUNDDOWN(MIN(size, sizeof(*si)), sizeof(uint32_t));
	for (n = 0; n < *len; n += sizeof(v)) {
		v = io_read32(src + n);
		memcpy((uint8_t *)si + n, &v, sizeof(v));
	}

	return TEE_SUCCESS;
}

static TEE_Result qcom_socinfo_init(void)
{
	struct socinfo copy = { };
	const struct socinfo *si = &copy;
	struct socinfo_ctxt *ctxt = &socinfo_ctxt;
	void *ptr = NULL;
	size_t item_size = 0;
	size_t size = 0;
	uint32_t chip_id = 0;
	uint32_t chip_family = 0;
	TEE_Result res = TEE_ERROR_GENERIC;

	res = qcom_smem_lookup(QCOM_SMEM_HOST_COMMON, SMEM_HW_SW_BUILD_ID,
			       &ptr, &item_size);
	if (res)
		return res;
	if (!ptr)
		return TEE_ERROR_BAD_FORMAT;

	res = socinfo_read((vaddr_t)ptr, item_size, &copy, &size);
	if (res)
		return res;

	if (size < SOCINFO_SIZE_TO(format) ||
	    !SOCINFO_HAS(si, size, SOCINFO_FORMAT_V1, chip_version))
		return TEE_ERROR_BAD_FORMAT;

	/* Bound the raw values before casting into the driver enums. */
	chip_id = si->chip_id;
	if (chip_id >= CHIPINFO_NUM_IDS)
		chip_id = CHIPINFO_ID_UNKNOWN;
	ctxt->chip_id = (enum chipinfo_id)chip_id;
	ctxt->chip_version = si->chip_version;

	ctxt->chip_family = CHIPINFO_FAMILY_UNKNOWN;
	if (SOCINFO_HAS(si, size, SOCINFO_FORMAT_V12, chip_family)) {
		chip_family = si->chip_family;
		if (chip_family >= CHIPINFO_NUM_FAMILIES)
			chip_family = CHIPINFO_FAMILY_UNKNOWN;
		ctxt->chip_family = (enum chipinfo_family)chip_family;
	}

	/* Platform type, version and subtype are all defined from format 6 */
	if (SOCINFO_HAS(si, size, SOCINFO_FORMAT_V6, platform_subtype)) {
		ctxt->platform.type = si->platform_type;
		ctxt->platform.version = si->platform_version;
		ctxt->platform.subtype = si->platform_subtype;
		ctxt->platform_valid = true;
	}

	ctxt->initialized = true;

	return TEE_SUCCESS;
}

/* Runs after SMEM's early_init(), whatever the link order */
service_init(qcom_socinfo_init);
