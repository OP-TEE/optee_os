/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __DRIVERS_QCOM_SOCINFO_SOCINFO_H
#define __DRIVERS_QCOM_SOCINFO_SOCINFO_H

#include <drivers/qcom/smem.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>
#include <util.h>

/*
 * Layout of the socinfo SMEM item populated by the boot firmware and shared
 * by the Chipinfo and PlatformInfo drivers. This is a fixed firmware ABI.
 *
 * Each format version appends fields at the end of the structure, and boot
 * firmware only populates fields up to the version it reports. Only the
 * fields up to format 12 are described here; later fields are not used.
 */

/*
 * SMEM_HW_SW_BUILD_ID - SMEM item ID for the socinfo item. This value is
 * part of a fixed hardware/firmware ABI and must not be changed.
 */
#define SMEM_HW_SW_BUILD_ID	137U

/* First format version defining a field */
#define SOCINFO_FORMAT_V1	1U	/* chip_id, chip_version */
#define SOCINFO_FORMAT_V3	3U	/* platform_type */
#define SOCINFO_FORMAT_V4	4U	/* platform_version */
#define SOCINFO_FORMAT_V6	6U	/* platform_subtype */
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

/*
 * Look up the socinfo item. On success, @si points to an item holding at
 * least the format 1 fields and @size is its size in bytes.
 */
static inline TEE_Result socinfo_get(const struct socinfo **si, size_t *size)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	void *ptr = NULL;

	res = qcom_smem_lookup(QCOM_SMEM_HOST_COMMON, SMEM_HW_SW_BUILD_ID,
			       &ptr, size);
	if (res)
		return res;

	*si = ptr;
	if (!*si || *size < SOCINFO_SIZE_TO(format) ||
	    !SOCINFO_HAS(*si, *size, SOCINFO_FORMAT_V1, chip_version))
		return TEE_ERROR_BAD_FORMAT;

	return TEE_SUCCESS;
}

#endif /* __DRIVERS_QCOM_SOCINFO_SOCINFO_H */
