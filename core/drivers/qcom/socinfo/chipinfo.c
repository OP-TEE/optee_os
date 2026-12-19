// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <drivers/qcom/chipinfo.h>
#include <initcall.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>

#include "socinfo.h"

struct chipinfo_ctxt {
	bool initialized;
	enum chipinfo_id chip_id;
	uint32_t version;
	enum chipinfo_family family_id;
};

static struct chipinfo_ctxt chipinfo_ctxt;

uint32_t chipinfo_get_chip_version(void)
{
	if (!chipinfo_ctxt.initialized)
		return CHIPINFO_VERSION_UNKNOWN;

	return chipinfo_ctxt.version;
}

enum chipinfo_id chipinfo_get_chip_id(void)
{
	if (!chipinfo_ctxt.initialized)
		return CHIPINFO_ID_UNKNOWN;

	return chipinfo_ctxt.chip_id;
}

enum chipinfo_family chipinfo_get_chip_family(void)
{
	if (!chipinfo_ctxt.initialized)
		return CHIPINFO_FAMILY_UNKNOWN;

	return chipinfo_ctxt.family_id;
}

static TEE_Result qcom_chipinfo_init(void)
{
	const struct socinfo *si = NULL;
	size_t size = 0;
	uint32_t chip_id = 0;
	uint32_t chip_family = 0;
	TEE_Result res = TEE_ERROR_GENERIC;

	res = socinfo_get(&si, &size);
	if (res)
		return res;

	/* Bound the raw values before casting into the driver enums. */
	chip_id = si->chip_id;
	if (chip_id >= CHIPINFO_NUM_IDS)
		chip_id = CHIPINFO_ID_UNKNOWN;
	chipinfo_ctxt.chip_id = (enum chipinfo_id)chip_id;
	chipinfo_ctxt.version = si->chip_version;

	chipinfo_ctxt.family_id = CHIPINFO_FAMILY_UNKNOWN;
	if (SOCINFO_HAS(si, size, SOCINFO_FORMAT_V12, chip_family)) {
		chip_family = si->chip_family;
		if (chip_family >= CHIPINFO_NUM_FAMILIES)
			chip_family = CHIPINFO_FAMILY_UNKNOWN;
		chipinfo_ctxt.family_id = (enum chipinfo_family)chip_family;
	}

	chipinfo_ctxt.initialized = true;

	return TEE_SUCCESS;
}

/* Runs after SMEM's early_init(), whatever the link order */
service_init(qcom_chipinfo_init);
