// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <drivers/qcom/platforminfo.h>
#include <initcall.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>

#include "socinfo.h"

struct platforminfo_ctxt {
	enum platforminfo_type type;
	uint32_t version;
	uint32_t subtype;
};

static struct platforminfo_ctxt platforminfo_ctxt;

enum platforminfo_type platforminfo_get_platform_type(void)
{
	return platforminfo_ctxt.type;
}

uint32_t platforminfo_get_platform_version(void)
{
	return platforminfo_ctxt.version;
}

uint32_t platforminfo_get_platform_subtype(void)
{
	return platforminfo_ctxt.subtype;
}

static TEE_Result qcom_platforminfo_init(void)
{
	const struct socinfo *si = NULL;
	size_t size = 0;
	uint32_t type = 0;
	TEE_Result res = TEE_ERROR_GENERIC;

	res = socinfo_get(&si, &size);
	if (res)
		return res;

	if (SOCINFO_HAS(si, size, SOCINFO_FORMAT_V3, platform_type)) {
		/* Bound the raw value before casting into the driver enum. */
		type = si->platform_type;
		if (type >= PLATFORMINFO_NUM_TYPES)
			type = PLATFORMINFO_TYPE_UNKNOWN;
		platforminfo_ctxt.type = (enum platforminfo_type)type;
	}

	if (SOCINFO_HAS(si, size, SOCINFO_FORMAT_V4, platform_version))
		platforminfo_ctxt.version = si->platform_version;

	if (SOCINFO_HAS(si, size, SOCINFO_FORMAT_V6, platform_subtype))
		platforminfo_ctxt.subtype = si->platform_subtype;

	return TEE_SUCCESS;
}

/* Runs after SMEM's early_init(), whatever the link order */
service_init(qcom_platforminfo_init);
