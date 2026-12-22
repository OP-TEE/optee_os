// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 *
 * GPCE interconnect bandwidth voting.
 */

#include <drivers/qcom/icb/icbuarb.h>
#include <kernel/mutex.h>
#include <platform_config.h>
#include <stddef.h>
#include <stdint.h>
#include <trace.h>

#include "gpce_icb.h"

static struct icb_client *gpce_icb_client;
static size_t gpce_icb_refcount;
static struct mutex gpce_icb_mutex = MUTEX_INITIALIZER;

TEE_Result gpce_icb_vote_get(void)
{
	struct icb_bw_req high_req = {
		.ab = QCOM_GPCE_ICB_AB,
		.ib = QCOM_GPCE_ICB_IB,
	};

	mutex_lock(&gpce_icb_mutex);
	if (!gpce_icb_client) {
		gpce_icb_client =
			icbuarb_create_client(ICBID_MASTER_CRYPTO_CORE0,
					      ICBID_SLAVE_EBI1);
		if (!gpce_icb_client) {
			EMSG("GPCE: cannot create ICB client for CE0 to DDR");
			mutex_unlock(&gpce_icb_mutex);
			return TEE_ERROR_BAD_STATE;
		}

		if (!icbuarb_issue_request(gpce_icb_client, &high_req)) {
			EMSG("GPCE: failed to request ICB bandwidth");
			(void)icbuarb_destroy_client(gpce_icb_client);
			gpce_icb_client = NULL;
			mutex_unlock(&gpce_icb_mutex);
			return TEE_ERROR_GENERIC;
		}
	}

	gpce_icb_refcount++;
	mutex_unlock(&gpce_icb_mutex);
	return TEE_SUCCESS;
}

TEE_Result gpce_icb_vote_put(void)
{
	TEE_Result ret = TEE_SUCCESS;

	mutex_lock(&gpce_icb_mutex);
	if (!gpce_icb_refcount || !gpce_icb_client) {
		ret = TEE_ERROR_BAD_STATE;
		goto out;
	}

	gpce_icb_refcount--;
	if (gpce_icb_refcount)
		goto out;

	if (!icbuarb_destroy_client(gpce_icb_client)) {
		EMSG("GPCE: failed to release ICB bandwidth");
		gpce_icb_refcount++;
		ret = TEE_ERROR_GENERIC;
		goto out;
	}

	gpce_icb_client = NULL;
out:
	mutex_unlock(&gpce_icb_mutex);
	return ret;
}
