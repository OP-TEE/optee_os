// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 *
 * GPCE interconnect bandwidth voting.
 */

#include <drivers/qcom/icb/icbuarb.h>
#include <kernel/mutex.h>
#include <stddef.h>
#include <stdint.h>
#include <trace.h>

#include "gpce_icb.h"

/* CE0 to DDR bandwidth (bytes/s) required by the GPCE SHA-256 BAM path. */
#define GPCE_ICB_HIGH_AB	UINT64_C(111000000)
#define GPCE_ICB_HIGH_IB	UINT64_C(2400000000)

static struct icb_client *gpce_icb_client;
static size_t gpce_icb_refcount;
static struct mutex gpce_icb_mutex = MUTEX_INITIALIZER;

TEE_Result gpce_icb_vote_get(void)
{
	struct icb_bw_req high_req = {
		.ab = GPCE_ICB_HIGH_AB,
		.ib = GPCE_ICB_HIGH_IB,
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
