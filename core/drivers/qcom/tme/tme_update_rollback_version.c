// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 *
 * TME use case: antirollback version commit.
 */

#include <drivers/qcom/tme/tme_intf.h>
#include <drivers/qcom/tme/tme_intf_defs.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>

#include "tme_message.h"
#include "tme_tags.h"

TEE_Result tme_update_rollback_version(void)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	struct tme_update_rollback_version_rsp rsp = { };
	size_t response_len = sizeof(rsp);

	/*
	 * Empty request payload - see struct tme_update_rollback_version_rsp.
	 */
	res = tme_transceive_message(TME_MSG_CBOR_TAG_UPDATE_ROLLBACK_VERSION,
				     NULL, 0, &rsp, sizeof(rsp),
				     &response_len);
	if (res != TEE_SUCCESS)
		goto out;

	if (response_len != sizeof(rsp)) {
		res = TEE_ERROR_GENERIC;
		goto out;
	}

	if (rsp.status != 0U) {
		res = TEE_ERROR_GENERIC;
		goto out;
	}

	res = TEE_SUCCESS;

out:
	return res;
}
