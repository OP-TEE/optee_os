// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 *
 * TME use case: write a QFPROM configuration register.
 */

#include <drivers/qcom/tme/tme_intf.h>
#include <drivers/qcom/tme/tme_intf_defs.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>

#include "tme_message.h"
#include "tme_tags.h"

TEE_Result tme_write_config_register(enum tme_config_register_id register_id,
				     uint32_t value)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	struct tme_write_config_register_req req = {
		.id = (uint8_t)register_id,
		.value = value,
	};
	struct tme_write_config_register_rsp rsp = { };
	size_t response_len = sizeof(rsp);

	res = tme_transceive_message(TME_MSG_CBOR_TAG_WRITE_CONFIG_REGISTER,
				     &req, sizeof(req), &rsp, sizeof(rsp),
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
