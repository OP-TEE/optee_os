// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 *
 * TME use case: antirollback version commit.
 */

#include <drivers/qcom/tme/tme_intf.h>
#include <drivers/qcom/tme/tme_intf_defs.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>
#include <trace.h>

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
	IMSG("TMPDBG: tme update rollback: sending request"); /* TEMP, remove */
	res = tme_transceive_message(TME_MSG_CBOR_TAG_UPDATE_ROLLBACK_VERSION,
				     NULL, 0, &rsp, sizeof(rsp),
				     &response_len);
	IMSG("TMPDBG: tme update rollback: transceive res %#"PRIx32
	     " rsp len %zu", res, response_len); /* TEMP, remove */
	if (res != TEE_SUCCESS)
		goto bail;

	if (response_len != sizeof(rsp)) {
		EMSG("TME: unexpected rollback response length %zu, want %zu",
		     response_len, sizeof(rsp));
		res = TEE_ERROR_GENERIC;
		goto bail;
	}

	IMSG("TMPDBG: tme update rollback: status %#"PRIx32" err_addr %#"PRIx32,
	     rsp.status, rsp.err_addr); /* TEMP, remove */
	res = (rsp.status == 0U) ? TEE_SUCCESS : TEE_ERROR_GENERIC;

bail:
	return res;
}
