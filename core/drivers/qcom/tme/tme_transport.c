// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 *
 * Transport of the messages between tme_intf and the TME, through the TME
 * service of the logical partition (LSP) of the TF-A.
 *
 * The TME answers a request some time after it has accepted it, so a message
 * is exchanged in two steps asynchronously:
 * the request is submitted and gets a handle, then the handle is polled until
 * the TME has the response. The retries and the waiting are done here, the
 * TF-A makes one attempt per command.
 *
 *   TME_CMD_SEND_REQ
 *     in : regs[0] = TME_CMD_SEND_REQ
 *     out: regs[0] = status of the TME: 0 if it accepted the request,
 *                    TME_ERR_AGAIN if it is busy, another enum tme_err
 *                    otherwise
 *          regs[1] = handle of the request, valid if regs[0] is 0
 *
 *   TME_CMD_AWAIT_RESP
 *     in : regs[0] = TME_CMD_AWAIT_RESP
 *          regs[1] = handle returned by TME_CMD_SEND_REQ
 *          regs[2] = size of the buffer for the response
 *     out: regs[0] = status of the TME: 0 if the response is there,
 *                    TME_ERR_IN_PROGRESS if it has not answered yet, another
 *                    enum tme_err otherwise
 *
 */

#include <drivers/qcom/el3_lsp_comm/el3_lsp_comm.h>
#include <inttypes.h>
#include <kernel/delay.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>
#include <trace.h>
#include <util.h>

#include "tme_transport.h"

/* UUID of the TME service of the QCOM TEE LSP */
static const TEE_UUID tme_uuid = {
	0x4dd829e1, 0x7cf3, 0x4dcf,
	{ 0x9e, 0xcc, 0xbd, 0xa4, 0x10, 0xaa, 0x53, 0xe1 }
};

/* Commands of the TME service, sent in regs[TME_REG_CMD] */
#define TME_CMD_SEND_REQ	  1	/* Submit a request, get a handle */
#define TME_CMD_AWAIT_RESP	  2	/* Poll a handle for the response */

/* Index in regs[] of the arguments and of the results of the commands */
#define TME_REG_CMD		        0	/* in: command */
#define TME_REG_STATUS		    0	/* out: status of the TME */
#define TME_REG_HANDLE		    1	/* SEND_REQ out, AWAIT_RESP in */
#define TME_REG_RSP_CAPACITY	2	/* AWAIT_RESP in: response capacity */

/* Status of the TME service, regs[TME_REG_STATUS], 0 is success. */
enum tme_err {
	TME_ERR_FAILURE = 1,		/* Generic failure */
	TME_ERR_AGAIN = 9,		/* The TME is busy, try again */
	TME_ERR_IN_PROGRESS = 12,	/* The TME has not answered yet */
	TME_ERR_NO_MEMORY = 15,
	TME_ERR_INVALID_ARG = 16,	/* Bad argument or stale handle */
	TME_ERR_BAD_DATA = 20,		/* Bad version, CRC or transaction ID */
	TME_ERR_DATA_TOO_LARGE = 23,	/* Request or response too large */
	TME_ERR_NO_DEV = 24,		/* No link to the TME */
	TME_ERR_TIMER_EXP = 30,
};

/* Delay between retries while the submit/poll loops wait on the TME */
#define TME_TRANSPORT_RETRY_DELAY_MS	5U
#define TME_TRANSPORT_POLL_DELAY_MS     5U

static TEE_Result tme_err_to_result(uint64_t status)
{
	switch (status) {
	case TME_ERR_INVALID_ARG:
		return TEE_ERROR_BAD_PARAMETERS;
	case TME_ERR_DATA_TOO_LARGE:
		return TEE_ERROR_SHORT_BUFFER;
	case TME_ERR_BAD_DATA:
	case TME_ERR_NO_DEV:
		return TEE_ERROR_COMMUNICATION;
	case TME_ERR_NO_MEMORY:
		return TEE_ERROR_OUT_OF_MEMORY;
	case TME_ERR_TIMER_EXP:
		return TEE_ERROR_TIMEOUT;
	default:
		return TEE_ERROR_GENERIC;
	}
}

/*
 * Submit the TME request and obtain an async handle.
 *
 * Retries on TME_ERR_AGAIN (TME busy) until @tref_usecs, a tick counter from
 * timeout_init_us(), has expired.
 */
static TEE_Result tme_transport_send_req(void *req, size_t req_size,
					 uint32_t *handle, uint64_t tref_usecs)
{
	do {
		struct el3_lsp_msg msg = {
			.service_uuid = &tme_uuid,
			.regs = { [TME_REG_CMD] = TME_CMD_SEND_REQ },
			.in_buf = req,
			.in_size = req_size,
		};
		TEE_Result res = TEE_SUCCESS;
		uint64_t tme_status = 0;

		res = el3_lsp_send(&msg);
		if (res != TEE_SUCCESS) {
			EMSG("TME submit transport failure: result %#"PRIx32,
			     res);
			return res;
		}

		tme_status = msg.regs[TME_REG_STATUS];
		if (tme_status != TME_ERR_AGAIN) {
			/* Got a non retry status */
			if (tme_status) {
				res = tme_err_to_result(tme_status);
				EMSG("TME submit failed: status %"PRIu64
				     ", result %#"PRIx32, tme_status, res);
				return res;
			}

			*handle = (uint32_t)msg.regs[TME_REG_HANDLE];
			return TEE_SUCCESS;
		}

		/* TME is busy, wait the retry delay before trying again */
		mdelay(TME_TRANSPORT_RETRY_DELAY_MS);
	} while (!timeout_elapsed(tref_usecs));

	return TEE_ERROR_TIMEOUT;
}

/*
 * Poll for the TME response corresponding to a previously submitted
 * handle.
 *
 * Retries on TME_ERR_IN_PROGRESS until @tref_usecs, a tick counter from
 * timeout_init_us(), has expired.
 */
static TEE_Result tme_transport_await_resp(uint32_t handle, void *resp,
					   size_t *resp_size,
					   uint64_t tref_usecs)
{
	size_t resp_capacity = *resp_size;

	do {
		struct el3_lsp_msg msg = {
			.service_uuid = &tme_uuid,
			.regs = {
				[TME_REG_CMD] = TME_CMD_AWAIT_RESP,
				[TME_REG_HANDLE] = handle,
				[TME_REG_RSP_CAPACITY] = resp_capacity,
			},
			.out_buf = resp,
			.out_size = resp_capacity,
		};
		TEE_Result res = TEE_SUCCESS;
		uint64_t tme_status = 0;

		res = el3_lsp_send(&msg);
		if (res == TEE_ERROR_SHORT_BUFFER) {
			/*
			 * TME wrote a response length which is larger than the
			 * supported response length
			 */
			*resp_size = msg.out_size;
			EMSG("TME poll: rsp_len %zu exceeds capacity %zu",
			     msg.out_size, resp_capacity);
			return res;
		}
		if (res != TEE_SUCCESS) {
			EMSG("TME poll transport failure: result %#"PRIx32,
			     res);
			return res;
		}

		tme_status = msg.regs[TME_REG_STATUS];
		if (tme_status != TME_ERR_IN_PROGRESS) {
			/* Got a non retry status */
			if (tme_status) {
				res = tme_err_to_result(tme_status);
				EMSG("TME poll failed: status %"PRIu64
				     ", result %#"PRIx32, tme_status, res);
				return res;
			}

			*resp_size = msg.out_size;
			return TEE_SUCCESS;
		}

		/* TME has not finished, wait the poll delay before polling */
		mdelay(TME_TRANSPORT_POLL_DELAY_MS);
	} while (!timeout_elapsed(tref_usecs));

	return TEE_ERROR_TIMEOUT;
}

TEE_Result tme_transport_transceive(void *req, size_t req_size, void *resp,
				    size_t *resp_size, uint32_t timeout_ms)
{
	TEE_Result res = TEE_SUCCESS;
	uint32_t timeout_us = 0;
	uint64_t tref_usecs = 0;
	uint32_t handle = 0;

	if (!req || !resp || !resp_size || !req_size || !*resp_size ||
	    MUL_OVERFLOW(timeout_ms, 1000, &timeout_us))
		return TEE_ERROR_BAD_PARAMETERS;

	/* One timeout for submitting the request and for polling */
	tref_usecs = timeout_init_us(timeout_us);

	res = tme_transport_send_req(req, req_size, &handle, tref_usecs);
	if (res != TEE_SUCCESS)
		return res;

	return tme_transport_await_resp(handle, resp, resp_size, tref_usecs);
}
