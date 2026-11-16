/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __DRIVERS_QCOM_EL3_LSP_COMM_EL3_LSP_COMM_H
#define __DRIVERS_QCOM_EL3_LSP_COMM_EL3_LSP_COMM_H

#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>

/*
 * Number of registers, x6..x17, that a request and a response carry for the
 * service. x4 and x5 are reserved by el3_lsp_comm. In a request x4 is 0 and
 * x5 is the size of the input buffer. In a response x4 is the status of the
 * LSP and x5 is the size of the output buffer.
 */
#define EL3_LSP_COMM_NUM_REGS	12

/* Direct Request status from the QCOM TEE LSP */
#define EL3_LSP_COMM_LSP_ST_SUCCESS		0
/* The LSP could not do it */
#define EL3_LSP_COMM_LSP_ST_FAILURE		1
/* Bad register value or size */
#define EL3_LSP_COMM_LSP_ST_INVALID_PARAM	2
/* Unknown FID, UUID or command */
#define EL3_LSP_COMM_LSP_ST_NOT_SUPPORTED	3
/* Bad origin or sender */
#define EL3_LSP_COMM_LSP_ST_DENIED		4

/*
 * struct el3_lsp_msg - a request to a service of the TF-A QCOM TEE LSP and its
 * response
 *
 * @service_uuid:  UUID of the service of the LSP
 * @regs:          In: register values to send to the LSP service
 *                 Out: register values sent by LSP service in response
 * @in_buf:        Input buffer to pass to the LSP, or NULL if @in_size is 0
 * @in_size:       Size of @in_buf, at most the size of the shared page
 * @out_buf:       Buffer that receives the response of the LSP service,
 *                 or NULL if @out_size is 0
 * @out_size:      In: size of @out_buf, 0 if no response is expected.
 *                 Out: size of the response of the LSP, which is the number
 *                 of bytes written to @out_buf, 0 if the LSP wrote nothing.
 *                 It is only updated when the LSP reports success, or with
 *                 TEE_ERROR_SHORT_BUFFER.
 */
struct el3_lsp_msg {
	const TEE_UUID *service_uuid;
	uint64_t regs[EL3_LSP_COMM_NUM_REGS];
	const void *in_buf;
	size_t in_size;
	void *out_buf;
	size_t out_size;
};

/*
 * el3_lsp_send() - send a request to a service of the TF-A QCOM TEE LSP
 *
 * This sends the QCOM TEE LSP in TF-A an FFA_MSG_SEND_DIRECT_REQ2 SMC and
 * waits for the FFA_MSG_SEND_DIRECT_RESP2 response. A service of the LSP is
 * selected by its UUID.
 *
 * @msg:  The request, updated with the response, see struct el3_lsp_msg
 *
 * Return TEE_SUCCESS if the LSP reports success, error otherwise
 */
TEE_Result el3_lsp_send(struct el3_lsp_msg *msg);

#endif /* __DRIVERS_QCOM_EL3_LSP_COMM_EL3_LSP_COMM_H */
