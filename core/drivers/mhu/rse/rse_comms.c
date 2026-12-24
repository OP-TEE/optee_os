// SPDX-License-Identifier: BSD-2-Clause

#include <mm/core_mmu.h>
#include <mm/core_memprot.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <string_ext.h>
#include <tee_api_types.h>
#include <trace.h>
#include <util.h>

#include <drivers/mhu.h>
#include <drivers/rse_comms.h>

#define RSE_PROTOCOL_EMBED	0
#define RSE_CLIENT_ID		1
#define RSE_MAX_IOVEC		4
#define RSE_MAX_PAYLOAD		0x500

struct rse_header {
	uint8_t protocol_ver;
	uint8_t seq_num;
	uint16_t client_id;
} __packed;

struct rse_request {
	struct rse_header header;
	uint32_t handle;
	uint32_t ctrl_param;
	uint16_t io_size[RSE_MAX_IOVEC];
	uint8_t payload[RSE_MAX_PAYLOAD];
} __packed;

struct rse_reply {
	struct rse_header header;
	int32_t return_val;
	uint16_t out_size[RSE_MAX_IOVEC];
	uint8_t payload[RSE_MAX_PAYLOAD];
} __packed;

_Static_assert(sizeof(struct rse_header) == 4, "Invalid RSE header");
_Static_assert(offsetof(struct rse_request, payload) == 20,
	       "Invalid request header");
_Static_assert(offsetof(struct rse_reply, payload) == 16,
	       "Invalid reply header");

static struct rse_request tx_msg __aligned(4);
static struct rse_reply rx_msg __aligned(4);

static uint8_t seq_num = 1;
static bool initialized;
static bool transport_failed;

TEE_Result rse_comms_init(paddr_t tx_base, paddr_t rx_base, size_t reg_size)
{
	vaddr_t tx = 0;
	vaddr_t rx = 0;
	enum mhu_error_t err = MHU_ERR_NONE;

	if (initialized)
		return TEE_SUCCESS;

	tx = (vaddr_t)phys_to_virt(tx_base, MEM_AREA_IO_SEC, reg_size);
	rx = (vaddr_t)phys_to_virt(rx_base, MEM_AREA_IO_SEC, reg_size);
	if (!tx || !rx) {
		EMSG("RSE: MHU mapping missing");
		return TEE_ERROR_GENERIC;
	}

	err = mhu_init_sender(tx);
	if (err != MHU_ERR_NONE && err != MHU_ERR_ALREADY_INIT) {
		EMSG("RSE: sender init failed: %d", err);
		return TEE_ERROR_COMMUNICATION;
	}

	err = mhu_init_receiver(rx);
	if (err != MHU_ERR_NONE && err != MHU_ERR_ALREADY_INIT) {
		EMSG("RSE: receiver init failed: %d", err);
		return TEE_ERROR_COMMUNICATION;
	}

	initialized = true;

	return TEE_SUCCESS;
}

/*
 * Single-threaded boot-time proof of concept.
 * Supports exactly one input and one output vector.
 * Embedded protocol only.
 */
TEE_Result rse_psa_call(uint32_t handle, int16_t type,
			const void *input, size_t input_len,
			void *output, size_t *output_len,
			int32_t *service_status)
{
	TEE_Result res = TEE_ERROR_COMMUNICATION;
	enum mhu_error_t err = MHU_ERR_NONE;
	size_t tx_len = 0;
	size_t rx_len = sizeof(rx_msg);
	size_t header_len = offsetof(struct rse_reply, payload);
	size_t returned_len = 0;
	uint8_t request_seq = 0;

	if (!input || !input_len || !output || !output_len ||
	    !*output_len || !service_status)
		return TEE_ERROR_BAD_PARAMETERS;

	if (input_len > RSE_MAX_PAYLOAD || *output_len > RSE_MAX_PAYLOAD)
		return TEE_ERROR_BAD_PARAMETERS;

	if (transport_failed)
		return TEE_ERROR_BAD_STATE;

	*service_status = -1;

	if (!initialized)
		return TEE_ERROR_BAD_STATE;

	request_seq = seq_num++;

	memset(&tx_msg, 0, sizeof(tx_msg));
	memset(&rx_msg, 0, sizeof(rx_msg));

	tx_msg.header.protocol_ver = RSE_PROTOCOL_EMBED;
	tx_msg.header.seq_num = request_seq;
	tx_msg.header.client_id = RSE_CLIENT_ID;

	tx_msg.handle = handle;

	/*
	 * bits 15:0  = PSA call type
	 * bits 26:24 = input vector count
	 * bits 18:16 = output vector count
	 */
	tx_msg.ctrl_param = (uint16_t)type | (1U << 24) | (1U << 16);
	tx_msg.io_size[0] = input_len;
	tx_msg.io_size[1] = *output_len;

	memcpy(tx_msg.payload, input, input_len);

	tx_len = offsetof(struct rse_request, payload) + input_len;

	err = mhu_send_data((const uint8_t *)&tx_msg, tx_len);
	if (err != MHU_ERR_NONE) {
		EMSG("RSE: send failed: %d", err);
		transport_failed = true;
		res = TEE_ERROR_COMMUNICATION;
		goto out;
	}

	err = mhu_receive_data((uint8_t *)&rx_msg, &rx_len);

	if (err != MHU_ERR_NONE) {
		EMSG("RSE: receive failed: %d", err);
		transport_failed = true;
		res = TEE_ERROR_COMMUNICATION;
		goto out;
	}

	if (rx_len < header_len || rx_len > sizeof(rx_msg)) {
		EMSG("RSE: invalid reply length");
		res = TEE_ERROR_BAD_FORMAT;
		goto out;
	}

	if (rx_msg.header.protocol_ver != RSE_PROTOCOL_EMBED ||
	    rx_msg.header.seq_num != request_seq ||
	    rx_msg.header.client_id != RSE_CLIENT_ID) {
		EMSG("RSE: invalid reply header");
		res = TEE_ERROR_BAD_FORMAT;
		goto out;
	}

	returned_len = rx_msg.out_size[0];

	if (returned_len > rx_len - header_len) {
		EMSG("RSE: invalid payload length");
		res = TEE_ERROR_BAD_FORMAT;
		goto out;
	}

	if (returned_len > *output_len) {
		*output_len = returned_len;
		res = TEE_ERROR_SHORT_BUFFER;
		goto out;
	}

	*service_status = rx_msg.return_val;
	if (*service_status == 0)
		memcpy(output, rx_msg.payload, returned_len);

	*output_len = returned_len;

	res = TEE_SUCCESS;

out:
	memzero_explicit(&tx_msg, sizeof(tx_msg));
	memzero_explicit(&rx_msg, sizeof(rx_msg));

	return res;
}
