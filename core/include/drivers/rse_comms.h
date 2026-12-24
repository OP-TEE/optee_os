/* SPDX-License-Identifier: BSD-2-Clause */

#ifndef RSE_COMMS_H
#define RSE_COMMS_H

#include <stddef.h>
#include <stdint.h>
#include <types_ext.h>
#include <tee_api_types.h>

TEE_Result rse_comms_init(paddr_t tx_base, paddr_t rx_base, size_t reg_size);

/*
 * Single-threaded boot-time communication.
 * Supports one input and one output vector.
 * Embedded protocol only.
 */
TEE_Result rse_psa_call(uint32_t handle, int16_t type,
			const void *input, size_t input_len,
			void *output, size_t *output_len,
			int32_t *service_status);

#endif
