// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 Marvell.
 */

#include <stdint.h>

#include <ehsm.h>
#include <ehsm-hal.h>
#include <ehsm-hmac.h>
#include <ehsm-security.h>

struct ehsm_result ehsm_hmac_zeroize(struct ehsm_handle *handle)
{
	struct ehsm_command cmd = { };
	enum ehsm_status estat = STATUS_SUCCESS;

	cmd.opcode = BCM_HMAC_ZEROIZE;
	estat = ehsm_command(handle, &cmd);
	return ehsm_hw_result(estat);
}

struct ehsm_result ehsm_hmac_all_in_one(struct ehsm_handle *handle,
					enum ehsm_hash_alg hash_alg,
					const void *key, uint32_t key_len,
					const void *src, uint64_t len,
					void *digest, bool endian_swap)
{
	struct ehsm_command cmd = { };
	enum ehsm_status estat = STATUS_SUCCESS;

	if (!key || !key_len || !src || !digest ||
	    !ehsm_ptr_is_aligned(key) || !ehsm_ptr_is_aligned(src) ||
	    !ehsm_ptr_is_aligned(digest) || !ehsm_hmac_block_size(hash_alg))
		return ehsm_err_result(SEC_INVALID_PARAMETER);

	cmd.args[0] = hash_alg;
	cmd.args[1] = ehsm_addr_low(key);
	cmd.args[2] = ehsm_addr_hi(key);
	cmd.args[3] = key_len;
	cmd.args[4] = ehsm_addr_low(src);
	cmd.args[5] = ehsm_addr_hi(src);
	reg_pair_from_64(len, &cmd.args[7], &cmd.args[6]);
	cmd.args[8] = endian_swap;
	cmd.args[9] = ehsm_addr_low(digest);
	cmd.args[10] = ehsm_addr_hi(digest);
	cmd.opcode = EHSM_HMAC_ALL_IN_ONE;
	estat = ehsm_command(handle, &cmd);
	return ehsm_hw_result(estat);
}
