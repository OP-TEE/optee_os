/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 Marvell.
 */

#ifndef __EHSM_HMAC_H__
#define __EHSM_HMAC_H__
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <ehsm.h>
#include <ehsm-security.h>

/*
 * Reset HMAC engine and zeroize key/digest registers
 *
 * @param       handle      Pointer to EHSM handle
 *
 * @return      SEC_NO_ERROR or SEC_HW_FAILURE
 */
struct ehsm_result ehsm_hmac_zeroize(struct ehsm_handle *handle);

/*
 * Compute HMAC over a message in a single command
 *
 * @param       handle          Pointer to EHSM handle
 * @param       hash_alg        Hash algorithm
 * @param[in]   key             Key, aligned to EHSM_ALIGNMENT,
 *                              zero-padded to a multiple of 4 bytes
 * @param       key_len         Key length in bytes
 * @param[in]   src             Message, aligned to EHSM_ALIGNMENT
 * @param       len             Message length in bytes
 * @param[out]  digest          Digest output, aligned to EHSM_ALIGNMENT
 * @param       endian_swap     Set true for big-endian key and data
 *
 * @return      SEC_NO_ERROR, SEC_INVALID_PARAMETER or SEC_HW_FAILURE
 */
struct ehsm_result ehsm_hmac_all_in_one(struct ehsm_handle *handle,
					enum ehsm_hash_alg hash_alg,
					const void *key, uint32_t key_len,
					const void *src, uint64_t len,
					void *digest, bool endian_swap);

static inline size_t ehsm_hmac_block_size(enum ehsm_hash_alg hash_alg)
{
	switch (hash_alg) {
	case EHSM_HASH_SHA224:
	case EHSM_HASH_SHA256:
		return 64;
	case EHSM_HASH_SHA384:
	case EHSM_HASH_SHA512:
		return 128;
	default:
		return 0;
	}
}

#endif /* __EHSM_HMAC_H__ */
