/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, Angelo Compagnucci <angelo.compagnucci@gmail.com>
 */

#ifndef __SUNXI_CE_CRYPTO_H
#define __SUNXI_CE_CRYPTO_H

#include <crypto/crypto_impl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>

#define CE_HASH_MAX_BLOCK	128
#define CE_HASH_MAX_STATE	64

struct ce_hash_alg;

/* Hash state, also used by the HMAC */
struct sunxi_ce_hash {
	const struct ce_hash_alg *alg;
	uint8_t state[CE_HASH_MAX_STATE];
	uint8_t buf[CE_HASH_MAX_BLOCK];
	size_t buf_len;
	uint64_t total;
	bool started;
};

TEE_Result sunxi_ce_hash_init(struct sunxi_ce_hash *hs, uint32_t algo);
void sunxi_ce_hash_reset(struct sunxi_ce_hash *hs);
TEE_Result sunxi_ce_hash_update(struct sunxi_ce_hash *hs,
				const uint8_t *data, size_t len);
TEE_Result sunxi_ce_hash_final(struct sunxi_ce_hash *hs, uint8_t *digest,
			       size_t len);
size_t sunxi_ce_hash_block_size(const struct sunxi_ce_hash *hs);
size_t sunxi_ce_hash_digest_size(const struct sunxi_ce_hash *hs);

TEE_Result sunxi_ce_register_hash(void);
TEE_Result sunxi_ce_register_hmac(void);
TEE_Result sunxi_ce_register_cipher(void);

#endif /* __SUNXI_CE_CRYPTO_H */
