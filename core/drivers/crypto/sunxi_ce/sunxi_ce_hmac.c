// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Angelo Compagnucci <angelo.compagnucci@gmail.com>
 *
 * HMAC (RFC 2104) on the hashes of the Allwinner Crypto Engine.
 */

#include <config.h>
#include <drvcrypt.h>
#include <drvcrypt_mac.h>
#include <malloc.h>
#include <string.h>
#include <string_ext.h>
#include <utee_defines.h>
#include <util.h>

#include "sunxi_ce_crypto.h"

#define HMAC_IPAD	0x36
#define HMAC_OPAD	0x5c

struct ce_hmac_ctx {
	struct crypto_mac_ctx mac_ctx;
	struct sunxi_ce_hash inner;
	/* Outer hash after the key block: ready for the inner digest */
	struct sunxi_ce_hash outer;
};

static struct ce_hmac_ctx *to_ce_hmac_ctx(struct crypto_mac_ctx *ctx)
{
	return container_of(ctx, struct ce_hmac_ctx, mac_ctx);
}

static TEE_Result ce_hmac_init(struct crypto_mac_ctx *ctx,
			       const uint8_t *key, size_t len)
{
	struct ce_hmac_ctx *c = to_ce_hmac_ctx(ctx);
	uint8_t k0[CE_HASH_MAX_BLOCK] = { };
	size_t bs = sunxi_ce_hash_block_size(&c->inner);
	TEE_Result res = TEE_SUCCESS;
	size_t i = 0;

	if (!key && len)
		return TEE_ERROR_BAD_PARAMETERS;

	sunxi_ce_hash_reset(&c->inner);
	sunxi_ce_hash_reset(&c->outer);

	/* A key longer than the block is replaced by its digest */
	if (len > bs) {
		res = sunxi_ce_hash_update(&c->inner, key, len);
		if (!res)
			res = sunxi_ce_hash_final(&c->inner, k0, sizeof(k0));
		if (res)
			goto out;
	} else if (len) {
		memcpy(k0, key, len);
	}

	for (i = 0; i < bs; i++)
		k0[i] ^= HMAC_IPAD;
	res = sunxi_ce_hash_update(&c->inner, k0, bs);
	if (res)
		goto out;

	for (i = 0; i < bs; i++)
		k0[i] ^= HMAC_IPAD ^ HMAC_OPAD;
	res = sunxi_ce_hash_update(&c->outer, k0, bs);

out:
	memzero_explicit(k0, sizeof(k0));

	return res;
}

static TEE_Result ce_hmac_update(struct crypto_mac_ctx *ctx,
				 const uint8_t *data, size_t len)
{
	return sunxi_ce_hash_update(&to_ce_hmac_ctx(ctx)->inner, data, len);
}

static TEE_Result ce_hmac_final(struct crypto_mac_ctx *ctx, uint8_t *digest,
				size_t len)
{
	struct ce_hmac_ctx *c = to_ce_hmac_ctx(ctx);
	uint8_t ih[TEE_MAX_HASH_SIZE] = { };
	size_t ds = sunxi_ce_hash_digest_size(&c->inner);
	TEE_Result res = TEE_SUCCESS;

	res = sunxi_ce_hash_final(&c->inner, ih, sizeof(ih));
	if (!res)
		res = sunxi_ce_hash_update(&c->outer, ih, ds);
	if (!res)
		res = sunxi_ce_hash_final(&c->outer, digest, len);

	memzero_explicit(ih, sizeof(ih));

	return res;
}

static void ce_hmac_free(struct crypto_mac_ctx *ctx)
{
	struct ce_hmac_ctx *c = to_ce_hmac_ctx(ctx);

	memzero_explicit(c, sizeof(*c));
	free(c);
}

static void ce_hmac_copy_state(struct crypto_mac_ctx *dst_ctx,
			       struct crypto_mac_ctx *src_ctx)
{
	struct ce_hmac_ctx *dst = to_ce_hmac_ctx(dst_ctx);
	struct ce_hmac_ctx *src = to_ce_hmac_ctx(src_ctx);

	dst->inner = src->inner;
	dst->outer = src->outer;
}

static const struct crypto_mac_ops ce_hmac_ops = {
	.init = ce_hmac_init,
	.update = ce_hmac_update,
	.final = ce_hmac_final,
	.free_ctx = ce_hmac_free,
	.copy_state = ce_hmac_copy_state,
};

static TEE_Result ce_hmac_alloc(struct crypto_mac_ctx **ctx, uint32_t algo)
{
	uint32_t hash_algo = TEE_ALG_HASH_ALGO(TEE_ALG_GET_MAIN_ALG(algo));
	struct ce_hmac_ctx *c = NULL;
	TEE_Result res = TEE_SUCCESS;

	if (!IS_ENABLED(CFG_CRYPTO_HMAC) ||
	    TEE_ALG_GET_CLASS(algo) != TEE_OPERATION_MAC)
		return TEE_ERROR_NOT_IMPLEMENTED;

	c = calloc(1, sizeof(*c));
	if (!c)
		return TEE_ERROR_OUT_OF_MEMORY;

	res = sunxi_ce_hash_init(&c->inner, hash_algo);
	if (!res)
		res = sunxi_ce_hash_init(&c->outer, hash_algo);
	if (res) {
		free(c);
		return res;
	}

	c->mac_ctx.ops = &ce_hmac_ops;
	*ctx = &c->mac_ctx;

	return TEE_SUCCESS;
}

TEE_Result sunxi_ce_register_hmac(void)
{
	return drvcrypt_register_hmac(ce_hmac_alloc);
}
