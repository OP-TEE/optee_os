// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Angelo Compagnucci <angelo.compagnucci@gmail.com>
 *
 * MD5, SHA-1 and SHA-2 on the Allwinner Crypto Engine. The CE hashes
 * whole blocks: the driver keeps the partial block and adds the padding.
 * Between two tasks, the state goes back to the CE as IV.
 */

#include <config.h>
#include <drivers/sunxi_ce.h>
#include <drvcrypt.h>
#include <drvcrypt_hash.h>
#include <malloc.h>
#include <string.h>
#include <string_ext.h>
#include <utee_defines.h>
#include <util.h>

#include "sunxi_ce_crypto.h"

struct ce_hash_alg {
	uint32_t algo;
	uint32_t ce_alg;
	size_t block_size;
	size_t digest_size;
	size_t state_size;
	size_t len_size;
	bool len_le;
	bool enabled;
};

static const struct ce_hash_alg ce_hash_algs[] = {
	{ TEE_ALG_MD5, SUNXI_CE_ALG_MD5, 64, 16, 16, 8, true,
	  IS_ENABLED(CFG_CRYPTO_MD5) },
	{ TEE_ALG_SHA1, SUNXI_CE_ALG_SHA1, 64, 20, 20, 8, false,
	  IS_ENABLED(CFG_CRYPTO_SHA1) },
	{ TEE_ALG_SHA224, SUNXI_CE_ALG_SHA224, 64, 28, 32, 8, false,
	  IS_ENABLED(CFG_CRYPTO_SHA224) },
	{ TEE_ALG_SHA256, SUNXI_CE_ALG_SHA256, 64, 32, 32, 8, false,
	  IS_ENABLED(CFG_CRYPTO_SHA256) },
	{ TEE_ALG_SHA384, SUNXI_CE_ALG_SHA384, 128, 48, 64, 16, false,
	  IS_ENABLED(CFG_CRYPTO_SHA384) },
	{ TEE_ALG_SHA512, SUNXI_CE_ALG_SHA512, 128, 64, 64, 16, false,
	  IS_ENABLED(CFG_CRYPTO_SHA512) },
};

struct ce_hash_ctx {
	struct crypto_hash_ctx hash_ctx;
	struct sunxi_ce_hash hs;
};

TEE_Result sunxi_ce_hash_init(struct sunxi_ce_hash *hs, uint32_t algo)
{
	size_t i = 0;

	for (i = 0; i < ARRAY_SIZE(ce_hash_algs); i++) {
		if (ce_hash_algs[i].algo == algo && ce_hash_algs[i].enabled) {
			hs->alg = &ce_hash_algs[i];
			sunxi_ce_hash_reset(hs);
			return TEE_SUCCESS;
		}
	}

	return TEE_ERROR_NOT_IMPLEMENTED;
}

void sunxi_ce_hash_reset(struct sunxi_ce_hash *hs)
{
	memzero_explicit(hs->state, sizeof(hs->state));
	memzero_explicit(hs->buf, sizeof(hs->buf));
	hs->buf_len = 0;
	hs->total = 0;
	hs->started = false;
}

size_t sunxi_ce_hash_block_size(const struct sunxi_ce_hash *hs)
{
	return hs->alg->block_size;
}

size_t sunxi_ce_hash_digest_size(const struct sunxi_ce_hash *hs)
{
	return hs->alg->digest_size;
}

/* Hash whole blocks: len is a multiple of the block size */
static TEE_Result ce_hash_blocks(struct sunxi_ce_hash *hs,
				 const uint8_t *data, size_t len)
{
	const struct ce_hash_alg *alg = hs->alg;
	struct sunxi_ce_dma *dma = NULL;
	TEE_Result res = TEE_SUCCESS;
	size_t n = 0;

	dma = sunxi_ce_get();
	if (!dma)
		return TEE_ERROR_GENERIC;

	while (len) {
		struct sunxi_ce_op op = {
			.common_ctl = alg->ce_alg,
			.dst = dma->out,
			.dst_len = alg->state_size,
		};

		n = MIN(len, ROUNDDOWN(SUNXI_CE_BUF_SIZE, alg->block_size));
		memcpy(dma->src, data, n);
		op.src = dma->src;
		op.src_len = n;
		if (hs->started) {
			memcpy(dma->iv, hs->state, alg->state_size);
			op.common_ctl |= SUNXI_CE_HASH_IV;
			op.iv = dma->iv;
		}

		res = sunxi_ce_run(&op);
		if (res)
			break;

		memcpy(hs->state, dma->out, alg->state_size);
		hs->started = true;
		data += n;
		len -= n;
	}

	sunxi_ce_put();

	return res;
}

TEE_Result sunxi_ce_hash_update(struct sunxi_ce_hash *hs,
				const uint8_t *data, size_t len)
{
	size_t bs = hs->alg->block_size;
	TEE_Result res = TEE_SUCCESS;
	size_t n = 0;

	if (!len)
		return TEE_SUCCESS;
	if (!data)
		return TEE_ERROR_BAD_PARAMETERS;

	hs->total += len;

	if (hs->buf_len) {
		n = MIN(bs - hs->buf_len, len);
		memcpy(hs->buf + hs->buf_len, data, n);
		hs->buf_len += n;
		data += n;
		len -= n;
		if (hs->buf_len < bs)
			return TEE_SUCCESS;

		res = ce_hash_blocks(hs, hs->buf, bs);
		if (res)
			return res;
		hs->buf_len = 0;
	}

	n = ROUNDDOWN(len, bs);
	if (n) {
		res = ce_hash_blocks(hs, data, n);
		if (res)
			return res;
	}

	memcpy(hs->buf, data + n, len - n);
	hs->buf_len = len - n;

	return TEE_SUCCESS;
}

TEE_Result sunxi_ce_hash_final(struct sunxi_ce_hash *hs, uint8_t *digest,
			       size_t len)
{
	const struct ce_hash_alg *alg = hs->alg;
	uint8_t pad[2 * CE_HASH_MAX_BLOCK] = { };
	uint64_t bits = hs->total * 8;
	size_t pad_len = 0;
	TEE_Result res = TEE_SUCCESS;
	size_t i = 0;

	if (!digest)
		return TEE_ERROR_BAD_PARAMETERS;

	/* Message tail, 0x80, zeros and the length in bits */
	memcpy(pad, hs->buf, hs->buf_len);
	pad[hs->buf_len] = 0x80;
	pad_len = ROUNDUP(hs->buf_len + 1 + alg->len_size, alg->block_size);
	for (i = 0; i < sizeof(bits); i++) {
		uint8_t b = bits >> (8 * i);

		if (alg->len_le)
			pad[pad_len - alg->len_size + i] = b;
		else
			pad[pad_len - 1 - i] = b;
	}

	res = ce_hash_blocks(hs, pad, pad_len);
	memzero_explicit(pad, sizeof(pad));
	if (!res)
		memcpy(digest, hs->state, MIN(len, alg->digest_size));

	sunxi_ce_hash_reset(hs);

	return res;
}

static struct ce_hash_ctx *to_ce_hash_ctx(struct crypto_hash_ctx *ctx)
{
	return container_of(ctx, struct ce_hash_ctx, hash_ctx);
}

static TEE_Result ce_hash_init(struct crypto_hash_ctx *ctx)
{
	sunxi_ce_hash_reset(&to_ce_hash_ctx(ctx)->hs);

	return TEE_SUCCESS;
}

static TEE_Result ce_hash_update(struct crypto_hash_ctx *ctx,
				 const uint8_t *data, size_t len)
{
	return sunxi_ce_hash_update(&to_ce_hash_ctx(ctx)->hs, data, len);
}

static TEE_Result ce_hash_final(struct crypto_hash_ctx *ctx,
				uint8_t *digest, size_t len)
{
	return sunxi_ce_hash_final(&to_ce_hash_ctx(ctx)->hs, digest, len);
}

static void ce_hash_free(struct crypto_hash_ctx *ctx)
{
	struct ce_hash_ctx *c = to_ce_hash_ctx(ctx);

	memzero_explicit(c, sizeof(*c));
	free(c);
}

static void ce_hash_copy_state(struct crypto_hash_ctx *dst_ctx,
			       struct crypto_hash_ctx *src_ctx)
{
	to_ce_hash_ctx(dst_ctx)->hs = to_ce_hash_ctx(src_ctx)->hs;
}

static const struct crypto_hash_ops ce_hash_ops = {
	.init = ce_hash_init,
	.update = ce_hash_update,
	.final = ce_hash_final,
	.free_ctx = ce_hash_free,
	.copy_state = ce_hash_copy_state,
};

static TEE_Result ce_hash_alloc(struct crypto_hash_ctx **ctx, uint32_t algo)
{
	struct ce_hash_ctx *c = calloc(1, sizeof(*c));
	TEE_Result res = TEE_SUCCESS;

	if (!c)
		return TEE_ERROR_OUT_OF_MEMORY;

	res = sunxi_ce_hash_init(&c->hs, algo);
	if (res) {
		free(c);
		return res;
	}

	c->hash_ctx.ops = &ce_hash_ops;
	*ctx = &c->hash_ctx;

	return TEE_SUCCESS;
}

TEE_Result sunxi_ce_register_hash(void)
{
	return drvcrypt_register_hash(ce_hash_alloc);
}
