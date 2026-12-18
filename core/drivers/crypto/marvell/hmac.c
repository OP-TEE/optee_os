// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Marvell
 */

#include <assert.h>
#include <crypto/crypto.h>
#include <crypto/crypto_impl.h>
#include <drvcrypt.h>
#include <drvcrypt_mac.h>
#include <initcall.h>
#include <stdlib.h>
#include <string.h>
#include <string_ext.h>
#include <tee_api_types.h>
#include <trace.h>
#include <utee_defines.h>
#include <util.h>

#include <ehsm-hmac.h>
#include "mrvl_ehsm_cryp.h"

#define HMAC_MAX_BLOCK_SIZE	128
#define HMAC_MSG_INIT_SIZE	512
#define HMAC_MSG_MAX_SIZE	(8 * 1024)
#define HMAC_ENDIAN_SWAP	false

struct mrvl_hmac_ctx {
	struct crypto_mac_ctx mac_ctx;
	uint32_t algo;
	enum ehsm_hash_alg hash_alg;
	uint8_t *key;
	size_t key_len;
	uint8_t *msg;
	size_t msg_len;
	size_t msg_cap;
	struct crypto_mac_ctx *sw_ctx;
	bool bad_state;
};

static const struct crypto_mac_ops mrvl_hmac_ops;

static struct mrvl_hmac_ctx *to_mrvl_hmac_ctx(struct crypto_mac_ctx *ctx)
{
	assert(ctx && ctx->ops == &mrvl_hmac_ops);

	return container_of(ctx, struct mrvl_hmac_ctx, mac_ctx);
}

static TEE_Result sw_alloc_ctx(uint32_t algo, struct crypto_mac_ctx **ctx)
{
	switch (algo) {
	case TEE_ALG_HMAC_SHA224:
		return crypto_hmac_sha224_alloc_ctx(ctx);
	case TEE_ALG_HMAC_SHA256:
		return crypto_hmac_sha256_alloc_ctx(ctx);
	case TEE_ALG_HMAC_SHA384:
		return crypto_hmac_sha384_alloc_ctx(ctx);
	case TEE_ALG_HMAC_SHA512:
		return crypto_hmac_sha512_alloc_ctx(ctx);
	default:
		return TEE_ERROR_NOT_IMPLEMENTED;
	}
}

/* Replay the key and buffered message into a software HMAC context */
static TEE_Result switch_to_sw(struct mrvl_hmac_ctx *c)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	res = sw_alloc_ctx(c->algo, &c->sw_ctx);
	if (!res)
		res = crypto_mac_init(c->sw_ctx, c->key, c->key_len);
	if (!res && c->msg_len)
		res = crypto_mac_update(c->sw_ctx, c->msg, c->msg_len);

	memzero_explicit(c->msg, c->msg_len);
	c->msg_len = 0;
	if (res)
		c->bad_state = true;

	return res;
}

static TEE_Result hash_key(struct mrvl_hmac_ctx *c, const uint8_t *key,
			   size_t len)
{
	uint32_t hash_algo = TEE_ALG_HASH_ALGO(TEE_ALG_GET_MAIN_ALG(c->algo));
	size_t digest_len = TEE_ALG_GET_DIGEST_SIZE(c->algo);
	TEE_Result res = TEE_ERROR_GENERIC;
	void *h = NULL;

	res = crypto_hash_alloc_ctx(&h, hash_algo);
	if (res)
		return res;

	res = crypto_hash_init(h);
	if (!res)
		res = crypto_hash_update(h, key, len);
	if (!res)
		res = crypto_hash_final(h, c->key, digest_len);
	crypto_hash_free_ctx(h);

	if (!res)
		c->key_len = digest_len;

	return res;
}

static TEE_Result grow_msg(struct mrvl_hmac_ctx *c, size_t need)
{
	size_t cap = ROUNDUP(need, HMAC_MSG_INIT_SIZE);
	uint8_t *buf = NULL;

	cap = MIN(cap, (size_t)HMAC_MSG_MAX_SIZE);

	buf = mrvl_ehsm_mem_alloc(cap);
	if (!buf)
		return TEE_ERROR_OUT_OF_MEMORY;

	memcpy(buf, c->msg, c->msg_len);
	memzero_explicit(c->msg, c->msg_len);
	mrvl_ehsm_mem_free(c->msg);
	c->msg = buf;
	c->msg_cap = cap;

	return TEE_SUCCESS;
}

static void reset_state(struct mrvl_hmac_ctx *c)
{
	crypto_mac_free_ctx(c->sw_ctx);
	c->sw_ctx = NULL;
	memzero_explicit(c->msg, c->msg_len);
	c->msg_len = 0;
	c->bad_state = false;
}

static TEE_Result mrvl_hmac_init(struct crypto_mac_ctx *ctx,
				 const uint8_t *key, size_t len)
{
	struct mrvl_hmac_ctx *c = to_mrvl_hmac_ctx(ctx);
	TEE_Result res = TEE_SUCCESS;

	reset_state(c);
	memzero_explicit(c->key, HMAC_MAX_BLOCK_SIZE);
	c->key_len = 0;

	if (len > ehsm_hmac_block_size(c->hash_alg)) {
		res = hash_key(c, key, len);
	} else if (len) {
		memcpy(c->key, key, len);
		c->key_len = len;
	} else {
		/* HMAC zero-pads the key, so empty equals one zero byte */
		c->key_len = 1;
	}

	if (res)
		c->bad_state = true;

	return res;
}

static TEE_Result mrvl_hmac_update(struct crypto_mac_ctx *ctx,
				   const uint8_t *data, size_t len)
{
	struct mrvl_hmac_ctx *c = to_mrvl_hmac_ctx(ctx);
	TEE_Result res = TEE_SUCCESS;
	size_t need = 0;

	if (c->bad_state)
		return TEE_ERROR_BAD_STATE;
	if (!len)
		return TEE_SUCCESS;
	if (c->sw_ctx)
		return crypto_mac_update(c->sw_ctx, data, len);

	if (ADD_OVERFLOW(c->msg_len, len, &need) || need > HMAC_MSG_MAX_SIZE) {
		res = switch_to_sw(c);
		if (res)
			return res;
		return crypto_mac_update(c->sw_ctx, data, len);
	}

	if (need > c->msg_cap) {
		res = grow_msg(c, need);
		if (res) {
			DMSG("eHSM hmac alloc failed, using software");
			res = switch_to_sw(c);
			if (res)
				return res;
			return crypto_mac_update(c->sw_ctx, data, len);
		}
	}

	memcpy(c->msg + c->msg_len, data, len);
	c->msg_len = need;

	return TEE_SUCCESS;
}

static TEE_Result mrvl_hmac_final(struct crypto_mac_ctx *ctx,
				  uint8_t *digest, size_t len)
{
	struct mrvl_hmac_ctx *c = to_mrvl_hmac_ctx(ctx);
	TEE_Result res = TEE_SUCCESS;
	uint8_t *out = NULL;

	if (c->bad_state)
		return TEE_ERROR_BAD_STATE;
	if (c->sw_ctx)
		return crypto_mac_final(c->sw_ctx, digest, len);

	out = mrvl_ehsm_mem_alloc(TEE_SHA512_HASH_SIZE);
	if (!out)
		return TEE_ERROR_OUT_OF_MEMORY;

	mrvl_ehsm_cryp_lock();
	res = mrvl_ehsm_hmac_all_in_one(c->hash_alg, c->key, c->key_len,
					c->msg, c->msg_len, out,
					HMAC_ENDIAN_SWAP);
	mrvl_ehsm_cryp_unlock();

	if (res) {
		DMSG("eHSM hmac failed, falling back to software");
		res = switch_to_sw(c);
		if (!res)
			res = crypto_mac_final(c->sw_ctx, digest, len);
	} else {
		memcpy(digest, out,
		       MIN(len, (size_t)TEE_ALG_GET_DIGEST_SIZE(c->algo)));
		memzero_explicit(c->msg, c->msg_len);
		c->msg_len = 0;
	}

	memzero_explicit(out, TEE_SHA512_HASH_SIZE);
	mrvl_ehsm_mem_free(out);

	return res;
}

static void mrvl_hmac_free_ctx(struct crypto_mac_ctx *ctx)
{
	struct mrvl_hmac_ctx *c = to_mrvl_hmac_ctx(ctx);

	crypto_mac_free_ctx(c->sw_ctx);
	memzero_explicit(c->key, HMAC_MAX_BLOCK_SIZE);
	mrvl_ehsm_mem_free(c->key);
	memzero_explicit(c->msg, c->msg_len);
	mrvl_ehsm_mem_free(c->msg);
	free(c);
}

static void mrvl_hmac_copy_state(struct crypto_mac_ctx *dst_ctx,
				 struct crypto_mac_ctx *src_ctx)
{
	struct mrvl_hmac_ctx *d = to_mrvl_hmac_ctx(dst_ctx);
	struct mrvl_hmac_ctx *s = to_mrvl_hmac_ctx(src_ctx);

	reset_state(d);
	memcpy(d->key, s->key, HMAC_MAX_BLOCK_SIZE);
	d->key_len = s->key_len;
	d->bad_state = s->bad_state;

	if (s->sw_ctx) {
		if (sw_alloc_ctx(d->algo, &d->sw_ctx))
			d->bad_state = true;
		else
			crypto_mac_copy_state(d->sw_ctx, s->sw_ctx);
		return;
	}

	if (s->msg_len > d->msg_cap && grow_msg(d, s->msg_len)) {
		d->bad_state = true;
		return;
	}

	memcpy(d->msg, s->msg, s->msg_len);
	d->msg_len = s->msg_len;
}

static const struct crypto_mac_ops mrvl_hmac_ops = {
	.init = mrvl_hmac_init,
	.update = mrvl_hmac_update,
	.final = mrvl_hmac_final,
	.free_ctx = mrvl_hmac_free_ctx,
	.copy_state = mrvl_hmac_copy_state,
};

static TEE_Result mrvl_hmac_allocate(struct crypto_mac_ctx **ctx,
				     uint32_t algo)
{
	enum ehsm_hash_alg hash_alg = EHSM_HASH_SHA256;
	struct mrvl_hmac_ctx *c = NULL;

	switch (algo) {
	case TEE_ALG_HMAC_SHA224:
		hash_alg = EHSM_HASH_SHA224;
		break;
	case TEE_ALG_HMAC_SHA256:
		hash_alg = EHSM_HASH_SHA256;
		break;
	case TEE_ALG_HMAC_SHA384:
		hash_alg = EHSM_HASH_SHA384;
		break;
	case TEE_ALG_HMAC_SHA512:
		hash_alg = EHSM_HASH_SHA512;
		break;
	default:
		return TEE_ERROR_NOT_IMPLEMENTED;
	}

	c = calloc(1, sizeof(*c));
	if (!c)
		return TEE_ERROR_OUT_OF_MEMORY;

	c->key = mrvl_ehsm_mem_alloc(HMAC_MAX_BLOCK_SIZE);
	c->msg = mrvl_ehsm_mem_alloc(HMAC_MSG_INIT_SIZE);
	if (!c->key || !c->msg) {
		mrvl_ehsm_mem_free(c->key);
		mrvl_ehsm_mem_free(c->msg);
		free(c);
		return TEE_ERROR_OUT_OF_MEMORY;
	}

	c->mac_ctx.ops = &mrvl_hmac_ops;
	c->algo = algo;
	c->hash_alg = hash_alg;
	c->msg_cap = HMAC_MSG_INIT_SIZE;
	*ctx = &c->mac_ctx;

	return TEE_SUCCESS;
}

static TEE_Result mrvl_register_hmac(void)
{
	if (!mrvl_ehsm_hmac_supported()) {
		IMSG("eHSM HMAC unavailable, using software");
		return TEE_SUCCESS;
	}

	return drvcrypt_register_hmac(mrvl_hmac_allocate);
}

early_init(mrvl_register_hmac);
