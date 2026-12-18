// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Angelo Compagnucci <angelo.compagnucci@gmail.com>
 *
 * AES (ECB, CBC, CTR), DES and 3DES (ECB, CBC) on the Allwinner Crypto
 * Engine. The CE does not give back the IV: the driver computes it.
 * AES-CTS and AES-XTS use the software implementation.
 */

#include <config.h>
#include <drivers/sunxi_ce.h>
#include <drvcrypt.h>
#include <drvcrypt_cipher.h>
#include <malloc.h>
#include <string.h>
#include <string_ext.h>
#include <utee_defines.h>
#include <util.h>

#include "sunxi_ce_crypto.h"

#define CE_CIPHER_MAX_KEY	32
#define CE_CIPHER_MAX_BLOCK	16

#define AES_ON		IS_ENABLED(CFG_CRYPTO_AES)
#define DES_ON		IS_ENABLED(CFG_CRYPTO_DES)
#define ECB_ON		IS_ENABLED(CFG_CRYPTO_ECB)
#define CBC_ON		IS_ENABLED(CFG_CRYPTO_CBC)
#define CTR_ON		IS_ENABLED(CFG_CRYPTO_CTR)

struct ce_cipher_alg {
	uint32_t algo;
	uint32_t ce_alg;
	uint32_t mode;
	size_t block_size;
	bool enabled;
};

static const struct ce_cipher_alg ce_cipher_algs[] = {
	{ TEE_ALG_AES_ECB_NOPAD, SUNXI_CE_ALG_AES, SUNXI_CE_MODE_ECB, 16,
	  AES_ON && ECB_ON },
	{ TEE_ALG_AES_CBC_NOPAD, SUNXI_CE_ALG_AES, SUNXI_CE_MODE_CBC, 16,
	  AES_ON && CBC_ON },
	{ TEE_ALG_AES_CTR, SUNXI_CE_ALG_AES,
	  SUNXI_CE_MODE_CTR | SUNXI_CE_CTR_128, 16, AES_ON && CTR_ON },
	{ TEE_ALG_DES_ECB_NOPAD, SUNXI_CE_ALG_DES, SUNXI_CE_MODE_ECB, 8,
	  DES_ON && ECB_ON },
	{ TEE_ALG_DES_CBC_NOPAD, SUNXI_CE_ALG_DES, SUNXI_CE_MODE_CBC, 8,
	  DES_ON && CBC_ON },
	{ TEE_ALG_DES3_ECB_NOPAD, SUNXI_CE_ALG_3DES, SUNXI_CE_MODE_ECB, 8,
	  DES_ON && ECB_ON },
	{ TEE_ALG_DES3_CBC_NOPAD, SUNXI_CE_ALG_3DES, SUNXI_CE_MODE_CBC, 8,
	  DES_ON && CBC_ON },
};

struct ce_cipher_ctx {
	const struct ce_cipher_alg *alg;
	bool encrypt;
	uint32_t key_ctl;
	uint8_t key[CE_CIPHER_MAX_KEY];
	size_t key_len;
	uint8_t iv[CE_CIPHER_MAX_BLOCK];
	/* CTR: key stream left from the last partial block */
	uint8_t ks[CE_CIPHER_MAX_BLOCK];
	size_t ks_off;
};

static bool is_ctr(const struct ce_cipher_ctx *c)
{
	return c->alg->algo == TEE_ALG_AES_CTR;
}

static TEE_Result ce_cipher_alloc(void **ctx, uint32_t algo)
{
	struct ce_cipher_ctx *c = NULL;
	size_t i = 0;

	for (i = 0; i < ARRAY_SIZE(ce_cipher_algs); i++)
		if (ce_cipher_algs[i].algo == algo &&
		    ce_cipher_algs[i].enabled)
			break;
	if (i == ARRAY_SIZE(ce_cipher_algs))
		return TEE_ERROR_NOT_IMPLEMENTED;

	c = calloc(1, sizeof(*c));
	if (!c)
		return TEE_ERROR_OUT_OF_MEMORY;

	c->alg = &ce_cipher_algs[i];
	*ctx = c;

	return TEE_SUCCESS;
}

static void ce_cipher_free(void *ctx)
{
	struct ce_cipher_ctx *c = ctx;

	if (c) {
		memzero_explicit(c, sizeof(*c));
		free(c);
	}
}

static TEE_Result ce_cipher_set_key(struct ce_cipher_ctx *c,
				    const uint8_t *key, size_t len)
{
	switch (c->alg->ce_alg) {
	case SUNXI_CE_ALG_AES:
		if (len == 16)
			c->key_ctl = SUNXI_CE_AES_128;
		else if (len == 24)
			c->key_ctl = SUNXI_CE_AES_192;
		else if (len == 32)
			c->key_ctl = SUNXI_CE_AES_256;
		else
			return TEE_ERROR_BAD_PARAMETERS;
		break;
	case SUNXI_CE_ALG_DES:
		if (len != 8)
			return TEE_ERROR_BAD_PARAMETERS;
		break;
	case SUNXI_CE_ALG_3DES:
		if (len != 16 && len != 24)
			return TEE_ERROR_BAD_PARAMETERS;
		break;
	default:
		return TEE_ERROR_BAD_PARAMETERS;
	}

	memcpy(c->key, key, len);
	c->key_len = len;

	/* Two-key 3DES: K1, K2, K1 */
	if (c->alg->ce_alg == SUNXI_CE_ALG_3DES && len == 16) {
		memcpy(c->key + 16, key, 8);
		c->key_len = 24;
	}

	return TEE_SUCCESS;
}

static TEE_Result ce_cipher_init(struct drvcrypt_cipher_init *dinit)
{
	struct ce_cipher_ctx *c = dinit->ctx;
	size_t bs = c->alg->block_size;
	TEE_Result res = TEE_SUCCESS;

	res = ce_cipher_set_key(c, dinit->key1.data, dinit->key1.length);
	if (res)
		return res;

	if (c->alg->mode != SUNXI_CE_MODE_ECB) {
		if (dinit->iv.length != bs)
			return TEE_ERROR_BAD_PARAMETERS;
		memcpy(c->iv, dinit->iv.data, bs);
	}

	c->encrypt = dinit->encrypt;
	c->ks_off = bs;

	return TEE_SUCCESS;
}

/* Add n to the big endian counter */
static void ctr_add(uint8_t *ctr, size_t len, size_t n)
{
	size_t i = len;

	while (i-- && n) {
		n += ctr[i];
		ctr[i] = n;
		n >>= 8;
	}
}

static TEE_Result ce_cipher_run(struct ce_cipher_ctx *c,
				const uint8_t *src, uint8_t *dst, size_t len)
{
	const struct ce_cipher_alg *alg = c->alg;
	size_t bs = alg->block_size;
	struct sunxi_ce_dma *dma = NULL;
	TEE_Result res = TEE_SUCCESS;
	size_t padded = 0;
	size_t n = 0;

	dma = sunxi_ce_get();
	if (!dma)
		return TEE_ERROR_GENERIC;

	memcpy(dma->key, c->key, c->key_len);

	while (len) {
		struct sunxi_ce_op op = {
			.common_ctl = alg->ce_alg,
			.sym_ctl = alg->mode | c->key_ctl,
			.key = dma->key,
			.src = dma->src,
			.dst = dma->dst,
		};

		n = MIN(len, SUNXI_CE_BUF_SIZE);
		padded = ROUNDUP(n, bs);
		memcpy(dma->src, src, n);
		memset(dma->src + n, 0, padded - n);
		op.src_len = padded;
		op.dst_len = padded;

		if (!c->encrypt)
			op.common_ctl |= SUNXI_CE_DECRYPT;
		if (alg->mode != SUNXI_CE_MODE_ECB) {
			memcpy(dma->iv, c->iv, bs);
			op.iv = dma->iv;
		}
		res = sunxi_ce_run(&op);
		if (res)
			break;

		memcpy(dst, dma->dst, n);

		if (alg->mode == SUNXI_CE_MODE_CBC) {
			/* The last cipher block, also when dst == src */
			if (c->encrypt)
				memcpy(c->iv, dma->dst + n - bs, bs);
			else
				memcpy(c->iv, dma->src + n - bs, bs);
		} else if (is_ctr(c)) {
			/* The zero padding gives the rest of the key stream */
			if (n < padded) {
				memcpy(c->ks, dma->dst + padded - bs, bs);
				c->ks_off = n % bs;
			}
			ctr_add(c->iv, bs, padded / bs);
		}

		src += n;
		dst += n;
		len -= n;
	}

	sunxi_ce_put();

	return res;
}

static TEE_Result ce_cipher_update(struct drvcrypt_cipher_update *dupdate)
{
	struct ce_cipher_ctx *c = dupdate->ctx;
	const uint8_t *src = dupdate->src.data;
	uint8_t *dst = dupdate->dst.data;
	size_t len = dupdate->src.length;
	size_t bs = c->alg->block_size;

	if (dupdate->dst.length < len)
		return TEE_ERROR_SHORT_BUFFER;

	if (!is_ctr(c)) {
		if (len % bs)
			return TEE_ERROR_BAD_PARAMETERS;
	} else {
		/* Use the key stream left from the last call first */
		while (len && c->ks_off < bs) {
			*dst++ = *src++ ^ c->ks[c->ks_off++];
			len--;
		}
		if (c->ks_off == bs)
			memzero_explicit(c->ks, sizeof(c->ks));
	}

	if (!len)
		return TEE_SUCCESS;

	return ce_cipher_run(c, src, dst, len);
}

static void ce_cipher_final(void *ctx __unused)
{
}

static void ce_cipher_copy_state(void *dst_ctx, void *src_ctx)
{
	struct ce_cipher_ctx *dst = dst_ctx;
	struct ce_cipher_ctx *src = src_ctx;

	*dst = *src;
}

static struct drvcrypt_cipher ce_cipher_ops = {
	.alloc_ctx = ce_cipher_alloc,
	.free_ctx = ce_cipher_free,
	.init = ce_cipher_init,
	.update = ce_cipher_update,
	.final = ce_cipher_final,
	.copy_state = ce_cipher_copy_state,
};

TEE_Result sunxi_ce_register_cipher(void)
{
	return drvcrypt_register_cipher(&ce_cipher_ops);
}
