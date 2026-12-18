/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, Angelo Compagnucci <angelo.compagnucci@gmail.com>
 */

#ifndef __DRIVERS_SUNXI_CE_H
#define __DRIVERS_SUNXI_CE_H

#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>
#include <util.h>

/* Common control */
#define SUNXI_CE_ALG_AES	0x00
#define SUNXI_CE_ALG_DES	0x01
#define SUNXI_CE_ALG_3DES	0x02
#define SUNXI_CE_ALG_MD5	0x10
#define SUNXI_CE_ALG_SHA1	0x11
#define SUNXI_CE_ALG_SHA224	0x12
#define SUNXI_CE_ALG_SHA256	0x13
#define SUNXI_CE_ALG_SHA384	0x14
#define SUNXI_CE_ALG_SHA512	0x15
#define SUNXI_CE_ALG_TRNG	0x30
#define SUNXI_CE_DECRYPT	BIT(8)
#define SUNXI_CE_HASH_IV	BIT(16)

/* Symmetric control */
#define SUNXI_CE_AES_128	0
#define SUNXI_CE_AES_192	1
#define SUNXI_CE_AES_256	2
#define SUNXI_CE_CTR_128	SHIFT_U32(3, 2)
#define SUNXI_CE_MODE_ECB	SHIFT_U32(0, 8)
#define SUNXI_CE_MODE_CBC	SHIFT_U32(1, 8)
#define SUNXI_CE_MODE_CTR	SHIFT_U32(2, 8)

/* Size of each data buffer of the DMA area */
#define SUNXI_CE_BUF_SIZE	(16U * 1024)

/*
 * The CE reads and writes these buffers with DMA. They are in secure
 * memory, aligned on the cache lines. The key fits AES-256, iv and out
 * fit the SHA-512 state. A task reads src and writes dst or out, never
 * its own input: after a timeout, sunxi_ce_run() runs it again.
 */
struct sunxi_ce_dma {
	uint8_t key[32] __aligned(64);
	uint8_t iv[64] __aligned(64);
	uint8_t out[64] __aligned(64);
	uint8_t src[SUNXI_CE_BUF_SIZE] __aligned(64);
	uint8_t dst[SUNXI_CE_BUF_SIZE] __aligned(64);
};

/*
 * One CE task. The pointers are NULL or point into the DMA area. The
 * lengths are in bytes: src_len and dst_len are rounded up to words.
 */
struct sunxi_ce_op {
	uint32_t common_ctl;
	uint32_t sym_ctl;
	const void *key;
	const void *iv;
	const void *src;
	size_t src_len;
	void *dst;
	size_t dst_len;
};

/*
 * Take the secure CE and return its DMA area, or NULL if the CE cannot
 * be used. Only from a thread.
 */
struct sunxi_ce_dma *sunxi_ce_get(void);

/* Wipe the key, IV and data buffers, and give the CE back */
void sunxi_ce_put(void);

/*
 * Run one task, between sunxi_ce_get() and sunxi_ce_put(). The input and
 * the output must not overlap.
 */
TEE_Result sunxi_ce_run(const struct sunxi_ce_op *op);

#endif /* __DRIVERS_SUNXI_CE_H */
