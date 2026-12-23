// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Angelo Compagnucci <angelo.compagnucci@gmail.com>
 *
 * Crypto driver on the secure Allwinner Crypto Engine.
 */

#include <initcall.h>
#include <trace.h>

#include "sunxi_ce_crypto.h"

/*
 * After the DRAM firewall is set up: it lets the tasks of the secure CE
 * reach the TEE RAM.
 */
static TEE_Result sunxi_ce_crypto_init(void)
{
	TEE_Result res = TEE_SUCCESS;

	res = sunxi_ce_register_hash();
	if (!res)
		res = sunxi_ce_register_hmac();
	if (!res)
		res = sunxi_ce_register_cipher();
	if (res)
		EMSG("CE crypto driver registration failed: %#"PRIx32, res);

	return res;
}

driver_init_late(sunxi_ce_crypto_init);
