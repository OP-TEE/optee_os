/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Rockchip RKRNG register definitions (RK3576/RK3562/RK3528).
 * Used by both the driver (rockchip_rkrng.c) and the early platform
 * canary override (platform_rk3576.c).
 */

#ifndef ROCKCHIP_RKRNG_H
#define ROCKCHIP_RKRNG_H

#include <tee_api_types.h>
#include <types_ext.h>
#include <util.h>

#define RKRNG_CTRL			0x0010
#define RKRNG_CTRL_REQ_TRNG		BIT(4)
#define RKRNG_STATE			0x0014
#define RKRNG_STATE_TRNG_RDY		BIT(4)
#define RKRNG_TRNG_DATA0		0x0050

/* One request yields 8 x 32-bit words = 256 bits */
#define RKRNG_READ_WORDS		8
#define RKRNG_READ_LEN			(RKRNG_READ_WORDS * sizeof(uint32_t))

#define RKRNG_POLL_TIMEOUT_US		10000

/*
 * Request one block and read it into buf, which holds RKRNG_READ_WORDS words.
 * Takes no lock: hw_get_random_bytes() serializes its own calls and the
 * canary setup runs before any other user exists.
 */
TEE_Result rkrng_read_block(vaddr_t base, uint32_t *buf);

#endif /* ROCKCHIP_RKRNG_H */
