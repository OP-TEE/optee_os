/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2014, Allwinner Technology Co., Ltd.
 * Copyright (c) 2018, Linaro Limited
 * Copyright (c) 2018, Amit Singh Tomar <amittomer25@gmail.com
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 * this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 * this list of conditions and the following disclaimer in the documentation
 * and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#ifndef PLATFORM_CONFIG_H
#define PLATFORM_CONFIG_H

#include <mm/generic_ram_layout.h>

/* Make stacks aligned to data cache line length */
#define STACK_ALIGNMENT		64

/* 16550 UART */
#define CONSOLE_UART_CLK_IN_HZ	24000000
#define CONSOLE_BAUDRATE	115200
#define SUNXI_UART_REG_SIZE	0x400

#if defined(PLATFORM_FLAVOR_bpi_zero)
#define GIC_BASE		0x01c80000
#define GICC_OFFSET		0x2000
#define GICD_OFFSET		0x1000
#define SUNXI_TZPC_BASE		0x01c23400
#define SUNXI_TZPC_REG_SIZE	0x400
#define SUNXI_CPUCFG_BASE	0x01f01c00
#define SUNXI_CPUCFG_REG_SIZE	0x400
#define SUNXI_PRCM_BASE		0x01f01400
#define SUNXI_PRCM_REG_SIZE	0x400
#define PRCM_CPU_SOFT_ENTRY_REG	0x164
#define CONSOLE_UART_BASE	0x01c28000 /* UART0 */
#endif

#if defined(PLATFORM_FLAVOR_sun8i_t113)
#define GIC_BASE		0x03020000
#define GICC_OFFSET		0x2000
#define GICD_OFFSET		0x1000
#define SUNXI_SMC_BASE		0x03007000
#define SUNXI_CCU_BASE		0x02001000
#define SUNXI_CCU_REG_SIZE	0x1000
#define SUNXI_SPC_BASE		0x02000800
#define SUNXI_SPC_REG_SIZE	0x400
#define SUNXI_DMA_BASE		0x03002000
#define SUNXI_DMA_REG_SIZE	0x1000
#define SUNXI_R_PRCM_BASE	0x07010000
#define SUNXI_R_PRCM_REG_SIZE	0x400
#define SUNXI_WDT_BASE		0x020500a0
#define SUNXI_WDT_REG_SIZE	0x20
#define SUNXI_CPUCFG_BASE	0x09010000
#define SUNXI_CPUCFG_REG_SIZE	0x100
#define SUNXI_R_CPUCFG_BASE	0x07000400
#define SUNXI_R_CPUCFG_REG_SIZE	0x200
#if CFG_SUNXI_CONSOLE_UART > 5
#error Unknown console UART
#endif
#define CONSOLE_UART_BASE	(0x02500000 + CFG_SUNXI_CONSOLE_UART * 0x400)
#define SUNXI_SID_BASE		0x03006000
#define SUNXI_SID_SIZE		0x1000
#define SUNXI_CE_S_BASE		0x03040800
#define SUNXI_CE_S_SIZE		0x800
/* Non-secure DRAM: everything below OP-TEE */
#define SUNXI_DRAM_NS_BASE	CFG_DRAM_BASE
#define SUNXI_DRAM_NS_SIZE	(CFG_TZDRAM_START - CFG_DRAM_BASE)
#endif

#if defined(PLATFORM_FLAVOR_sun50i_a64)
#define SUNXI_SMC_BASE		0x01c1e000
#define CONSOLE_UART_BASE	0x01c28000 /* UART0 */
#endif

#if defined(PLATFORM_FLAVOR_sun50i_a133)
#define SUNXI_SMC_BASE		0x04800000
#define CONSOLE_UART_BASE	0x05000000 /* UART0 */

/* DRAM NS Address */
#define SUNXI_DRAM_NS_BASE	(CFG_SHMEM_START + CFG_SHMEM_SIZE)
#define SUNXI_DRAM_NS_SIZE	(CFG_DRAM_SIZE - \
					(CFG_TZDRAM_SIZE + CFG_SHMEM_SIZE))

/* SID Register */
#define SUNXI_SID_BASE		0x03006000
#define SUNXI_SID_SIZE		0x1000

#endif

#endif /* PLATFORM_CONFIG_H */
