/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, Altera Corporation.
 */

#ifndef __PLATFORM_CONFIG_H
#define __PLATFORM_CONFIG_H

#include <mm/generic_ram_layout.h>

#define CACHELINE_LEN		64
#define STACK_ALIGNMENT		CACHELINE_LEN

/* UART settings */
#define CONSOLE_BAUDRATE       115200
#define CONSOLE_UART_CLK_IN_HZ 100000000

/* Generic Interrupt Controller */
#define GIC_DIST_OFFSET 0x0

/* DDR memory for dynamic shared memory */
#define DRAM0_BASE 0x80000000

#if defined(PLATFORM_FLAVOR_agilex5)
#define CONSOLE_UART_BASE  0x10C02000

#define GIC_BASE_ADDR 0x1D000000
#define GIC_CPU_OFFSET  0x100000

#define DRAM0_SIZE 0x70000000  /* 1792 MB */

/* System Manager - needed by sdm_svc PTA for SDM DMA control */
#define SYSMGR_BASE		0x10D12000
#define SYSMGR_SIZE		0x1000

#define SDM_STREAM_CTRL_REG	(SYSMGR_BASE + 0x184)
#define SDM_BE_AWADDR_REMAP_REG	(SYSMGR_BASE + 0x280)
#define SDM_BE_ARADDR_REMAP_REG	(SYSMGR_BASE + 0x284)
#elif defined(PLATFORM_FLAVOR_agilex27)
#define CONSOLE_UART_BASE  0x09038000

#define GIC_BASE_ADDR 0x07000000
#define GIC_CPU_OFFSET  0x80000

#define DRAM0_SIZE 0x80000000  /* 2 GB */

/* HS System Manager - holds the SDM NoC TBU stream control */
#define SYSMGR_BASE		0x0D2B0000
#define SYSMGR_SIZE		0x1000

#define SDM_STREAM_CTRL_REG	(SYSMGR_BASE + 0x5A0)
#endif

#endif /* __PLATFORM_CONFIG_H */
