/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Ahmed Fardi
 *
 * SpacemiT K1 and K3 platform configuration
 */

#ifndef PLATFORM_CONFIG_H
#define PLATFORM_CONFIG_H

#include <mm/generic_ram_layout.h>
#include <riscv.h>

/* PXA/XScale 8250, 32-bit registers */
#define UART0_BASE		0xd4017000
#define UART0_REG_SHIFT		2

/* Every interrupt is foreign: OP-TEE returns to the REE to serve it */
#define PLAT_THREAD_EXCP_FOREIGN_INTR	\
	(CSR_XIE_EIE | CSR_XIE_TIE | CSR_XIE_SIE)
#define PLAT_THREAD_EXCP_NATIVE_INTR	(0)

#endif /* PLATFORM_CONFIG_H */
