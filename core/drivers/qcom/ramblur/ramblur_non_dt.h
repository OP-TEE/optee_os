/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef RAMBLUR_NON_DT_H
#define RAMBLUR_NON_DT_H

#include <assert.h>
#include <platform_config.h>
#include "ramblur_pimem.h"

/*
 * The register size and the init of the controller version of the target,
 * which takes the TA window from the platform configuration
 */
#if defined(CFG_QCOM_RAMBLUR_PIMEM_V2)
#define RAMBLUR_PIMEM_REG_SIZE		0x1000

static inline TEE_Result ramblur_pimem_non_dt_init(vaddr_t regs)
{
	/* TA RAM, the TZDRAM above the TEE core, is the TA window */
	return ramblur_pimem_v2_init(regs, TZDRAM_BASE + TEE_RAM_VA_SIZE,
				     TZDRAM_SIZE - TEE_RAM_VA_SIZE);
}
#elif defined(CFG_QCOM_RAMBLUR_PIMEM_V3)
#include <drivers/qcom/ramblur/v3/ramblur_pimem_hwio.h>

/* TA RAM is the pIMEM window over the vault */
static_assert(RAMBLUR_PIMEM_VAULT_TA_SIZE == CFG_TA_RAM_VA_SIZE);

static inline TEE_Result ramblur_pimem_non_dt_init(vaddr_t regs)
{
	return ramblur_pimem_v3_init(regs, RAMBLUR_PIMEM_VAULT_TA_BASE,
				     RAMBLUR_PIMEM_VAULT_TA_SIZE);
}
#endif

#endif /* RAMBLUR_NON_DT_H */
