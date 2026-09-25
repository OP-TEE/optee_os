// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright 2026 NXP
 */

#include <config.h>
#include <encoding.h>
#include <kernel/cfi.h>
#include <kernel/misc.h>
#include <kernel/panic.h>
#include <riscv.h>
#include <trace.h>

/* Set by the primary hart, every secondary must agree */
static bool lp_available;

/*
 * senvcfg.LPE reads as zero on a hart without Zicfilp, so write it and
 * read it back. The bit is left clear, core_mmu_set_user_map() sets it
 * per user context.
 */
static bool probe_landing_pads(void)
{
	if (!IS_ENABLED(CFG_TA_ZICFILP))
		return false;

	set_csr(CSR_SENVCFG, CSR_SENVCFG_LPE);
	return read_clear_csr(CSR_SENVCFG, CSR_SENVCFG_LPE) & CSR_SENVCFG_LPE;
}

void cfi_init_hart(void)
{
	bool lp = probe_landing_pads();

	if (get_core_pos() == 0) {
		lp_available = lp;
		if (IS_ENABLED(CFG_TA_ZICFILP))
			IMSG("Zicfilp landing pads for user mode: %s",
			     lp ? "enabled" : "not available");
	} else if (lp != lp_available) {
		EMSG("Zicfilp availability differs between harts");
		panic();
	}
}
