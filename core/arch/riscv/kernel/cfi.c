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
#include <sbi.h>
#include <trace.h>

/* Set by the primary hart, every secondary must agree */
static bool lp_available;
static bool ss_available;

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

/*
 * FWFT LANDING_PAD controls menvcfg.LPE for the calling S-mode domain.
 * It enables landing-pad enforcement in S-mode and makes senvcfg.LPE
 * writable for the per-user-context policy. It is hart-local, so this
 * runs on every OP-TEE hart during boot.
 */
static bool enable_landing_pads(void)
{
	unsigned long value = 0;
	int rc = SBI_SUCCESS;

	/* A TA-only build must leave menvcfg.LPE under firmware control. */
	if (!IS_ENABLED(CFG_CORE_ZICFILP))
		return probe_landing_pads();

	rc = sbi_fwft_set(SBI_FWFT_LANDING_PAD, 1, 0);
	if (rc) {
		if (rc != SBI_ERR_NOT_SUPPORTED)
			EMSG("SBI FWFT landing-pad enable failed: %d", rc);
		return false;
	}

	rc = sbi_fwft_get(SBI_FWFT_LANDING_PAD, &value);
	if (rc || value != 1) {
		if (rc)
			EMSG("SBI FWFT landing-pad query failed: %d", rc);
		return false;
	}

	return !IS_ENABLED(CFG_TA_ZICFILP) || probe_landing_pads();
}

/*
 * senvcfg.SSE is read-only zero until the M-mode firmware sets
 * menvcfg.SSE, requested per hart through SBI FWFT. Read senvcfg.SSE
 * back to check that the request took effect.
 */
static bool enable_shadow_stacks(void)
{
	int rc = SBI_SUCCESS;

	if (!IS_ENABLED(CFG_TA_ZICFISS))
		return false;

	rc = sbi_fwft_set(SBI_FWFT_SHADOW_STACK, 1, 0);
	if (rc) {
		if (rc != SBI_ERR_NOT_SUPPORTED)
			EMSG("SBI FWFT shadow stack enable failed: %d", rc);
		return false;
	}

	set_csr(CSR_SENVCFG, CSR_SENVCFG_SSE);
	return read_clear_csr(CSR_SENVCFG, CSR_SENVCFG_SSE) & CSR_SENVCFG_SSE;
}

#ifdef CFG_TA_ZICFISS
bool cfi_shadow_stack_enabled(void)
{
	return ss_available;
}
#endif

void cfi_init_hart(void)
{
	bool lp = enable_landing_pads();
	bool ss = enable_shadow_stacks();

	if (get_core_pos() == 0) {
		lp_available = lp;
		ss_available = ss;
		if (IS_ENABLED(CFG_CORE_ZICFILP) || IS_ENABLED(CFG_TA_ZICFILP))
			IMSG("Zicfilp landing pads: %s",
			     lp ? "enabled" : "not available");
		if (IS_ENABLED(CFG_TA_ZICFISS))
			IMSG("Zicfiss shadow stacks for user mode: %s",
			     ss ? "enabled" : "not available");
	} else if (lp != lp_available || ss != ss_available) {
		EMSG("CFI extension availability differs between harts");
		panic();
	}

	if (IS_ENABLED(CFG_CORE_ZICFILP) && !lp)
		panic();
}
