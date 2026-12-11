/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __PAS_POLICY_PLATFORM_H
#define __PAS_POLICY_PLATFORM_H

#include <auth/pas_policy.h>
#include <pta_qcom_pas.h>

/*
 * LPASS and the LMCUs, with the LMCU DTBs, keep their anti-rollback version
 * in a fuse bank of their own, see CFG_QCOM_PAS_ARB_SEP_BANK.
 */
static const struct pas_policy_entry pas_policy_map[] = {
	{ PAS_ID_LPASS, SECBOOT_ADSP_SW_TYPE, PIL_SEPARATE_FUSE_BANK },
	{ PAS_ID_LMCU0, SECBOOT_LPAICP_MISSION_MODE_SW_TYPE,
	  PIL_SEPARATE_FUSE_BANK },
	{ PAS_ID_LMCU1, SECBOOT_LPAICP_MISSION_MODE_SW_TYPE,
	  PIL_SEPARATE_FUSE_BANK },
	{ DTB_ID_LMCU0, SECBOOT_LPAICP_DTB_SW_TYPE, PIL_SEPARATE_FUSE_BANK },
	{ DTB_ID_LMCU1, SECBOOT_LPAICP_DTB_SW_TYPE, PIL_SEPARATE_FUSE_BANK },
};

#endif /* __PAS_POLICY_PLATFORM_H */
