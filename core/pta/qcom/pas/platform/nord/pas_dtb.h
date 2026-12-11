/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef _PAS_DTB_H_
#define _PAS_DTB_H_

#include "pas_subsys.h"

#define DTB_CHIP_FAMILY_ID	0x009c0288
#define DTB_VERSION		0x00000100

TEE_Result qcom_pas_program_dtb(vaddr_t pub,
				const struct qcom_pas_data *data);

#endif /* _PAS_DTB_H_ */
