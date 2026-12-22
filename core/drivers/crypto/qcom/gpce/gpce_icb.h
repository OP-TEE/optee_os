/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __GPCE_ICB_H__
#define __GPCE_ICB_H__

#include <tee_api_types.h>

/* Acquire or release the shared CE0-to-DDR interconnect bandwidth vote. */
#ifdef CFG_QCOM_GPCE_ICB
TEE_Result gpce_icb_vote_get(void);
TEE_Result gpce_icb_vote_put(void);
#else
static inline TEE_Result gpce_icb_vote_get(void) { return TEE_SUCCESS; }
static inline TEE_Result gpce_icb_vote_put(void) { return TEE_SUCCESS; }
#endif

#endif /* __GPCE_ICB_H__ */
