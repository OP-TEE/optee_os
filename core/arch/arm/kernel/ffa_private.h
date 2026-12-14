/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */
#ifndef __FFA_PRIVATE_H
#define __FFA_PRIVATE_H

#include <stdbool.h>
#include <stdint.h>
#include <tee_api_types.h>

#ifndef CFG_CORE_SEL1_SPMC
struct thread_smc_args;

TEE_Result ffa_to_tee_result(int rc);
TEE_Result ffa_call_result(const struct thread_smc_args *args);
#endif

int ffa_simple_call(uint32_t fid, unsigned long a1, unsigned long a2,
		    unsigned long a3, unsigned long a4);
int ffa_features(uint32_t id);
int ffa_set_notification(uint16_t dst, uint16_t src, uint32_t flags,
			 uint64_t bitmap);

#ifdef CFG_FFA_NOTIF
void ffa_notif_init(uint16_t sp_id);
bool ffa_notif_is_ready(void);
#endif

#endif /* __FFA_PRIVATE_H */
