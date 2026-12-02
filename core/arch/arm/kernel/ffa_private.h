/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */
#ifndef __FFA_PRIVATE_H
#define __FFA_PRIVATE_H

#include <tee_api_types.h>

#ifndef CFG_CORE_SEL1_SPMC
struct thread_smc_args;

TEE_Result ffa_to_tee_result(int rc);
TEE_Result ffa_call_result(const struct thread_smc_args *args);
#endif

#endif /* __FFA_PRIVATE_H */
