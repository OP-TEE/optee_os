/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __QFPROM_RPM_H__
#define __QFPROM_RPM_H__

#include <stdbool.h>
#include <stdint.h>
#include <tee_api_types.h>

TEE_Result qfprom_rpm_vote_ldo(uint32_t id, uint32_t voltage_uv,
			       uint32_t current_ma, uint32_t headroom_uv,
			       bool enable);

#endif /* __QFPROM_RPM_H__ */
