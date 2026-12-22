/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef _RAIL_VOTE_H_
#define _RAIL_VOTE_H_

#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>

/* RPM/RPMh corner levels; not tied to any one rail. */
#define RAIL_VOLTAGE_LEVEL_OFF		0x0
#define RAIL_VOLTAGE_LEVEL_MIN_SVS	0x30
#define RAIL_VOLTAGE_LEVEL_LOW_SVS	0x40
#define RAIL_VOLTAGE_LEVEL_SVS		0x80
#define RAIL_VOLTAGE_LEVEL_NOM		0x100

TEE_Result rail_vote_init(void);
TEE_Result rail_vote(uint16_t old_corner, uint16_t new_corner);

TEE_Result rail_vote_backend_init(size_t *num_corners);
TEE_Result rail_vote_backend_corner_to_idx(uint16_t corner, size_t *idx);
uint16_t rail_vote_backend_idx_to_corner(size_t idx);
uint16_t rail_vote_backend_empty_corner(void);
TEE_Result rail_vote_backend_apply(uint16_t corner);

#endif /* _RAIL_VOTE_H_ */
