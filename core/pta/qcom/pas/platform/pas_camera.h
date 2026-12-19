/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef PAS_CAMERA_H
#define PAS_CAMERA_H

#include <stdbool.h>
#include <stdint.h>

#include "pas_subsys.h"

/*
 * struct pas_camera_cfg : subsystem_data of a camera ICP.
 *
 * One instance may be shared by several ICPs of the same SoC.
 *
 * @qos_priority:   value programmed into ICP_SYS_ACCESS.
 * @sid1_end:       end of the SID1 window, exclusive. 0 bounds the window by
 *                  the size of the loaded firmware instead.
 * @has_sys_cache:  true when the ICP reaches memory through a system cache.
 * @sys_cache_scid: system cache ID to program, when @has_sys_cache. A value
 *                  wider than 6 bits is refused.
 */
struct pas_camera_cfg {
	uint32_t qos_priority;
	uint32_t sid1_end;
	bool has_sys_cache;
	uint32_t sys_cache_scid;
};

/* Registers are mapped from qcom_pas_data::base, the ICP_SYS window. */
extern const struct qcom_pas_ops pas_camera_ops;

#endif /* PAS_CAMERA_H */
