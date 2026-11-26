/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef PAS_XPU_H
#define PAS_XPU_H

#include <compiler.h>
#include <tee_api_types.h>

#include "pas_data.h"

/*
 * XPU ownership of a subsystem's firmware region.
 *
 * Linux hands the firmware region to PAS. A subsystem that sets
 * qcom_pas_data::xpu_vms has the region assigned as follows:
 *
 *   HLOS --verify--> APPS secure --auth_and_reset--> subsystem VMs
 *        --shutdown--> HLOS
 *
 * Every function is a no-op returning TEE_SUCCESS for a subsystem without
 * xpu_vms, and all of them are no-ops when CFG_QCOM_XPU_TFA is disabled.
 */
#ifdef CFG_QCOM_XPU_TFA
/*
 * pas_xpu_lock_for_verify() - give the region to APPS secure for verification
 *
 * Moves HLOS -> APPS secure. Succeeds if APPS secure already owns the region.
 * Returns TEE_ERROR_BAD_STATE if the subsystem VMs own it.
 */
TEE_Result pas_xpu_lock_for_verify(struct qcom_pas_data *data);

/*
 * pas_xpu_assign_to_subsys() - give the region to the subsystem's VMs
 *
 * Moves APPS secure (or HLOS if the image was not verified) -> subsystem
 * VMs. Call before the subsystem is taken out of reset.
 * Returns TEE_ERROR_BAD_STATE if the subsystem VMs already own it.
 */
TEE_Result pas_xpu_assign_to_subsys(struct qcom_pas_data *data);

/*
 * pas_xpu_release_to_hlos() - give the region back to HLOS
 *
 * Moves the region from its current owner to HLOS. Succeeds if HLOS already
 * owns it. Needs fw_base/fw_size, so call it before they are cleared.
 */
TEE_Result pas_xpu_release_to_hlos(struct qcom_pas_data *data);
#else
static inline TEE_Result
pas_xpu_lock_for_verify(struct qcom_pas_data *data __unused)
{
	return TEE_SUCCESS;
}

static inline TEE_Result
pas_xpu_assign_to_subsys(struct qcom_pas_data *data __unused)
{
	return TEE_SUCCESS;
}

static inline TEE_Result
pas_xpu_release_to_hlos(struct qcom_pas_data *data __unused)
{
	return TEE_SUCCESS;
}
#endif /* CFG_QCOM_XPU_TFA */

#endif /* PAS_XPU_H */
