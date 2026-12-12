// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <platform_config.h>
#include <pta_qcom_pas.h>
#include <stddef.h>
#include <util.h>

#include "cdsp.h"
#include "lpass.h"
#include "pas_camera.h"
#include "pas_subsys.h"
#include "q6ss.h"

static struct pas_camera_cfg camera_cfg = {
	.qos_priority = CAMERA_ICP_QOS,
	.dom_mask_offset = CAMERA_ICP_DOM_MASK_OFFSET,
};

static const uint32_t adsp_deps[] = { DTB_ID_QDSP6, 0 };
static const uint32_t cdsp_deps[] = { DTB_ID_TURING, 0 };

/*
 * A DSP image depends on its DTB PAS ID: the DTB stage sets the clocks up,
 * the image stage starts the core
 */
static struct qcom_pas_subsys subsystems[] = {
	{
		.data = {
			.pas_id = DTB_ID_QDSP6,
			.base.pa = LPASS_BASE,
			.size = LPASS_SIZE,
			.clk_group = QCOM_CLKS_LPASS,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &q6ss_dtb_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_ENABLE,
	},
	{
		.data = {
			.pas_id = PAS_ID_QDSP6,
			.depends_on = adsp_deps,
			.base.pa = LPASS_BASE,
			.size = LPASS_SIZE,
			.clk_group = QCOM_CLKS_LPASS,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &lpass_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_ENABLE,
	},
	{
		.data = {
			.pas_id = DTB_ID_TURING,
			.base.pa = TURING_BASE,
			.size = TURING_SIZE,
			.clk_group = QCOM_CLKS_TURING,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &q6ss_dtb_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_ENABLE,
	},
	{
		.data = {
			.pas_id = PAS_ID_TURING,
			.depends_on = cdsp_deps,
			.base.pa = TURING_BASE,
			.size = TURING_SIZE,
			.clk_group = QCOM_CLKS_TURING,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &cdsp_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_FULL,
	},
	/* Linux owns the camera clocks and powers the ICPs before each call */
	{
		.data = {
			.pas_id = PAS_ID_CAMERA,
			.base.pa = CAMERA_ICP_SYS_BASE,
			.size = CAMERA_ICP_SYS_SIZE,
			.map_type = MEM_AREA_IO_NSEC,
			.subsystem_data = &camera_cfg,
		},
		.ops = &pas_camera_ops,
		.reset_seq = QCOM_PAS_RESET_NONE,
	},
	{
		.data = {
			.pas_id = PAS_ID_CAMERA1,
			.base.pa = CAMERA_ICP1_SYS_BASE,
			.size = CAMERA_ICP_SYS_SIZE,
			.map_type = MEM_AREA_IO_NSEC,
			.subsystem_data = &camera_cfg,
		},
		.ops = &pas_camera_ops,
		.reset_seq = QCOM_PAS_RESET_NONE,
	},
};

struct qcom_pas_subsys *qcom_pas_platform_subsys(size_t *count)
{
	*count = ARRAY_SIZE(subsystems);

	return subsystems;
}
