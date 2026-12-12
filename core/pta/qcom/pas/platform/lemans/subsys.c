// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <platform_config.h>
#include <pta_qcom_pas.h>
#include <stddef.h>
#include <util.h>

#include "cdsp0.h"
#include "cdsp1.h"
#include "gpdsp0.h"
#include "gpdsp1.h"
#include "iris.h"
#include "lpass.h"
#include "pas_camera.h"
#include "pas_iris.h"
#include "pas_subsys.h"

static struct pas_iris_data iris_data;

static struct pas_camera_cfg camera_cfg = {
	.qos_priority = 0x0a0a,
	/* The SID1 window only has to cover the firmware image. */
	.sid1_end = 0,
	.has_sys_cache = false,
};

static struct qcom_pas_subsys subsystems[] = {
	{
		.data = {
			.pas_id = PAS_ID_TURING,
			.base.pa = TURING_0_BASE,
			.size = TURING_0_SIZE,
			.clk_group = QCOM_CLKS_TURING,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &cdsp0_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_FULL,
	},
	{
		.data = {
			.pas_id = PAS_ID_TURING1,
			.base.pa = TURING_1_BASE,
			.size = TURING_1_SIZE,
			.clk_group = QCOM_CLKS_TURING1,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &cdsp1_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_FULL,
	},
	{
		.data = {
			.pas_id = PAS_ID_QDSP6,
			.base.pa = LPASS_BASE,
			.size = LPASS_SIZE,
			.clk_group = QCOM_CLKS_LPASS,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &lpass_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_FULL,
	},
	{
		.data = {
			.pas_id = PAS_ID_GPDSP0,
			.base.pa = TURING_GDSP_0_BASE,
			.size = TURING_GDSP_0_SIZE,
			.clk_group = QCOM_CLKS_GPDSP0,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &gpdsp0_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_FULL,
	},
	{
		.data = {
			.pas_id = PAS_ID_GPDSP1,
			.base.pa = TURING_GDSP_1_BASE,
			.size = TURING_GDSP_1_SIZE,
			.clk_group = QCOM_CLKS_GPDSP1,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &gpdsp1_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_FULL,
	},
	{
		.data = {
			.pas_id = PAS_ID_IRIS,
			.base.pa = IRIS_BASE,
			.size = IRIS_SIZE,
			.map_type = MEM_AREA_IO_NSEC,
			.subsystem_data = &iris_data,
		},
		.ops = &lemans_iris_ops,
		.reset_seq = QCOM_PAS_RESET_NONE,
	},
	{
		.data = {
			.pas_id = PAS_ID_CAMERA,
			.base.pa = TITAN_SS_BASE,
			.size = TITAN_SS_SIZE,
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
