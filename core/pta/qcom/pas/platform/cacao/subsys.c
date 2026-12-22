// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <platform_config.h>
#include <pta_qcom_pas.h>
#include <stddef.h>
#include <util.h>

#include "lmcu.h"
#include "lpass.h"
#include "pas_subsys.h"

static const uint32_t lmcu_deps[] = { DTB_ID_LMCU, 0 };
static const uint32_t lmcu1_deps[] = { DTB_ID_LMCU1, 0 };

static struct qcom_pas_subsys subsystems[] = {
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
			.pas_id = DTB_ID_LMCU,
			.clk_group = QCOM_CLKS_LMCU,
		},
		.ops = &lmcu_dtb_ops,
		.reset_seq = QCOM_PAS_RESET_NONE,
	},
	{
		.data = {
			.pas_id = DTB_ID_LMCU1,
			.clk_group = QCOM_CLKS_LMCU1,
		},
		.ops = &lmcu_dtb_ops,
		.reset_seq = QCOM_PAS_RESET_NONE,
	},
	{
		.data = {
			.pas_id = PAS_ID_LMCU,
			.depends_on = lmcu_deps,
			.base.pa = LPASS_BASE,
			.size = LPASS_SIZE,
			.clk_group = QCOM_CLKS_LMCU,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &lmcu_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_FULL,
	},
	{
		.data = {
			.pas_id = PAS_ID_LMCU1,
			.depends_on = lmcu1_deps,
			.base.pa = LPASS_BASE,
			.size = LPASS_SIZE,
			.clk_group = QCOM_CLKS_LMCU1,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &lmcu_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_FULL,
	},
};

struct qcom_pas_subsys *qcom_pas_platform_subsys(size_t *count)
{
	*count = ARRAY_SIZE(subsystems);

	return subsystems;
}
