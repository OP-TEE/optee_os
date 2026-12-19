// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <platform_config.h>
#include <pta_qcom_pas.h>
#include <stddef.h>
#include <util.h>

#include "nspss.h"
#include "hpass.h"
#include "soccp.h"
#include "pas_camera.h"
#include "pas_subsys.h"

/* System cache ID the camera firmware is allocated on both ICPs. */
#define ICP_SYS_CACHE_SCID		0x14

/* Covers the firmware image and the IPC register space that follows it. */
#define ICP_SID1_CONSOLIDATED_END	0x01000000

/* Both instances are identical, so they share one configuration. */
static struct pas_camera_cfg camera_cfg = {
	.qos_priority = 0x0808,
	.sid1_end = ICP_SID1_CONSOLIDATED_END,
	.has_sys_cache = true,
	.sys_cache_scid = ICP_SYS_CACHE_SCID,
};

static struct qcom_pas_subsys subsystems[] = {
	{
		.data = {
			.pas_id = DTB_ID_TURING,
			.hw_base.pa = CDSP_0_BASE,
			.hw_size = CDSP_0_SIZE,
			.clk_group = QCOM_CLKS_TURING,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &nspss_dtb_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_ENABLE,
	},
	{
		.data = {
			.pas_id = PAS_ID_TURING,
			.base.pa = CDSP_0_BASE,
			.size = CDSP_0_SIZE,
			.clk_group = QCOM_CLKS_TURING,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &nspss0_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_FULL,
	},
	{
		.data = {
			.pas_id = DTB_ID_TURING1,
			.hw_base.pa = CDSP_1_BASE,
			.hw_size = CDSP_1_SIZE,
			.clk_group = QCOM_CLKS_TURING1,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &nspss_dtb_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_ENABLE,
	},
	{
		.data = {
			.pas_id = PAS_ID_TURING1,
			.base.pa = CDSP_1_BASE,
			.size = CDSP_1_SIZE,
			.clk_group = QCOM_CLKS_TURING1,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &nspss1_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_FULL,
	},
	{
		.data = {
			.pas_id = DTB_ID_TURING2,
			.hw_base.pa = CDSP_2_BASE,
			.hw_size = CDSP_2_SIZE,
			.clk_group = QCOM_CLKS_TURING2,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &nspss_dtb_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_ENABLE,
	},
	{
		.data = {
			.pas_id = PAS_ID_TURING2,
			.base.pa = CDSP_2_BASE,
			.size = CDSP_2_SIZE,
			.clk_group = QCOM_CLKS_TURING2,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &nspss2_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_FULL,
	},
	{
		.data = {
			.pas_id = DTB_ID_TURING3,
			.hw_base.pa = CDSP_3_BASE,
			.hw_size = CDSP_3_SIZE,
			.clk_group = QCOM_CLKS_TURING3,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &nspss_dtb_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_ENABLE,
	},
	{
		.data = {
			.pas_id = PAS_ID_TURING3,
			.base.pa = CDSP_3_BASE,
			.size = CDSP_3_SIZE,
			.clk_group = QCOM_CLKS_TURING3,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &nspss3_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_FULL,
	},
	{
		.data = {
			.pas_id = DTB_ID_HPASS0,
			.hw_base.pa = HPASS_0_BASE,
			.hw_size = HPASS_0_SIZE,
			.clk_group = QCOM_CLKS_HPASS0,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &hpass_dtb_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_ENABLE,
	},
	{
		.data = {
			.pas_id = PAS_ID_QDSP6,
			.instance_idx = 0,
			.base.pa = HPASS_0_BASE,
			.size = HPASS_0_SIZE,
			.clk_group = QCOM_CLKS_HPASS0,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &hpass0_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_FULL,
	},
	{
		.data = {
			.pas_id = DTB_ID_HPASS1,
			.hw_base.pa = HPASS_1_BASE,
			.hw_size = HPASS_1_SIZE,
			.clk_group = QCOM_CLKS_HPASS1,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &hpass_dtb_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_ENABLE,
	},
	{
		.data = {
			.pas_id = PAS_ID_HPASS1,
			.instance_idx = 1,
			.base.pa = HPASS_1_BASE,
			.size = HPASS_1_SIZE,
			.clk_group = QCOM_CLKS_HPASS1,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &hpass1_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_FULL,
	},
	{
		.data = {
			.pas_id = DTB_ID_HPASS2,
			.hw_base.pa = HPASS_2_BASE,
			.hw_size = HPASS_2_SIZE,
			.clk_group = QCOM_CLKS_HPASS2,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &hpass_dtb_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_ENABLE,
	},
	{
		.data = {
			.pas_id = PAS_ID_HPASS2,
			.instance_idx = 2,
			.base.pa = HPASS_2_BASE,
			.size = HPASS_2_SIZE,
			.clk_group = QCOM_CLKS_HPASS2,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &hpass2_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_FULL,
	},
	{
		.data = {
			.pas_id = PAS_ID_SOCCP,
			.base.pa = SOCCP_CSR_BASE,
			.size = SOCCP_CSR_SIZE,
			.clk_group = QCOM_CLKS_SOCCP,
			.map_type = MEM_AREA_IO_NSEC,
		},
		.ops = &soccp_ops,
		.reset_seq = QCOM_PAS_RESET_CLK_FULL,
	},
	{
		.data = {
			.pas_id = PAS_ID_CAMERA,
			.base.pa = ICP_0_BASE,
			.size = ICP_0_SIZE,
			.map_type = MEM_AREA_IO_NSEC,
			.subsystem_data = &camera_cfg,
		},
		.ops = &pas_camera_ops,
		.reset_seq = QCOM_PAS_RESET_NONE,
	},
	{
		.data = {
			.pas_id = PAS_ID_CAMERA1,
			.base.pa = ICP_1_BASE,
			.size = ICP_1_SIZE,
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
