// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <inttypes.h>
#include <io.h>
#include <kernel/delay.h>
#include <stdint.h>
#include <trace.h>
#include <util.h>

#include "pas_camera.h"

#define ICP_SYS_RESET			0x0000
#define ICP_SYS_RESET_FUNC_RESET	BIT(4)

#define ICP_SYS_CONTROL			0x0004
#define ICP_SYS_CONTROL_CPU_EN		BIT(9)

#define ICP_SYS_STATUS			0x000c
#define ICP_SYS_STATUS_LX7_STANDBYWFI	BIT(7)

#define ICP_SYS_ACCESS			0x0010

#define ICP_SYS_SID1_START_ADDR		0x0048
#define ICP_SYS_SID1_START_ADDR_EN	BIT(0)
#define ICP_SYS_SID_REGION_MASK		0xFFFFFFF0U

#define ICP_SYS_SID1_END_ADDR		0x004c

#define ICP_SYS_SYS_CACHE_ACCESS	0x0060
#define ICP_SYS_SYS_CACHE_SCID_MASK	0x3fU
#define ICP_SYS_AR_SYS_CACHE_SHIFT	0	/* read SCID, [5:0] */
#define ICP_SYS_AW_SYS_CACHE_SHIFT	6	/* write SCID, [11:6] */

#define LX7_WFI_TIMEOUT_US		300000

/*
 * A fixed sid1_end is a consolidated window covering the firmware image and
 * the IPC register space that follows it, so it cannot be derived from the
 * image. Refuse an image larger than the window rather than let the core run
 * with part of it unreachable.
 */
static TEE_Result camera_sid1_end_addr(const struct pas_camera_cfg *cfg,
				       size_t fw_size, uint32_t *sid_end)
{
	if (!cfg->sid1_end) {
		*sid_end = (uint32_t)fw_size & ICP_SYS_SID_REGION_MASK;

		return TEE_SUCCESS;
	}

	if (fw_size > cfg->sid1_end) {
		EMSG("camera: image size %#zx exceeds SID1 window %#"PRIx32,
		     fw_size, cfg->sid1_end);

		return TEE_ERROR_BAD_PARAMETERS;
	}

	*sid_end = cfg->sid1_end & ICP_SYS_SID_REGION_MASK;

	return TEE_SUCCESS;
}

static TEE_Result camera_fw_start(struct qcom_pas_data *data)
{
	const struct pas_camera_cfg *cfg = data->subsystem_data;
	vaddr_t base = io_pa_or_va(&data->base, data->size);
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t sid_end = 0;
	uint32_t scid = 0;
	uint32_t reg = 0;

	if (!base)
		return TEE_ERROR_GENERIC;

	if (!cfg)
		return TEE_ERROR_BAD_STATE;

	if (cfg->has_sys_cache &&
	    cfg->sys_cache_scid > ICP_SYS_SYS_CACHE_SCID_MASK) {
		EMSG("camera: system cache ID %#"PRIx32" exceeds %#x",
		     cfg->sys_cache_scid, ICP_SYS_SYS_CACHE_SCID_MASK);

		return TEE_ERROR_BAD_PARAMETERS;
	}

	res = camera_sid1_end_addr(cfg, data->fw_size, &sid_end);
	if (res)
		return res;

	io_write32(base + ICP_SYS_RESET, ICP_SYS_RESET_FUNC_RESET);

	DMSG("camera: SID1 start=0x%08x end=0x%08x", 0, sid_end);

	io_write32(base + ICP_SYS_SID1_START_ADDR, 0);
	io_write32(base + ICP_SYS_SID1_END_ADDR, sid_end);

	io_write32(base + ICP_SYS_ACCESS, cfg->qos_priority);

	reg = io_read32(base + ICP_SYS_SID1_START_ADDR);
	io_write32(base + ICP_SYS_SID1_START_ADDR,
		   reg | ICP_SYS_SID1_START_ADDR_EN);

	if (cfg->has_sys_cache) {
		scid = cfg->sys_cache_scid;
		io_write32(base + ICP_SYS_SYS_CACHE_ACCESS,
			   SHIFT_U32(scid, ICP_SYS_AW_SYS_CACHE_SHIFT) |
			   SHIFT_U32(scid, ICP_SYS_AR_SYS_CACHE_SHIFT));
	}

	io_write32(base + ICP_SYS_CONTROL, ICP_SYS_CONTROL_CPU_EN);

	return TEE_SUCCESS;
}

static TEE_Result camera_fw_shutdown(struct qcom_pas_data *data)
{
	vaddr_t base = io_pa_or_va(&data->base, data->size);

	if (!base)
		return TEE_ERROR_GENERIC;

	io_write32(base + ICP_SYS_CONTROL, 0);

	return TEE_SUCCESS;
}

static TEE_Result camera_fw_set_state(struct qcom_pas_data *data, bool power_on)
{
	uint64_t timeout = timeout_init_us(LX7_WFI_TIMEOUT_US);
	vaddr_t base = io_pa_or_va(&data->base, data->size);

	if (!base)
		return TEE_ERROR_GENERIC;

	if (power_on) {
		if (io_read32(base + ICP_SYS_CONTROL) & ICP_SYS_CONTROL_CPU_EN)
			return TEE_ERROR_BAD_STATE;
		return camera_fw_start(data);
	}

	while (!timeout_elapsed(timeout)) {
		if (io_read32(base + ICP_SYS_STATUS) &
		    ICP_SYS_STATUS_LX7_STANDBYWFI)
			return camera_fw_shutdown(data);
		udelay(10);
	}

	DMSG("camera: WFI timeout, forcing halt");
	camera_fw_shutdown(data);
	return TEE_ERROR_TIMEOUT;
}

const struct qcom_pas_ops pas_camera_ops = {
	.fw_start = camera_fw_start,
	.fw_shutdown = camera_fw_shutdown,
	.fw_set_state = camera_fw_set_state,
};
