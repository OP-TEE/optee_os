// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <io.h>
#include <stdbool.h>
#include <stdint.h>
#include <util.h>

#include "pas_iris.h"
#include "venus.h"

/* Venus wrapper registers, relative to VENUS_BASE */
#define WRAPPER_SEC_SID_SECURE_0		0xe1000
#define WRAPPER_SEC_SID_SECURE_8		0xe1040
#define WRAPPER_SEC_SID_COUNT			16
#define WRAPPER_SEC_CPA_START_ADDR		0xe1020
#define WRAPPER_SEC_CPA_END_ADDR		0xe1024
#define WRAPPER_SEC_FW_START_ADDR		0xe1028
#define WRAPPER_SEC_FW_END_ADDR			0xe102c
#define WRAPPER_SEC_NONPIX_START_ADDR		0xe1030
#define WRAPPER_SEC_NONPIX_END_ADDR		0xe1034
#define WRAPPER_CPU_CLOCK_CONFIG		0xe2000
#define WRAPPER_CPU_CGC_DIS			0xe2010
#define WRAPPER_A9SS_SW_RESET			0xe3000
#define WRAPPER_CP_OVERRIDE			0xe3004
#define WRAPPER_SEC_SID_F_SECURE_OVERRIDE	0xe304c
#define WRAPPER_SEC_THRESHOLD_HEVC		0xe3050
#define WRAPPER_SEC_THRESHOLD_H264		0xe3054
#define WRAPPER_SEC_THRESHOLD_MP2		0xe3058
#define WRAPPER_SEC_THRESHOLD_NON_VCL_HEVC	0xe306c
#define WRAPPER_SEC_THRESHOLD_NON_VCL_H264	0xe3070
#define WRAPPER_SEC_THRESHOLD_NON_VCL_MP2	0xe3078
#define WRAPPER_SEC_DS_THRESHOLD		0xe3084
#define WRAPPER_CP_VP8_SECURE_OVERRIDE_DEC	0xe3088
#define WRAPPER_CP_VP9_SECURE_OVERRIDE_DEC	0xe308c

/* A9SS_CLK_HALT, A9SS_CLK_CGC_DIS and A9SS_SW_RESET */
#define WRAPPER_A9SS_BIT			BIT(4)

/*
 * Content protection (CP) layout in the device address space of the core,
 * end exclusive: the ranges Linux passes for SC7180, whose venus core
 * QCS615 shares. The firmware sits at 0 and must end below the non-pixel
 * window (pas_iris_check_fw_size).
 */
#define VENUS_CP_END				0x70800000
#define VENUS_CP_NONPIX_START			0x01000000
#define VENUS_CP_NONPIX_END			0x25800000

/* Secure session thresholds */
#define VENUS_SEC_DS_THRESHOLD			3
#define VENUS_SEC_HEVC_THRESHOLD		1344
#define VENUS_SEC_H264_THRESHOLD		270
#define VENUS_SEC_MP2_THRESHOLD			46
#define VENUS_SEC_HEVC_NON_VCL_THRESHOLD	3800
#define VENUS_SEC_H264_NON_VCL_THRESHOLD	12600
#define VENUS_SEC_MP2_NON_VCL_THRESHOLD		1600

static vaddr_t venus_sec_sid_reg(vaddr_t base, unsigned int n)
{
	if (n < 8)
		return base + WRAPPER_SEC_SID_SECURE_0 + 4 * n;

	return base + WRAPPER_SEC_SID_SECURE_8 + 4 * (n - 8);
}

static void venus_program_cp(vaddr_t base, size_t fw_size)
{
	unsigned int n = 0;

	io_write32(base + WRAPPER_SEC_FW_START_ADDR, 0);
	io_write32(base + WRAPPER_SEC_FW_END_ADDR, fw_size);
	io_write32(base + WRAPPER_SEC_CPA_START_ADDR, 0);
	io_write32(base + WRAPPER_SEC_CPA_END_ADDR, VENUS_CP_END);
	io_write32(base + WRAPPER_SEC_NONPIX_START_ADDR, VENUS_CP_NONPIX_START);
	io_write32(base + WRAPPER_SEC_NONPIX_END_ADDR, VENUS_CP_NONPIX_END);

	io_write32(base + WRAPPER_CP_OVERRIDE, 0);
	for (n = 0; n < WRAPPER_SEC_SID_COUNT; n++)
		io_write32(venus_sec_sid_reg(base, n), 0);
}

static void venus_program_sec(vaddr_t base)
{
	io_write32(base + WRAPPER_SEC_DS_THRESHOLD, VENUS_SEC_DS_THRESHOLD);
	io_write32(base + WRAPPER_SEC_THRESHOLD_HEVC, VENUS_SEC_HEVC_THRESHOLD);
	io_write32(base + WRAPPER_SEC_THRESHOLD_H264, VENUS_SEC_H264_THRESHOLD);
	io_write32(base + WRAPPER_SEC_THRESHOLD_MP2, VENUS_SEC_MP2_THRESHOLD);
	io_write32(base + WRAPPER_SEC_THRESHOLD_NON_VCL_HEVC,
		   VENUS_SEC_HEVC_NON_VCL_THRESHOLD);
	io_write32(base + WRAPPER_SEC_THRESHOLD_NON_VCL_H264,
		   VENUS_SEC_H264_NON_VCL_THRESHOLD);
	io_write32(base + WRAPPER_SEC_THRESHOLD_NON_VCL_MP2,
		   VENUS_SEC_MP2_NON_VCL_THRESHOLD);
	io_write32(base + WRAPPER_CP_VP8_SECURE_OVERRIDE_DEC, 0);
	io_write32(base + WRAPPER_CP_VP9_SECURE_OVERRIDE_DEC, 0);
	io_write32(base + WRAPPER_SEC_SID_F_SECURE_OVERRIDE, 1);
}

/*
 * The wrapper loses its settings when the venus power domain collapses, so
 * they are programmed again on every resume. A core already out of reset is
 * left running.
 */
static TEE_Result venus_release(struct qcom_pas_data *data)
{
	vaddr_t base = io_pa_or_va(&data->base, data->size);

	if (!base)
		return TEE_ERROR_GENERIC;

	if (!(io_read32(base + WRAPPER_A9SS_SW_RESET) & WRAPPER_A9SS_BIT))
		return TEE_SUCCESS;

	venus_program_cp(base, data->fw_size);
	venus_program_sec(base);

	io_clrbits32(base + WRAPPER_CPU_CGC_DIS, WRAPPER_A9SS_BIT);
	io_clrbits32(base + WRAPPER_CPU_CLOCK_CONFIG, WRAPPER_A9SS_BIT);
	io_clrbits32(base + WRAPPER_A9SS_SW_RESET, WRAPPER_A9SS_BIT);

	return TEE_SUCCESS;
}

static TEE_Result venus_fw_shutdown(struct qcom_pas_data *data)
{
	vaddr_t base = io_pa_or_va(&data->base, data->size);

	if (!base)
		return TEE_ERROR_GENERIC;

	io_setbits32(base + WRAPPER_A9SS_SW_RESET, WRAPPER_A9SS_BIT);

	return TEE_SUCCESS;
}

/* A start is always a cold boot, also of a core a failed stop left running */
static TEE_Result venus_fw_start(struct qcom_pas_data *data)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	res = venus_fw_shutdown(data);
	if (res)
		return res;

	res = pas_iris_fill_seed(data);
	if (res)
		return res;

	return venus_release(data);
}

static TEE_Result venus_fw_set_state(struct qcom_pas_data *data, bool on)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	/* A resume before a load is harmless */
	if (!data->loaded)
		return TEE_SUCCESS;

	if (!on)
		return venus_fw_shutdown(data);

	res = pas_iris_check_fw_size(data);
	if (res)
		return res;

	return venus_release(data);
}

const struct qcom_pas_ops venus_ops = {
	.fw_init_image = pas_iris_init_image,
	.fw_start = venus_fw_start,
	.fw_shutdown = venus_fw_shutdown,
	.fw_set_state = venus_fw_set_state,
};
