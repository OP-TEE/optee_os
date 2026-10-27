// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <io.h>
#include <stdint.h>
#include <util.h>

#include "iris.h"
#include "pas_iris.h"

/* Registers, as offsets from IRIS_BASE */
#define WRAPPER_TZ_CP_OVERRIDE				0x000c1104
#define WRAPPER_TZ_VCODEC0_SEC_SID_E_SECURE_OVERRIDE	0x000c1148
#define WRAPPER_TZ_CP_VP8_SECURE_OVERRIDE_DEC		0x000c1188
#define WRAPPER_TZ_CP_VP9_SECURE_OVERRIDE_DEC		0x000c118c

#define WRAPPER_TZ_SEC_THRESHOLD_HEVC			0x000c1150
#define WRAPPER_TZ_SEC_THRESHOLD_H264			0x000c1154
#define WRAPPER_TZ_SEC_THRESHOLD_NON_VCL_HEVC		0x000c116c
#define WRAPPER_TZ_SEC_THRESHOLD_NON_VCL_H264		0x000c1170
#define WRAPPER_TZ_SEC_DS_THRESHOLD			0x000c1184

#define WRAPPER_VCODEC0_SEC_SID_0_SECURE		0x000b1000
#define WRAPPER_VCODEC0_SEC_SID_1_SECURE		0x000b1004
#define WRAPPER_VCODEC0_SEC_SID_2_SECURE		0x000b1008
#define WRAPPER_VCODEC0_SEC_SID_3_SECURE		0x000b100c
#define WRAPPER_VCODEC0_SEC_SID_4_SECURE		0x000b1010
#define WRAPPER_VCODEC0_SEC_SID_5_SECURE		0x000b1014
#define WRAPPER_VCODEC0_SEC_SID_6_SECURE		0x000b1018
#define WRAPPER_VCODEC0_SEC_SID_7_SECURE		0x000b101c
#define WRAPPER_VCODEC0_SEC_SID_8_SECURE		0x000b1040
#define WRAPPER_VCODEC0_SEC_SID_9_SECURE		0x000b1044
#define WRAPPER_VCODEC0_SEC_SID_A_SECURE		0x000b1048
#define WRAPPER_VCODEC0_SEC_SID_B_SECURE		0x000b104c
#define WRAPPER_VCODEC0_SEC_SID_C_SECURE		0x000b1050
#define WRAPPER_VCODEC0_SEC_SID_D_SECURE		0x000b1054
#define WRAPPER_VCODEC0_SEC_SID_E_SECURE		0x000b1058
#define WRAPPER_VCODEC0_SEC_SID_F_SECURE		0x000b105c

struct iris_reg_val {
	uint32_t offset;
	uint32_t value;
};

/* Shikra has no MP2 decoder, so there are no MP2 thresholds */
static const struct iris_reg_val sec_thresholds[] = {
	{ WRAPPER_TZ_SEC_THRESHOLD_HEVC, IRIS_SEC_HEVC_THRESHOLD },
	{ WRAPPER_TZ_SEC_THRESHOLD_H264, IRIS_SEC_H264_THRESHOLD },
	{ WRAPPER_TZ_SEC_THRESHOLD_NON_VCL_HEVC,
	  IRIS_SEC_HEVC_NON_VCL_THRESHOLD },
	{ WRAPPER_TZ_SEC_THRESHOLD_NON_VCL_H264,
	  IRIS_SEC_H264_NON_VCL_THRESHOLD },
	{ WRAPPER_TZ_SEC_DS_THRESHOLD, IRIS_SEC_DS_THRESHOLD },
};

static const uint32_t sec_sid_regs[] = {
	WRAPPER_VCODEC0_SEC_SID_0_SECURE, WRAPPER_VCODEC0_SEC_SID_1_SECURE,
	WRAPPER_VCODEC0_SEC_SID_2_SECURE, WRAPPER_VCODEC0_SEC_SID_3_SECURE,
	WRAPPER_VCODEC0_SEC_SID_4_SECURE, WRAPPER_VCODEC0_SEC_SID_5_SECURE,
	WRAPPER_VCODEC0_SEC_SID_6_SECURE, WRAPPER_VCODEC0_SEC_SID_7_SECURE,
	WRAPPER_VCODEC0_SEC_SID_8_SECURE, WRAPPER_VCODEC0_SEC_SID_9_SECURE,
	WRAPPER_VCODEC0_SEC_SID_A_SECURE, WRAPPER_VCODEC0_SEC_SID_B_SECURE,
	WRAPPER_VCODEC0_SEC_SID_C_SECURE, WRAPPER_VCODEC0_SEC_SID_D_SECURE,
	WRAPPER_VCODEC0_SEC_SID_E_SECURE, WRAPPER_VCODEC0_SEC_SID_F_SECURE,
};

/*
 * Secure session settings. Unlike Kodiak and Lemans, Shikra has neither
 * the VCICMD step nor a read back of the SID overrides.
 */
static void iris_program_sec_session(vaddr_t base)
{
	size_t i = 0;

	for (i = 0; i < ARRAY_SIZE(sec_thresholds); i++)
		io_write32(base + sec_thresholds[i].offset,
			   sec_thresholds[i].value);

	io_write32(base + WRAPPER_TZ_CP_VP8_SECURE_OVERRIDE_DEC, 0);
	io_write32(base + WRAPPER_TZ_CP_VP9_SECURE_OVERRIDE_DEC, 0);

	io_write32(base + WRAPPER_TZ_CP_OVERRIDE, 0);
	io_write32(base + WRAPPER_TZ_VCODEC0_SEC_SID_E_SECURE_OVERRIDE, 1);

	for (i = 0; i < ARRAY_SIZE(sec_sid_regs); i++)
		io_write32(base + sec_sid_regs[i], 0);
}

static TEE_Result iris_release(struct qcom_pas_data *data)
{
	vaddr_t base = 0;

	base = io_pa_or_va(&data->base, data->size);
	if (!base)
		return TEE_ERROR_GENERIC;

	pas_iris_set_cp_layout(base, data->fw_size);
	iris_program_sec_session(base);
	pas_iris_release_core(base);

	return TEE_SUCCESS;
}

static TEE_Result iris_fw_start(struct qcom_pas_data *data)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	res = pas_iris_fill_seed(data);
	if (res)
		return res;

	return iris_release(data);
}

static TEE_Result iris_fw_set_state(struct qcom_pas_data *data, bool power_on)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!power_on)
		return pas_iris_fw_shutdown(data);

	res = pas_iris_check_fw_size(data);
	if (res)
		return res;

	return iris_release(data);
}

const struct qcom_pas_ops iris_ops = {
	.fw_init_image = pas_iris_init_image,
	.fw_start = iris_fw_start,
	.fw_shutdown = pas_iris_fw_shutdown,
	.fw_set_state = iris_fw_set_state,
};
