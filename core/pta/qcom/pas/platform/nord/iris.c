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
#define WRAPPER_TZ_SEC_0_START_ADDR	0x000c1040
#define WRAPPER_TZ_SEC_0_END_ADDR	0x000c1044
#define WRAPPER_TZ_SEC_1_START_ADDR	0x000c1048
#define WRAPPER_TZ_SEC_1_END_ADDR	0x000c104c
#define WRAPPER_TZ_SEC_5_START_ADDR	0x000c1068
#define WRAPPER_TZ_SEC_5_END_ADDR	0x000c106c

#define WRAPPER_TZ_SEC_0_SID		0x000c10c0
#define WRAPPER_TZ_SEC_1_SID		0x000c10c4
#define WRAPPER_TZ_SEC_2_SID		0x000c10c8
#define WRAPPER_TZ_SEC_DEFAULT_SID	0x000c10cc

#define SCIBCMDARG3_OFFSET		0x000a006c

#define WRAPPER_SEC_CSR1_TUNNEL_BIT	BIT(0)

#define SCIBCMDARG3_VALUE		0xbeef0001
#define WRAPPER_TZ_SEC_0_SID_VALUE	0x0198a422
#define WRAPPER_TZ_SEC_1_SID_VALUE	0x00006208
#define WRAPPER_SEC_CSR7_VALUE		0x1

/*
 * Per-core TZ blocks. The first one is at CORE0_TZ_BASE and the SS_TZ_*
 * registers of pas_iris.h describe it, each further block is
 * CORE_TZ_OFFSET above the previous one.
 */
#define CORE0_TZ_BASE			0x000c2000
#define CORE_TZ_OFFSET			0x1000
#define NUM_CORES			2

#define IRIS_SEC_NORD_HEVC_NON_VCL_THRESHOLD	335872

#define CORE_TZ_SEC_SID_VPP_BASE	0x110
#define CORE_TZ_SEC_SID_BSE_BASE	0x150
#define CORE_TZ_SEC_SID_CCE_BASE	0x190

#define CORE_TZ_SID_VPP_WORDS		2
#define CORE_TZ_SID_BSE_WORDS		2
#define CORE_TZ_SID_CCE_WORDS		3
#define CORE_TZ_SID_NUM_PARTITIONS	8

/*
 * Windows of the codec, in its device address space. The secure non-pixel
 * window is the CP non-pixel window of pas_iris.h, the non-secure non-pixel
 * window starts where the CP window ends.
 */
#define NONSECURE_NP_START		IRIS_CP_END
#define NONSECURE_NP_END		U(0xffe00000)

static const uint32_t cce_sid_table[CORE_TZ_SID_NUM_PARTITIONS]
				   [CORE_TZ_SID_CCE_WORDS] = {
	{ 0x04201084, 0x04010082, 0x00000000 },
	{ 0x042098c6, 0x041108c2, 0x00008421 },
	{ 0x14a4318c, 0x1485218a, 0x00042108 },
	{ 0x14a4b9ce, 0x149529ca, 0x0004a529 },
	{ 0x25285294, 0x25094292, 0x00084210 },
	{ 0x2528dad6, 0x25194ad2, 0x0008c631 },
	{ 0x35ac739c, 0x358d639a, 0x000c6318 },
	{ 0x35acfbde, 0x359d6bda, 0x000ce739 },
};

static const uint32_t bse_sid_table[CORE_TZ_SID_NUM_PARTITIONS]
				   [CORE_TZ_SID_BSE_WORDS] = {
	{ 0x00021084, 0x00020000 },
	{ 0x021318c6, 0x00008421 },
	{ 0x1086318c, 0x00062108 },
	{ 0x129739ce, 0x0004a529 },
	{ 0x210a5294, 0x000a4210 },
	{ 0x231b5ad6, 0x0008c631 },
	{ 0x318e739c, 0x000e6318 },
	{ 0x339f7bde, 0x000ce739 },
};

static const uint32_t vpp_sid_table[CORE_TZ_SID_NUM_PARTITIONS]
				   [CORE_TZ_SID_VPP_WORDS] = {
	{ 0x06000084, 0x00000063 },
	{ 0x0a1084c6, 0x000084a5 },
	{ 0x1684218c, 0x0004216b },
	{ 0x1a94a5ce, 0x0004a5ad },
	{ 0x27084294, 0x00084273 },
	{ 0x2b18c6d6, 0x0008c6b5 },
	{ 0x378c639c, 0x000c637b },
	{ 0x3b9ce7de, 0x000ce7bd },
};

static void iris_program_core_sid_tables(vaddr_t core_base)
{
	unsigned int part = 0;
	unsigned int word = 0;
	vaddr_t addr = 0;

	for (addr = core_base + CORE_TZ_SEC_SID_CCE_BASE, part = 0;
	     part < CORE_TZ_SID_NUM_PARTITIONS; part++)
		for (word = 0; word < CORE_TZ_SID_CCE_WORDS;
		     word++, addr += sizeof(uint32_t))
			io_write32(addr, cce_sid_table[part][word]);

	for (addr = core_base + CORE_TZ_SEC_SID_BSE_BASE, part = 0;
	     part < CORE_TZ_SID_NUM_PARTITIONS; part++)
		for (word = 0; word < CORE_TZ_SID_BSE_WORDS;
		     word++, addr += sizeof(uint32_t))
			io_write32(addr, bse_sid_table[part][word]);

	for (addr = core_base + CORE_TZ_SEC_SID_VPP_BASE, part = 0;
	     part < CORE_TZ_SID_NUM_PARTITIONS; part++)
		for (word = 0; word < CORE_TZ_SID_VPP_WORDS;
		     word++, addr += sizeof(uint32_t))
			io_write32(addr, vpp_sid_table[part][word]);
}


/*
 * Nord programs a larger non-VCL HEVC threshold than the SoCs of
 * pas_iris_set_non_vcl_thresholds(), the others are the common ones
 */
static void iris_set_non_vcl_thresholds(vaddr_t base)
{
	io_write32(base + SS_TZ_SEC_THRESHOLD_NON_VCL_HEVC,
		   IRIS_SEC_NORD_HEVC_NON_VCL_THRESHOLD);
	io_write32(base + SS_TZ_SEC_THRESHOLD_NON_VCL_H264,
		   IRIS_SEC_H264_NON_VCL_THRESHOLD);
	io_write32(base + SS_TZ_SEC_THRESHOLD_NON_VCL_MP2,
		   IRIS_SEC_MP2_NON_VCL_THRESHOLD);
}

static void iris_program_core_sessions(vaddr_t base)
{
	unsigned int core = 0;

	for (core = 0; core < NUM_CORES; core++) {
		vaddr_t core_off = core * CORE_TZ_OFFSET;

		pas_iris_set_thresholds(base + core_off);
		iris_set_non_vcl_thresholds(base + core_off);
		io_write32(base + core_off + SS_TZ_SEC_THRESHOLD_AV1,
			   IRIS_SEC_AV1_THRESHOLD);
		iris_program_core_sid_tables(base + CORE0_TZ_BASE + core_off);
	}
}

static void iris_program_sec_session(vaddr_t base)
{
	iris_program_core_sessions(base);

	io_write32(base + SCIBCMDARG3_OFFSET, SCIBCMDARG3_VALUE);

	io_write32(base + WRAPPER_TZ_SEC_0_SID, WRAPPER_TZ_SEC_0_SID_VALUE);
	io_write32(base + WRAPPER_TZ_SEC_1_SID, WRAPPER_TZ_SEC_1_SID_VALUE);
	io_write32(base + WRAPPER_TZ_SEC_2_SID, 0);
	io_write32(base + WRAPPER_TZ_SEC_DEFAULT_SID, 0);

	io_write32(base + WRAPPER_SEC_CSR1, WRAPPER_SEC_CSR1_TUNNEL_BIT);
	io_write32(base + WRAPPER_SEC_CSR7, WRAPPER_SEC_CSR7_VALUE);
}

static void iris_program_mem_regions(vaddr_t base,
				     const struct qcom_pas_data *data)
{
	io_write32(base + WRAPPER_TZ_SEC_0_START_ADDR, 0);
	io_write32(base + WRAPPER_TZ_SEC_0_END_ADDR, data->fw_size);

	io_write32(base + WRAPPER_TZ_SEC_1_START_ADDR, IRIS_CP_NONPIX_START);
	io_write32(base + WRAPPER_TZ_SEC_1_END_ADDR, IRIS_CP_NONPIX_END);

	io_write32(base + WRAPPER_TZ_SEC_5_START_ADDR, NONSECURE_NP_START);
	io_write32(base + WRAPPER_TZ_SEC_5_END_ADDR, NONSECURE_NP_END);
}

static TEE_Result iris_release(struct qcom_pas_data *data)
{
	vaddr_t base = 0;

	base = io_pa_or_va(&data->base, data->size);
	if (!base)
		return TEE_ERROR_GENERIC;

	iris_program_mem_regions(base, data);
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
