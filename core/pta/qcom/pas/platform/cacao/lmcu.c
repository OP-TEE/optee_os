// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <drivers/qcom/clk/clk_pas.h>
#include <io.h>
#include <platform_config.h>
#include <pta_qcom_pas.h>
#include <stdint.h>
#include <util.h>

#include "lmcu.h"

#define LMCU_NONCACHE_REMAP_STRIDE	0x8
#define LMCU_NONCACHE_SID_STRIDE	0x4
#define LMCU_MAX_NONCACHE_REMAPPER	16
#define LMCU_MAX_EXTRA_NONCACHE_SID	3
#define LMCU_MAX_CACHE_REMAPPER		3
#define LMCU_MAX_CACHE_SID		3
#define LMCU_CACHE_SID_MASK		0xf

static const uint32_t lmcu_noncache_remapper_values[] = {
	0x00000001, 0x04000001, 0x08000001, 0x0c000001,
	0x10000001, 0x14000001, 0x18000001, 0x1c000001,
	0x20000001, 0x24000001, 0x28000001, 0x2c000001,
	0x30000001, 0x34000001, 0x38000001, 0x3c000001,
};

static const uint32_t lmcu_cache_remapper_values[LMCU_MAX_CACHE_REMAPPER] = {
	0x80000001, 0x30000001, 0x80000001,
};

struct lmcu_regs {
	uint32_t noncache_sid_remapper;
	uint32_t cache_sid_remapper;
	uint32_t noncache_sid;
	uint32_t cache_sid;
	uint32_t num_extra_noncache_sid;
	uint8_t extra_noncache_sid_num[LMCU_MAX_EXTRA_NONCACHE_SID];
	uint32_t num_cache_remapper;
	uint32_t num_cache_sid;
	uint8_t cache_sid_val[LMCU_MAX_CACHE_SID];
	uint32_t tile0_reset_vector;
	uint32_t reset_vector_val;
	uint32_t spare_reg0;
	uint32_t spare_reg0_val;
};

static const struct lmcu_regs lmcu0_regs = {
	.noncache_sid_remapper = 0x208d000,
	.cache_sid_remapper = 0x208d100,
	.noncache_sid = 0x208d200,
	.cache_sid = 0x208d300,
	.num_extra_noncache_sid = 0,
	.num_cache_remapper = LMCU_MAX_CACHE_REMAPPER,
	.num_cache_sid = LMCU_MAX_CACHE_SID,
	.cache_sid_val = { 0, 0, 12 },
	.tile0_reset_vector = 0x208c018,
	.reset_vector_val = 0xa2647000,
	.spare_reg0 = 0x2080100,
	.spare_reg0_val = 0xa2626000,
};

static const struct lmcu_regs lmcu1_regs = {
	.noncache_sid_remapper = 0x248d000,
	.cache_sid_remapper = 0x248d100,
	.noncache_sid = 0x248d200,
	.cache_sid = 0x248d300,
	.num_extra_noncache_sid = 2,
	.extra_noncache_sid_num = { 17, 18 },
	.num_cache_remapper = LMCU_MAX_CACHE_REMAPPER - 1,
	.num_cache_sid = 2,
	.cache_sid_val = { 0, 0 },
	.tile0_reset_vector = 0x248c018,
	.reset_vector_val = 0xa2e67000,
	.spare_reg0 = 0x2480100,
	.spare_reg0_val = 0xa2e46000,
};

static const struct lmcu_regs *lmcu_get_regs(const struct qcom_pas_data *data)
{
	switch (data->pas_id) {
	case PAS_ID_LMCU:
		return &lmcu0_regs;
	case PAS_ID_LMCU1:
		return &lmcu1_regs;
	default:
		return NULL;
	}
}

static TEE_Result lmcu_fw_start(struct qcom_pas_data *data)
{
	const struct lmcu_regs *regs = lmcu_get_regs(data);
	vaddr_t base = QCOM_IO_VA(data->base.pa, data->size);
	unsigned int i = 0;

	if (!regs)
		return TEE_ERROR_BAD_PARAMETERS;

	if (!base)
		return TEE_ERROR_GENERIC;

	for (i = 0; i < ARRAY_SIZE(lmcu_noncache_remapper_values); i++)
		io_write32(base + regs->noncache_sid_remapper +
			   i * LMCU_NONCACHE_REMAP_STRIDE,
			   lmcu_noncache_remapper_values[i]);

	for (i = 0; i < LMCU_MAX_NONCACHE_REMAPPER; i++)
		io_write32(base + regs->noncache_sid +
			   i * LMCU_NONCACHE_SID_STRIDE, 0);
	for (i = 0; i < regs->num_extra_noncache_sid; i++)
		io_write32(base + regs->noncache_sid +
			   regs->extra_noncache_sid_num[i] *
			   LMCU_NONCACHE_SID_STRIDE, 1);

	for (i = 0; i < regs->num_cache_remapper; i++)
		io_write32(base + regs->cache_sid_remapper +
			   i * LMCU_NONCACHE_REMAP_STRIDE,
			   lmcu_cache_remapper_values[i]);

	for (i = 0; i < regs->num_cache_sid; i++)
		io_clrsetbits32(base + regs->cache_sid +
				i * LMCU_NONCACHE_SID_STRIDE,
				LMCU_CACHE_SID_MASK, regs->cache_sid_val[i]);

	io_write32(base + regs->tile0_reset_vector, regs->reset_vector_val);
	io_write32(base + regs->spare_reg0, regs->spare_reg0_val);

	return TEE_SUCCESS;
}

static TEE_Result lmcu_dtb_fw_start(struct qcom_pas_data *data __unused)
{
	return TEE_SUCCESS;
}

static TEE_Result lmcu_dtb_fw_shutdown(struct qcom_pas_data *data __unused)
{
	return TEE_SUCCESS;
}

const struct qcom_pas_ops lmcu_ops = {
	.fw_start = lmcu_fw_start,
};

const struct qcom_pas_ops lmcu_dtb_ops = {
	.fw_start = lmcu_dtb_fw_start,
	.fw_shutdown = lmcu_dtb_fw_shutdown,
};
