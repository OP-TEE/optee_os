/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __QFPROM_PRIV_H__
#define __QFPROM_PRIV_H__

#include <drivers/qcom/qfprom/qfprom.h>
#include <io.h>
#include <mm/core_memprot.h>
#include <mm/core_mmu.h>
#include <qfprom_target.h>
#include <util.h>

#define QFPROM_BLOW_TIMEOUT_US		1000
#define QFPROM_FEC_REGION_LSB_MAX	32
#define QFPROM_FEC_REGION_MSB_MAX	64

enum qfprom_fec_scheme {
	QFPROM_FEC_NONE = 0,
	QFPROM_FEC_15_10,
	QFPROM_FEC_63_56,
	QFPROM_MAX_FEC
};

enum qfprom_row_type {
	QFPROM_ROW_LSB = 0,
	QFPROM_ROW_MSB,
};

struct qfprom_region_info {
	enum qfprom_region_name region_name;
	uint32_t size;
	enum qfprom_fec_scheme fec_type;
	uint32_t raw_base_addr;
	uint32_t corr_base_addr;
	uint32_t read_perm_mask;
	uint32_t write_perm_mask;
	enum qfprom_row_type perm_reg_type;
	bool read_allowed;
	uint32_t region_index;
};

struct qfprom_platform_config {
	const char *name;
	TEE_Result (*init)(void);
	TEE_Result (*deinit)(void);
	paddr_t qfprom_raw_base;
	paddr_t qfprom_corr_base;
	size_t qfprom_size;
	uint32_t default_bus_clk_khz;
	const struct qfprom_region_info *region_data;
	size_t num_regions;
	uint32_t read_perm_lsb_offset;
	uint32_t write_perm_lsb_offset;
	uint32_t read_perm_msb_offset;
	uint32_t write_perm_msb_offset;
};

struct qfprom_context {
	const struct qfprom_platform_config *config;
	vaddr_t raw_base;
	vaddr_t corr_base;
	vaddr_t mutex_reg;
	uint32_t clock_cfg;
	bool clock_saved;
	bool write_op_allowed;
};

enum region_permission {
	REGION_PERM_READ  = BIT(0),
	REGION_PERM_WRITE = BIT(1),
};

struct qfprom_context *qfprom_get_context(void);

TEE_Result qfprom_write_set_clock_settings(void);
TEE_Result qfprom_write_reset_clock_settings(void);

TEE_Result qfprom_acquire_hw_mutex(void);
TEE_Result qfprom_release_hw_mutex(void);

const struct qfprom_platform_config *qfprom_get_platform_config(void);

static inline TEE_Result read_sense_reg(uint32_t offset, uint32_t *out)
{
	vaddr_t virt_addr = (vaddr_t)phys_to_virt(SECURITY_CONTROL_BASE +
			offset, MEM_AREA_IO_SEC, sizeof(uint32_t));

	if (!virt_addr)
		return TEE_ERROR_BAD_STATE;

	*out = io_read32(virt_addr);

	return TEE_SUCCESS;
}

/*
 * PIL anti-rollback fuse access, implemented per platform in
 * <platform>/qfprom_pil_arb.c, which owns the fuse layout.
 */

TEE_Result qfprom_get_pil_arb_enabled(bool *enabled);

/* Read the rollback version, the number of counter bits set. */
TEE_Result qfprom_get_pil_arb_version(uint32_t *version);

/*
 * Raise the rollback version to @version, saturating at the counter
 * capacity. Call between qfprom_hw_init() and qfprom_hw_deinit().
 */
TEE_Result qfprom_blow_pil_arb_version(uint32_t version);

static inline uint32_t unary_mask(uint32_t n)
{
	if (n >= 32)
		return 0xffffffffu;
	if (!n)
		return 0;
	return GENMASK_32(n - 1, 0);
}

#endif /* __QFPROM_PRIV_H__ */
