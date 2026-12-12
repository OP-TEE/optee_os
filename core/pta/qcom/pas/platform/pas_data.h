/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2025, Linaro Limited
 * Copyright (c) 2026, Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef _PAS_DATA_H_
#define _PAS_DATA_H_

#include <drivers/clk_qcom.h>
#include <mm/core_memprot.h>
#include <stdbool.h>
#include <stdint.h>

struct qcom_pas_data {
	uint32_t pas_id;
	/* 0-terminated list of PAS_IDs this must load after, or NULL. */
	const uint32_t *depends_on;
	struct io_pa_va base;
	size_t size;
	/* Static hardware window used by platform ops, if distinct from base. */
	struct io_pa_va hw_base;
	size_t hw_size;
	/* Static platform instance index used by platform ops, if applicable. */
	uint32_t instance_idx;
	paddr_t fw_base;
	size_t fw_size;
	/* Set once fw_start() succeeds; cleared once fw_shutdown() succeeds. */
	bool loaded;
	bool relocatable;
	enum qcom_clk_group clk_group;
	/* Memtype for the controller window: NSEC, or SEC if XPU-gated. */
	enum teecore_memtypes map_type;
	/* Private data of the subsystem, interpreted by its ops, or NULL. */
	void *subsystem_data;
};

#endif /* _PAS_DATA_H_ */
