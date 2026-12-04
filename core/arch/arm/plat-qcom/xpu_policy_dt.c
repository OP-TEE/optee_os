// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <compiler.h>
#include <drivers/qcom/xpuv4.h>
#include <kernel/dt.h>
#include <kernel/dt_driver.h>
#include <kernel/tee_misc.h>
#include <libfdt.h>
#include <stdlib.h>
#include <tee_api_types.h>
#include <trace.h>
#include <util.h>

/* An entry of qcom,mpu-ranges: address for the unit, physical address, size */
#define MPU_RANGE_CELLS		3

/* The resource groups that the node lets OP-TEE program */
static TEE_Result get_rg_window(const void *fdt, int node, unsigned int *start,
				unsigned int *count)
{
	uint32_t rg[2] = { };
	uint32_t end = 0;

	if (fdt_read_uint32_array(fdt, node, "qcom,resource-groups", rg,
				  ARRAY_SIZE(rg)) || !rg[1] ||
	    ADD_OVERFLOW(rg[0], rg[1], &end))
		return TEE_ERROR_BAD_STATE;

	*start = rg[0];
	*count = rg[1];

	return TEE_SUCCESS;
}

/*
 * The memory that the unit covers, from qcom,mpu-ranges. A property that
 * cannot be read fails the probe, as the memory would be left open.
 */
static TEE_Result get_protected_memory_range(const void *fdt, int node,
					     struct xpu4_guard **dt_guards,
					     size_t *count)
{
	const fdt64_t *range = NULL;
	struct xpu4_guard *g = NULL;
	size_t n = 0;
	size_t i = 0;
	int len = 0;

	range = fdt_getprop(fdt, node, "qcom,mpu-ranges", &len);
	if (!range || len <= 0 ||
	    (size_t)len % (MPU_RANGE_CELLS * sizeof(*range)))
		return TEE_ERROR_BAD_STATE;

	n = (size_t)len / (MPU_RANGE_CELLS * sizeof(*range));
	g = calloc(n, sizeof(*g));
	if (!g)
		return TEE_ERROR_OUT_OF_MEMORY;

	for (i = 0; i < n; i++, range += MPU_RANGE_CELLS) {
		g[i].mpu_start = fdt64_ld(range);
		g[i].start = fdt64_ld(range + 1);
		g[i].size = fdt64_ld(range + 2);
		if (!g[i].size) {
			free(g);
			return TEE_ERROR_BAD_STATE;
		}
	}

	*dt_guards = g;
	*count = n;

	return TEE_SUCCESS;
}

/* Whether the memory of OP-TEE is in the memory that the unit covers */
static bool covers_tzdram(const struct xpu4_instance *inst)
{
	size_t i = 0;

	for (i = 0; i < inst->guard_count; i++)
		if (core_is_buffer_intersect(CFG_TZDRAM_START, CFG_TZDRAM_SIZE,
					     inst->guards[i].start,
					     inst->guards[i].size))
			return true;

	return false;
}

/*
 * Protect each region that the node lists with the read and the write QAD
 * vector of its qcom,xpu-qad. A region that the DT does not describe fully
 * fails the probe, which panics, as it would be left open. One that cannot
 * be programmed is logged and the others are still protected.
 */
static TEE_Result protect_regions(const void *fdt, int node,
				  const struct xpu4_instance *inst,
				  bool *has_tzdram)
{
	const fdt32_t *list = NULL;
	size_t i = 0;
	int len = 0;

	list = fdt_getprop(fdt, node, "memory-region", &len);
	if (!list || len <= 0 || (size_t)len % sizeof(*list))
		return TEE_ERROR_BAD_STATE;

	for (i = 0; i < (size_t)len / sizeof(*list); i++) {
		TEE_Result res = TEE_ERROR_GENERIC;
		const char *name __maybe_unused = NULL;
		uint32_t qad[2] = { };
		paddr_t base = 0;
		size_t size = 0;
		int region = 0;

		region = fdt_node_offset_by_phandle(fdt,
						    fdt32_to_cpu(list[i]));
		if (region < 0 || fdt_reg_info(fdt, region, &base, &size) ||
		    fdt_read_uint32_array(fdt, region, "qcom,xpu-qad", qad,
					  ARRAY_SIZE(qad)))
			return TEE_ERROR_BAD_STATE;

		if (base == CFG_TZDRAM_START && size == CFG_TZDRAM_SIZE)
			*has_tzdram = true;

		name = fdt_get_name(fdt, region, NULL);
		res = xpu4_protect_region(inst, base, size, qad[0], qad[1]);
		if (res)
			EMSG("XPU: %s protection failed: %#" PRIx32, name,
			     res);
		else
			DMSG("XPU: %s %#" PRIxPA "+%#zx protected", name,
			     base, size);
	}

	return TEE_SUCCESS;
}

static TEE_Result xpu_probe(const void *fdt, int node,
			    const void *compat_data __unused)
{
	struct xpu4_guard *dt_guards = NULL;
	struct xpu4_instance inst = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	const char *name __maybe_unused = NULL;
	bool has_tzdram = false;
	vaddr_t va = 0;

	/*
	 * The registers are secure only. xpu4_protect_region() reaches them
	 * through this mapping.
	 */
	if (dt_map_dev(fdt, node, &va, &inst.map_size, DT_MAP_SECURE) < 0 ||
	    fdt_reg_info(fdt, node, &inst.base, &inst.map_size))
		return TEE_ERROR_GENERIC;

	name = fdt_get_name(fdt, node, NULL);
	res = get_rg_window(fdt, node, &inst.rg_start, &inst.rg_count);
	if (res) {
		EMSG("XPU: no usable resource groups for %s", name);
		return res;
	}

	res = get_protected_memory_range(fdt, node, &dt_guards,
					 &inst.guard_count);
	if (res) {
		EMSG("XPU: no usable qcom,mpu-ranges for %s: %#" PRIx32, name,
		     res);
		return res;
	}
	inst.guards = dt_guards;

	res = protect_regions(fdt, node, &inst, &has_tzdram);
	/* OP-TEE cannot move with the DT, another range would leave it open */
	if (!res && covers_tzdram(&inst) && !has_tzdram) {
		EMSG("XPU: %s does not protect the memory of OP-TEE", name);
		res = TEE_ERROR_BAD_STATE;
	}

	free(dt_guards);

	return res;
}

static const struct dt_device_match xpu_match_table[] = {
	{ .compatible = "qcom,xpu4-mpu" },
	{ }
};

DEFINE_DT_DRIVER(xpu_dt_driver) = {
	.name = "qcom-xpu4-mpu",
	.type = DT_DRIVER_NOTYPE,
	.match_table = xpu_match_table,
	.probe = xpu_probe,
};
