// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <compiler.h>
#include <drivers/qcom/xpuv4.h>
#include <initcall.h>
#include <kernel/dt.h>
#include <kernel/dt_driver.h>
#include <kernel/panic.h>
#include <kernel/tee_misc.h>
#include <libfdt.h>
#include <stdlib.h>
#include <tee_api_types.h>
#include <trace.h>
#include <util.h>

/*
 * An entry of qcom,mpu-ranges is three 64-bit values: address for the unit,
 * physical address, size
 */
#define MPU_RANGE_VALUES	3

/* Whether a unit has protected exactly the memory of OP-TEE */
static bool tzdram_protected;

/*
 * The resource groups that the node lets OP-TEE program. The driver checks
 * them against the number that the unit implements.
 */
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
	struct xpu4_guard *guards = NULL;
	const fdt64_t *range = NULL;
	size_t n = 0;
	size_t i = 0;
	int len = 0;

	range = fdt_getprop(fdt, node, "qcom,mpu-ranges", &len);
	if (!range || len <= 0 ||
	    (size_t)len % (MPU_RANGE_VALUES * sizeof(*range)))
		return TEE_ERROR_BAD_STATE;

	n = (size_t)len / (MPU_RANGE_VALUES * sizeof(*range));
	guards = calloc(n, sizeof(*guards));
	if (!guards)
		return TEE_ERROR_OUT_OF_MEMORY;

	for (i = 0; i < n; i++, range += MPU_RANGE_VALUES) {
		guards[i].mpu_start = fdt64_ld(range);
		guards[i].start = fdt64_ld(range + 1);
		guards[i].size = fdt64_ld(range + 2);
		if (!guards[i].size) {
			free(guards);
			return TEE_ERROR_BAD_STATE;
		}
	}

	*dt_guards = guards;
	*count = n;

	return TEE_SUCCESS;
}

/*
 * Protect each region that the node lists with the read and the write QAD
 * vector of its qcom,xpu-qad. A region that the DT does not describe fully
 * fails the probe, which panics, as it would be left open. One that cannot
 * be programmed is logged and the others are still protected.
 */
static TEE_Result protect_regions(const void *fdt, int node,
				  const struct xpu4_instance *inst)
{
	const fdt32_t *list = NULL;
	size_t i = 0;
	int len = 0;

	list = fdt_getprop(fdt, node, "memory-region", &len);
	if (!list || len <= 0 || (size_t)len % sizeof(*list))
		return TEE_ERROR_BAD_STATE;

	for (i = 0; i < (size_t)len / sizeof(*list); i++) {
		const char *name __maybe_unused = NULL;
		TEE_Result res = TEE_ERROR_GENERIC;
		bool is_tzdram = false;
		uint32_t qad[2] = { };
		paddr_t base = 0;
		size_t size = 0;
		int region = 0;

		region = fdt_node_offset_by_phandle(fdt,
						    fdt32_to_cpu(list[i]));
		if (region < 0)
			return TEE_ERROR_BAD_STATE;

		name = fdt_get_name(fdt, region, NULL);

		/*
		 * A disabled region is left alone, so that the board can give
		 * its memory to another user.
		 */
		if (fdt_get_status(fdt, region) == DT_STATUS_DISABLED) {
			DMSG("XPU: %s disabled, left alone", name);
			continue;
		}

		if (fdt_reg_info(fdt, region, &base, &size) ||
		    fdt_read_uint32_array(fdt, region, "qcom,xpu-qad", qad,
					  ARRAY_SIZE(qad)))
			return TEE_ERROR_BAD_STATE;

		/*
		 * Only the secure APPS may access the memory of OP-TEE, as by
		 * the policy of the targets without a DT, and no other region
		 * may overlap it. Anything else fails the probe rather than
		 * be programmed.
		 */
		is_tzdram = base == CFG_TZDRAM_START && size == CFG_TZDRAM_SIZE;
		if (is_tzdram &&
		    (qad[0] != QAD_APPS_SEC || qad[1] != QAD_APPS_SEC)) {
			EMSG("XPU: %s: the memory of OP-TEE needs QAD_APPS_SEC",
			     name);
			return TEE_ERROR_BAD_STATE;
		}
		if (!is_tzdram &&
		    core_is_buffer_intersect(base, size, CFG_TZDRAM_START,
					     CFG_TZDRAM_SIZE)) {
			EMSG("XPU: %s overlaps the memory of OP-TEE", name);
			return TEE_ERROR_BAD_STATE;
		}

		res = xpu4_protect_region(inst, base, size, qad[0], qad[1]);
		if (res) {
			EMSG("XPU: %s protection failed: %#" PRIx32, name,
			     res);
			continue;
		}

		if (is_tzdram)
			tzdram_protected = true;

		DMSG("XPU: %s %#" PRIxPA "+%#zx protected", name, base, size);
	}

	return TEE_SUCCESS;
}

static TEE_Result xpu_probe(const void *fdt, int node,
			    const void *compat_data __unused)
{
	const char *name __maybe_unused = NULL;
	struct xpu4_guard *dt_guards = NULL;
	TEE_Result res = TEE_ERROR_GENERIC;
	struct xpu4_instance inst = { };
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

	res = protect_regions(fdt, node, &inst);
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

/*
 * The memory of OP-TEE is fixed at build time. Panic unless a unit has
 * protected exactly that range: a unit that the DT misses or disables is
 * never probed, and a region elsewhere would leave it open.
 */
static TEE_Result check_tzdram_protected(void)
{
	if (!tzdram_protected)
		panic("XPU: the memory of OP-TEE is not protected");

	return TEE_SUCCESS;
}
driver_init_late(check_tzdram_protected);
