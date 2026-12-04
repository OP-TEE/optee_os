/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef XPUV4_H
#define XPUV4_H

#include <drivers/qcom/xpu.h>
#include <dt-bindings/firewall/qcom,xpu4.h>
#include <types_ext.h>
#include <util.h>

/*
 * A memory range that an instance guards. mpu_start is the address the XPU
 * uses for its start, which can differ from the physical one.
 */
struct xpu4_guard {
	paddr_t start;
	size_t size;
	paddr_t mpu_start;
};

/*
 * An XPU4 instance and the memory ranges it guards. Resource groups outside
 * [rg_start, rg_start + rg_count) belong to other owners such as earlier
 * boot stages and are never allocated here. The platform provides these.
 */
struct xpu4_instance {
	paddr_t base;
	size_t map_size;
	const struct xpu4_guard *guards;
	size_t guard_count;
	unsigned int rg_start;
	unsigned int rg_count;
};

/* Register the platform's XPU instances before any region is protected */
void xpu4_register_instances(const struct xpu4_instance *instances,
			     size_t count);

/*
 * Protect a region like xpu_protect_region(), but through the given instance,
 * which needs no registration. The region has to be inside one of its guards.
 */
TEE_Result xpu4_protect_region(const struct xpu4_instance *inst,
			       paddr_t start, size_t size, uint32_t read_perm,
			       uint32_t write_perm);

#endif /* XPUV4_H */
