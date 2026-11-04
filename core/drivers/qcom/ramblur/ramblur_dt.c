// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <initcall.h>
#include <kernel/dt.h>
#include <kernel/dt_driver.h>
#include <kernel/panic.h>
#include <libfdt.h>
#include <trace.h>
#include "ramblur_pimem.h"

/* The init of the controller version that the compatible names */
struct ramblur_pimem_data {
	TEE_Result (*init)(vaddr_t regs, paddr_t vault, size_t size);
};

/* Whether a node has started the controller */
static bool ramblur_pimem_started;

static TEE_Result ramblur_pimem_probe(const void *fdt, int node,
				      const void *compat_data)
{
	const struct ramblur_pimem_data *data = compat_data;
	TEE_Result res = TEE_ERROR_GENERIC;
	paddr_t vault_base = 0;
	size_t vault_size = 0;
	uint32_t phandle = 0;
	vaddr_t regs = 0;
	size_t size = 0;
	int vault = 0;

	/* Only OP-TEE uses the controller */
	if (dt_map_dev(fdt, node, &regs, &size, DT_MAP_SECURE) < 0)
		return TEE_ERROR_GENERIC;

	if (fdt_read_uint32(fdt, node, "memory-region", &phandle))
		return TEE_ERROR_BAD_STATE;

	vault = fdt_node_offset_by_phandle(fdt, phandle);
	if (vault < 0 || fdt_reg_info(fdt, vault, &vault_base, &vault_size))
		return TEE_ERROR_BAD_STATE;

	/* TA RAM is the pIMEM window over the vault */
	if (vault_size != CFG_TA_RAM_VA_SIZE) {
		EMSG("pIMEM vault of %#zx bytes for %#zx bytes of TA RAM",
		     vault_size, (size_t)CFG_TA_RAM_VA_SIZE);
		return TEE_ERROR_BAD_STATE;
	}

	DMSG("Ramblur pIMEM from DT: vault %#" PRIxPA " size %#zx", vault_base,
	     vault_size);

	res = data->init(regs, vault_base, vault_size);
	if (!res)
		ramblur_pimem_started = true;

	return res;
}

/* One match table entry per controller version */
#define RAMBLUR_PIMEM_MATCH(_compatible, _init) {			\
	.compatible = (_compatible),					\
	.compat_data = &(const struct ramblur_pimem_data){		\
		.init = (_init),					\
	},								\
}

static const struct dt_device_match ramblur_pimem_match_table[] = {
#ifdef CFG_QCOM_RAMBLUR_PIMEM_V3
	RAMBLUR_PIMEM_MATCH("qcom,ramblur-pimem-v3", ramblur_pimem_v3_init),
#endif
	{ }
};

DEFINE_DT_DRIVER(ramblur_pimem_dt_driver) = {
	.name = "qcom-ramblur-pimem",
	.type = DT_DRIVER_NOTYPE,
	.match_table = ramblur_pimem_match_table,
	.probe = ramblur_pimem_probe,
};

/*
 * TA RAM is the pIMEM window, and with CFG_QCOM_RAMBLUR_PIMEM_DT only the
 * DT starts the controller. Panic unless a node has started it, as a node
 * that the DT misses or disables is never probed.
 */
static TEE_Result ramblur_pimem_check_started(void)
{
	if (!ramblur_pimem_started)
		panic("Ramblur pIMEM: no enabled node in the DT");

	return TEE_SUCCESS;
}
driver_init_late(ramblur_pimem_check_started);
