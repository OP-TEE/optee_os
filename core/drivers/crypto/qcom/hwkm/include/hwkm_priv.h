/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __HWKM_PRIV_H__
#define __HWKM_PRIV_H__

#include <drivers/hwkm.h>
#include <kernel/mutex.h>
#include <types_ext.h>

struct hwkm_drv_ctx {
	/* HWKM master MMIO base. */
	vaddr_t base;
	/* ICE MMIO base */
	vaddr_t ice_base;
	/* Serialize HWKM transactions */
	struct mutex hwkm_lock;
	bool hwkm_huk_ready;
	uint8_t hwkm_huk[HWKM_MAX_KEY_SIZE];
	bool initialized;
};

struct hwkm_drv_ctx *hwkm_get_context(void);

int hwkm_ice_configure(vaddr_t base);

#endif /* __HWKM_PRIV_H__ */
