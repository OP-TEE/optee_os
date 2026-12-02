/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __KERNEL_FFA_MEMORY_H
#define __KERNEL_FFA_MEMORY_H

#include <mm/mobj.h>

#define FFA_MEMORY_MAX_PAGES	128U

struct mobj *ffa_memory_from_pages(const paddr_t *pages, size_t count);

/* Retain the backing pages and @mobj until reclaim succeeds. */
TEE_Result ffa_memory_share(struct mobj *mobj, uint16_t receiver, uint64_t tag,
			    bool writable, uint64_t *cookie);

#endif /* __KERNEL_FFA_MEMORY_H */
