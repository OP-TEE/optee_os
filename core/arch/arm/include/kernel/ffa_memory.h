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
TEE_Result ffa_memory_reclaim(uint64_t cookie);

/* On success, store an unmapped borrowed object in @mobj. */
TEE_Result ffa_memory_retrieve(uint16_t sender, uint64_t cookie, uint64_t tag,
			       uint32_t pages, bool writable,
			       struct mobj **mobj);
/* Drain users and mappings first. Only success consumes the last reference. */
TEE_Result ffa_memory_relinquish(struct mobj *mobj);

#endif /* __KERNEL_FFA_MEMORY_H */
