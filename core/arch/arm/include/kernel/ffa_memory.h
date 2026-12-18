/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __KERNEL_FFA_MEMORY_H
#define __KERNEL_FFA_MEMORY_H

#include <mm/mobj.h>

#define FFA_MEMORY_MAX_PAGES	128U

/* Retain @mobj and its dedicated backing pages until reclaim succeeds. */
TEE_Result ffa_memory_share(struct mobj *mobj, uint16_t receiver, uint64_t tag,
			    bool writable, uint64_t *cookie);
TEE_Result ffa_memory_reclaim(uint64_t cookie);

/* On success, store an unmapped borrowed object in @mobj. */
TEE_Result ffa_memory_retrieve(uint16_t sender, uint64_t cookie, uint64_t tag,
			       uint32_t pages, bool writable,
			       struct mobj **mobj);
TEE_Result ffa_memory_relinquish(struct mobj *mobj);

#endif /* __KERNEL_FFA_MEMORY_H */
