/* SPDX-License-Identifier: BSD-2-Clause */
/*-
 * Copyright (c) 2015-2019 Linaro Limited
 * Copyright (c) 2020, Huawei Technologies Co., Ltd
 */

#ifndef __KERNEL_UNWIND
#define __KERNEL_UNWIND

#include <malloc.h>
#include <stddef.h>
#include <types_ext.h>
#include <util.h>

#if defined(CFG_UNWIND) && (TRACE_LEVEL > 0)
void print_kernel_stack(void);
#else
static inline void print_kernel_stack(void)
{
}
#endif

#ifdef CFG_UNWIND
/* Get current call stack as an array allocated on the heap */
vaddr_t *unw_get_kernel_stack(void);

static inline void *unw_grow(void *p, size_t *cur_size, size_t new_size)
{
	size_t rounded_size = 0;
	void *tmp = NULL;

	if (*cur_size >= new_size)
		return p;

	rounded_size = ROUNDUP(new_size, 16 * sizeof(vaddr_t));
	tmp = realloc(p, rounded_size);

	if (tmp)
		*cur_size = rounded_size;
	return tmp;
}
#else
static inline void *unw_get_kernel_stack(void)
{
	return NULL;
}
#endif /* CFG_UNWIND  */

#endif /*__KERNEL_UNWIND*/
