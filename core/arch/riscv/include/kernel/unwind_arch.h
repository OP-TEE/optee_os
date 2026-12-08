/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2023 Andes Technology Corporation
 * Copyright (c) 2015 Linaro Limited
 */

#ifndef __KERNEL_UNWIND_ARCH_H
#define __KERNEL_UNWIND_ARCH_H

#include <compiler.h>
#include <riscv.h>
#include <stdbool.h>
#include <stddef.h>
#include <types_ext.h>
#include <unw/unwind.h>

/*
 * The architecture specific part of unw_get_kernel_stack() and
 * print_kernel_stack() in core/kernel/unwind.c.
 *
 * unw_kernel_state_init() reads the registers of its caller, so it must
 * always be inlined. @func is the address of the caller.
 */

struct unw_kernel_state {
	struct unwind_state_riscv state;
};

static __always_inline void unw_kernel_state_init(struct unw_kernel_state *s,
						  vaddr_t func __unused)
{
	s->state.pc = read_pc();
	s->state.fp = read_fp();
}

static inline bool unw_kernel_state_unwind(struct unw_kernel_state *s,
					   vaddr_t stack, size_t stack_size)
{
	return unwind_stack_riscv(&s->state, stack, stack_size);
}

static inline vaddr_t unw_kernel_state_pc(struct unw_kernel_state *s)
{
	return s->state.pc;
}

static inline void unw_kernel_state_print(struct unw_kernel_state *s,
					  vaddr_t stack, size_t stack_size)
{
	print_stack_riscv(&s->state, stack, stack_size);
}

#endif /*__KERNEL_UNWIND_ARCH_H*/
