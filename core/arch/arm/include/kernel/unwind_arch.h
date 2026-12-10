/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2015-2018, Linaro Limited
 */

#ifndef __KERNEL_UNWIND_ARCH_H
#define __KERNEL_UNWIND_ARCH_H

#include <arm.h>
#include <compiler.h>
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

#ifdef ARM32
struct unw_kernel_state {
	struct unwind_state_arm32 state;
};

static __always_inline void unw_kernel_state_init(struct unw_kernel_state *s,
						  vaddr_t func)
{
	/* r7: Thumb-style frame pointer */
	s->state.registers[7] = read_r7();
	/* r11: ARM-style frame pointer */
	s->state.registers[11] = read_fp();
	s->state.registers[13] = read_sp();
	s->state.registers[14] = read_lr();

	/*
	 * Add 4 to make sure that we have an address well inside @func.
	 * This is needed because the unwinder subtracts 2 from PC when
	 * calling find_index(). See a comment there for more details.
	 */
	s->state.registers[15] = func + 4;
}

static inline bool unw_kernel_state_unwind(struct unw_kernel_state *s,
					   vaddr_t stack, size_t stack_size)
{
	return unwind_stack_arm32(&s->state, stack, stack_size);
}

static inline vaddr_t unw_kernel_state_pc(struct unw_kernel_state *s)
{
	return s->state.registers[15];
}

static inline void unw_kernel_state_print(struct unw_kernel_state *s,
					  vaddr_t stack, size_t stack_size)
{
	print_stack_arm32(&s->state, stack, stack_size);
}
#endif /*ARM32*/

#ifdef ARM64
struct unw_kernel_state {
	struct unwind_state_arm64 state;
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
	return unwind_stack_arm64(&s->state, stack, stack_size);
}

static inline vaddr_t unw_kernel_state_pc(struct unw_kernel_state *s)
{
	return s->state.pc;
}

static inline void unw_kernel_state_print(struct unw_kernel_state *s,
					  vaddr_t stack, size_t stack_size)
{
	print_stack_arm64(&s->state, stack, stack_size);
}
#endif /*ARM64*/

#endif /*__KERNEL_UNWIND_ARCH_H*/
