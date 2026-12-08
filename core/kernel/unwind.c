// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2017-2018, Linaro Limited
 */

#include <kernel/linker.h>
#include <kernel/thread.h>
#include <kernel/unwind.h>
#include <kernel/unwind_arch.h>
#include <trace.h>

vaddr_t *unw_get_kernel_stack(void)
{
	size_t n = 0;
	size_t size = 0;
	vaddr_t *tmp = NULL;
	vaddr_t *addr = NULL;
	struct unw_kernel_state state = { };
	vaddr_t stack = thread_stack_start();
	size_t stack_size = thread_stack_size();

	unw_kernel_state_init(&state, (vaddr_t)unw_get_kernel_stack);

	while (unw_kernel_state_unwind(&state, stack, stack_size)) {
		tmp = unw_grow(addr, &size, (n + 1) * sizeof(vaddr_t));
		if (!tmp)
			goto err;
		addr = tmp;
		addr[n] = unw_kernel_state_pc(&state);
		n++;
	}

	if (addr) {
		tmp = unw_grow(addr, &size, (n + 1) * sizeof(vaddr_t));
		if (!tmp)
			goto err;
		addr = tmp;
		addr[n] = 0;
	}

	return addr;
err:
	EMSG("Out of memory");
	free(addr);
	return NULL;
}

#if (TRACE_LEVEL > 0)
void print_kernel_stack(void)
{
	struct unw_kernel_state state = { };
	vaddr_t stack_start = 0;
	vaddr_t stack_end = 0;

	unw_kernel_state_init(&state, (vaddr_t)print_kernel_stack);

	trace_printf_helper_raw(TRACE_ERROR, true,
				"TEE load address @ %#"PRIxVA, VCORE_START_VA);
	get_stack_hard_limits(&stack_start, &stack_end);
	unw_kernel_state_print(&state, stack_start, stack_end - stack_start);
}
#endif
