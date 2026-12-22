srcs-y += spinlock.S
srcs-y += cache_helpers_rv.S
srcs-y += csr_detect.S
srcs-y += idle.c
srcs-$(CFG_RISCV_TIME_SOURCE_RDTIME) += tee_time_rdtime.c
srcs-$(CFG_RISCV_SBI) += sbi.c
srcs-$(CFG_RISCV_SBI_CONSOLE) += sbi_console.c
srcs-$(CFG_RISCV_SBI_MPXY) += sbi_mpxy.c
ifeq ($(CFG_RISCV_SBI_MPXY_RPMI),y)
srcs-y += sbi_mpxy_rpmi.c
srcs-y += sbi_mpxy_mailbox.c
srcs-y += rpmi.c
srcs-y += rpmi_reqfwd.c
srcs-y += rpmi_tee.c
endif
ifeq ($(CFG_RPMI_TEE_ABI),y)
srcs-y += optee_rpmi_core.c
srcs-y += optee_rpmi_msg.c
srcs-y += optee_rpmi_shm.c
srcs-$(CFG_CORE_ASYNC_NOTIF) += optee_rpmi_notif.c
endif
srcs-y += boot.c
srcs-y += hart.c
srcs-y += entry.S
srcs-y += abort.c
srcs-y += thread_rv.S
srcs-y += thread_arch.c
srcs-y += arch_scall_rv.S
srcs-y += arch_scall.c
srcs-$(CFG_UNWIND) += unwind_rv.c
srcs-$(CFG_SEMIHOSTING) += semihosting_rv.S
ifeq ($(CFG_RPMI_TEE_ABI),y)
srcs-y += optee_rpmi_thread.c
else
srcs-y += thread_optee_abi.c
endif
srcs-y += thread_optee_abi_rv.S
srcs-$(CFG_WITH_VFP) += vfp.c
srcs-$(CFG_WITH_VFP) += vfp_rv.S
srcs-$(call cfg-one-enabled,CFG_TA_ZICFILP CFG_TA_ZICFISS) += cfi.c
asm-defines-y += asm-defines.c

ifeq ($(CFG_SYSCALL_FTRACE),y)
# We would not like to profile thread.c file as it provide common APIs
# that are needed for ftrace framework to trace syscalls. So profiling
# this file could create an incorrect cyclic behaviour.
cflags-remove-thread_arch.c-y += -pg
# Tracing abort dump files corrupts the stack trace. So exclude them
# from profiling.
cflags-remove-abort.c-y += -pg
ifeq ($(CFG_UNWIND),y)
cflags-remove-unwind_rv.c-y += -pg
endif
endif
