# Setup compiler for the core module
ifeq ($(CFG_RV64_core),y)
arch-bits-core := 64
else
arch-bits-core := 32
endif
CROSS_COMPILE_core := $(CROSS_COMPILE$(arch-bits-core))
COMPILER_core := $(COMPILER)

include mk/$(COMPILER_core).mk

# Defines the cc-option macro using the compiler set for the core module
include mk/cc-option.mk

CFG_MMAP_REGIONS ?= 13
CFG_RESERVED_VASPACE_SIZE ?= (1024 * 1024 * 10)
CFG_NEX_DYN_VASPACE_SIZE ?= (1024 * 1024)
CFG_TEE_DYN_VASPACE_SIZE ?= (1024 * 1024)

ifeq ($(CFG_RV64_core),y)
CFG_KERN_LINKER_FORMAT ?= elf64-littleriscv
CFG_KERN_LINKER_ARCH ?= riscv
else
ifeq ($(CFG_RV32_core),y)
CFG_KERN_LINKER_FORMAT ?= elf32-littleriscv
CFG_KERN_LINKER_ARCH ?= riscv
else
$(error Error: CFG_RV64_core or CFG_RV32_core should be defined)
endif
endif

CFG_CORE_RWDATA_NOEXEC ?= y
CFG_CORE_RODATA_NOEXEC ?= n
ifeq ($(CFG_CORE_RODATA_NOEXEC),y)
$(call force,CFG_CORE_RWDATA_NOEXEC,y)
endif

CFG_MAX_CACHE_LINE_SHIFT ?= 6

# CFG_WITH_LPAE is ARM-related flag, however, it is used by core code.
# In order to maintain the code logic, we set it when CFG_CORE_LARGE_PHYS_ADDR is set.
# Platform configuration should accordingly set CFG_CORE_LARGE_PHYS_ADDR or not.
ifeq ($(CFG_CORE_LARGE_PHYS_ADDR),y)
$(call force,CFG_WITH_LPAE,y)
endif

# Paged virtual-memory schemes (SvXX)
# For RV32, the acceptable value is 32.
# For RV64, the acceptable values are 39, 48, 57.
CFG_RISCV_MMU_MODE ?= 39
ifeq ($(CFG_RV64_core),y)
$(call cfg-check-value,RISCV_MMU_MODE,39 48 57)
else
ifeq ($(CFG_RV32_core),y)
$(call cfg-check-value,RISCV_MMU_MODE,32)
endif
endif

CFG_RISCV_SBI	 ?= n
CFG_RISCV_M_MODE ?= y
ifeq ($(CFG_RISCV_M_MODE),y)
ifeq ($(CFG_RISCV_S_MODE),y)
$(error CFG_RISCV_M_MODE and CFG_RISCV_S_MODE cannot be both 'y')
else
$(call force,CFG_RISCV_S_MODE,n)
$(call force,CFG_RISCV_SBI,n)
endif
endif
ifeq ($(CFG_RISCV_S_MODE),y)
$(call force,CFG_RISCV_M_MODE,n)
endif
ifneq (y,$(call cfg-one-enabled,CFG_RISCV_M_MODE M CFG_RISCV_S_MODE))
$(error Either CFG_RISCV_M_MODE or CFG_RISCV_S_MODE must be 'y')
endif

ifeq ($(CFG_RISCV_SBI_CONSOLE),y)
$(call force,CFG_RISCV_SBI,y)
endif

ifeq ($(CFG_RISCV_SBI_MPXY),y)
$(call force,CFG_RISCV_SBI,y)
endif

ifeq ($(CFG_RISCV_SBI_MPXY_RPMI),y)
$(call force,CFG_RISCV_SBI_MPXY,y)
endif

# 'y' to let M-mode secure monitor handle the communication between OP-TEE OS
# and untrusted domain.
CFG_RISCV_WITH_M_MODE_SM ?= n
ifeq ($(CFG_RISCV_WITH_M_MODE_SM),y)
$(call force,CFG_RISCV_SBI,y)
endif

# Disable unsupported and other arch-specific flags
$(call force,CFG_CORE_FFA,n)
$(call force,CFG_SECURE_PARTITION,n)
$(call force,CFG_PAGED_USER_TA,n)
$(call force,CFG_WITH_PAGER,n)
$(call force,CFG_GIC,n)
$(call force,CFG_ARM_GICV3,n)
$(call force,CFG_WITH_STMM_SP,n)
$(call force,CFG_TA_BTI,n)

# Enable generic timer
$(call force,CFG_CORE_HAS_GENERIC_TIMER,y)

core-platform-cppflags	+= -I$(arch-dir)/include
core-platform-subdirs += \
	$(addprefix $(arch-dir)/, kernel crypto mm tee) $(platform-dir)

# Default values for "-mcmodel" compiler flag
riscv-platform-mcmodel ?= medany

ifeq ($(CFG_RV64_core),y)
ISA_BASE = rv64ima
ABI_BASE = lp64
else
ISA_BASE = rv32ima
ABI_BASE = ilp32
endif
ifeq ($(CFG_RISCV_FPU),y)
ISA_D = fd
ABI_D = d
endif
ifeq ($(CFG_RISCV_ISA_C),y)
ISA_C = c
endif
ifeq ($(CFG_RISCV_ISA_ZBB),y)
ISA_ZBB = _zbb
endif
# Zicbom cache-block management operations, used for the data cache range
# maintenance in cache_helpers_rv.S. The M-mode firmware must allow them
# from S-mode (menvcfg.CBCFE and menvcfg.CBIE), which OpenSBI does when
# the hart advertises the extension.
CFG_RISCV_ISA_ZICBOM ?= n
ifeq ($(CFG_RISCV_ISA_ZICBOM),y)
ISA_ZICBOM = _zicbom
# Cache block size in bytes ("riscv,cbom-block-size" in the device tree)
CFG_RISCV_CBOM_BLOCK_SIZE ?= 64
endif

# Svpbmt page-based memory types, used to map device memory as
# non-cacheable and strongly ordered regardless of the platform PMAs. The
# M-mode firmware must set menvcfg.PBMTE for the field to take effect.
# RV64 only: Sv32 PTEs have no PBMT field.
CFG_RISCV_ISA_SVPBMT ?= n
$(eval $(call cfg-depends-all,CFG_RISCV_ISA_SVPBMT,CFG_RV64_core))

# Svinval: range TLB invalidation with SINVAL.VMA, see tlb_helpers_rv.S.
# Enabled there with ".option arch", not via -march: GCC 13 rejects an
# S-class extension after the Z-class ones in the ISA string.
CFG_RISCV_ISA_SVINVAL ?= n

# Zicfilp forward-edge CFI for the S-mode core. Runtime enforcement via
# menvcfg.LPE is deliberately not enabled by this option; it is controlled by
# M-mode firmware and is handled separately.
CFG_CORE_ZICFILP ?= n
$(eval $(call cfg-depends-all,CFG_CORE_ZICFILP,CFG_RISCV_S_MODE))

# Zicfilp forward-edge CFI for TAs and ldelf: senvcfg.LPE is set per user
# context when all its executable mappings are TEE_MATTR_GUARDED.
CFG_TA_ZICFILP ?= n
$(eval $(call cfg-depends-all,CFG_TA_ZICFILP,CFG_WITH_USER_TA CFG_RISCV_S_MODE))

# Zicfiss backward-edge CFI for user mode: return addresses are pushed
# on a shadow stack by SSPUSH and checked by SSPOPCHK. Each user stack
# (TA and ldelf) gets a shadow stack mapped as TEE_MATTR_SHADOW_STACK
# and the ssp CSR follows the user context. The M-mode firmware must
# set menvcfg.SSE, requested through the SBI FWFT extension (SBI v3.0).
CFG_TA_ZICFISS ?= n
$(eval $(call cfg-depends-all,CFG_TA_ZICFISS,CFG_WITH_USER_TA CFG_RISCV_S_MODE CFG_RISCV_SBI))

# The CFI extensions are added to the common ISA string. LLVM 22 still
# treats Zicfilp as experimental and uses the versioned ISA spelling.
ifneq ($(filter y,$(CFG_CORE_ZICFILP) $(CFG_TA_ZICFILP)),)
ifeq ($(COMPILER_core),clang)
ISA_ZICFILP = _zicfilp1p0
cfi-zicfilp-cflags = -menable-experimental-extensions \
			     -mcf-branch-label-scheme=unlabeled
cfi-zicfilp-aflags = -menable-experimental-extensions
else
ISA_ZICFILP = _zicfilp
endif
endif

ifeq ($(CFG_CORE_ZICFILP),y)
cfi-core-protection += branch
endif
ifeq ($(CFG_TA_ZICFILP),y)
cfi-ta-protection += branch
endif
ifeq ($(CFG_TA_ZICFISS),y)
ISA_ZICFISS = _zicfiss
cfi-ta-protection += return
endif

riscv-isa = $(ISA_BASE)$(ISA_D)$(ISA_C)$(ISA_ZBB)_zicsr_zifencei$(ISA_ZICBOM)$(ISA_ZICFILP)$(ISA_ZICFISS)
riscv-abi = $(ABI_BASE)$(ABI_D)

# -fcf-protection=branch emits an LPAD at every indirect branch target,
# =return wraps prologues and epilogues in SSPUSH/SSPOPCHK, =full does
# both. GCC 15 is the first release with the option for RISC-V; refuse to
# silently build unprotected code with an older compiler.
ifneq ($(cfi-core-protection),)
cfi-core-cflags := -fcf-protection=$(cfi-core-protection) \
			   $(cfi-zicfilp-cflags)
endif

ifneq ($(cfi-ta-protection),)
ifeq ($(cfi-ta-protection),branch return)
cfi-ta-cflags := -fcf-protection=full $(cfi-zicfilp-cflags)
else
cfi-ta-cflags := -fcf-protection=$(cfi-ta-protection) $(cfi-zicfilp-cflags)
endif
endif

ifneq ($(strip $(cfi-core-cflags) $(cfi-ta-cflags)),)
# Probed with the ISA string: the option is rejected without the
# matching extension in -march, so cc-option alone would not do. Do not use
# -Werror here: unrelated driver warnings must not be treated as a missing
# CFI compiler capability.
cfi-cc-check := $(shell $(CCcore) -march=$(riscv-isa) \
			-mabi=$(riscv-abi) $(sort $(cfi-core-cflags) $(cfi-ta-cflags)) \
			-c -x c /dev/null \
			-o /dev/null 2>/dev/null || echo unsupported)
ifeq ($(cfi-cc-check),unsupported)
$(error RISC-V CFI flags with -march=$(riscv-isa) not supported by $(CCcore))
endif
endif

ifneq ($(cfi-core-cflags),)
# ldelf inherits core-platform-{c,a}flags. Add these directly to the core
# submodule so CFG_CORE_ZICFILP does not instrument ldelf when TA protection
# has not been requested.
cflagscore += $(cfi-core-cflags)
aflagscore += $(cfi-zicfilp-aflags)
endif

ifneq ($(cfi-ta-cflags),)
# LLVM 22 does not emit FEATURE_1_AND notes for C/C++ objects. Force-include
# the TA development-kit header which supplies one, so linker AND merging
# retains the property only when every linked input is protected.
cfi-ta-cflags += -include riscv_cfi.h

# ldelf runs in user mode next to the TAs and is built with the same
# protection, see ldelf/ldelf.mk
ldelf-platform-cflags += $(cfi-ta-cflags)
endif

# LLVM 22 also needs its experimental-extension switch when assembling the
# LPADs in ldelf and in the TA libraries. Keep this TA-specific: core-only
# Zicfilp must not change the ldelf or TA assembly command lines.
ifeq ($(CFG_TA_ZICFILP),y)
cfi-ta-aflags := $(cfi-zicfilp-aflags)
cfi-ta-cppflags := -DCFG_TA_ZICFILP
ldelf-platform-aflags += $(cfi-ta-aflags)
endif

CFG_WITH_VFP ?= $(CFG_RISCV_FPU)
$(eval $(call cfg-depends-all,CFG_WITH_VFP,CFG_RISCV_FPU))

# The AES implementation includes XTS and requires 128 <= VLEN < 2048 bits.
ifeq ($(call cfg-one-enabled,CFG_CORE_CRYPTO_AES_ACCEL \
	CFG_CORE_CRYPTO_SHA256_ACCEL CFG_CORE_CRYPTO_SHA512_ACCEL),y)
ifneq ($(CFG_RV64_core),y)
$(error RISC-V vector crypto acceleration requires an RV64 core)
endif
$(call force,CFG_WITH_VFP,y,required by RISC-V vector crypto acceleration)
$(call force,CFG_RISCV_ISA_V,y,required by RISC-V vector crypto acceleration)
endif

# Vector (V) context switching, built on CFG_WITH_VFP. The core is not built
# for V: assembly routines enable their extensions through '.option arch'.
CFG_RISCV_ISA_V ?= n
$(eval $(call cfg-depends-all,CFG_RISCV_ISA_V,CFG_WITH_VFP))

rv64-platform-cflags += -mcmodel=$(riscv-platform-mcmodel)
rv64-platform-cflags += -march=$(riscv-isa) -mabi=$(riscv-abi)
rv64-platform-cflags += -Wno-missing-include-dirs
rv32-platform-cflags += -mcmodel=$(riscv-platform-mcmodel)
rv32-platform-cflags += -march=$(riscv-isa) -mabi=$(riscv-abi)

rv64-platform-cppflags += -DRV64=1 -D__LP64__=1
rv32-platform-cppflags += -DRV32=1 -D__ILP32__=1

platform-cflags-generic ?= -ffunction-sections -fdata-sections -pipe
platform-aflags-generic ?= -pipe -march=$(riscv-isa) -mabi=$(riscv-abi)

rv64-platform-cflags-generic := -mstrict-align $(call cc-option,)

platform-cflags-optimization ?= -O$(CFG_CC_OPT_LEVEL)

ifeq ($(CFG_DEBUG_INFO),y)
platform-cflags-debug-info ?= -g3
platform-aflags-debug-info ?= -g
endif

core-platform-cflags += $(platform-cflags-optimization)
core-platform-cflags += $(platform-cflags-generic)
core-platform-cflags += $(platform-cflags-debug-info)

core-platform-aflags += $(platform-aflags-generic)
core-platform-aflags += $(platform-aflags-debug-info)

ifeq ($(CFG_CORE_ASLR),y)
core-platform-cflags += -fpie
endif

ifeq ($(CFG_UNWIND),y)
core-platform-cppflags += -fno-omit-frame-pointer
core-platform-cflags += -fno-omit-frame-pointer
endif

ifeq ($(CFG_RV64_core),y)
core-platform-cppflags += $(rv64-platform-cppflags)
core-platform-cflags += $(rv64-platform-cflags)
core-platform-cflags += $(rv64-platform-cflags-generic)
core-platform-cflags += $(rv64-platform-cflags-no-hard-float)
core-platform-aflags += $(rv64-platform-aflags)
else
core-platform-cppflags += $(rv32-platform-cppflags)
core-platform-cflags += $(rv32-platform-cflags)
core-platform-cflags += $(rv32-platform-cflags-no-hard-float)
ifeq ($(CFG_UNWIND),y)
core-platform-cflags += -funwind-tables
endif
core-platform-aflags += $(core_rv32-platform-aflags)
core-platform-aflags += $(rv32-platform-aflags)
endif

# Provide default supported-ta-targets if not set by the platform config
ifeq (,$(supported-ta-targets))
supported-ta-targets = ta_rv32
ifeq ($(CFG_RV64_core),y)
supported-ta-targets += ta_rv64
endif
endif

ta-targets := $(if $(CFG_USER_TA_TARGETS),$(filter $(supported-ta-targets),$(CFG_USER_TA_TARGETS)),$(supported-ta-targets))
unsup-targets := $(filter-out $(ta-targets),$(CFG_USER_TA_TARGETS))
ifneq (,$(unsup-targets))
$(error CFG_USER_TA_TARGETS contains unsupported value(s): $(unsup-targets). Valid values: $(supported-ta-targets))
endif

ifneq ($(filter ta_rv32,$(ta-targets)),)
# Variables for ta-target/sm "ta_rv32"
CFG_RV32_ta_rv32 := y
arch-bits-ta_rv32 := 32
ta_rv32-platform-cppflags += $(rv32-platform-cppflags)
ta_rv32-platform-cppflags += $(cfi-ta-cppflags)
ta_rv32-platform-cflags += $(rv32-platform-cflags)
ta_rv32-platform-cflags += $(platform-cflags-optimization)
ta_rv32-platform-cflags += $(platform-cflags-debug-info)
ta_rv32-platform-cflags += -fpic
ta_rv32-platform-cflags += $(cfi-ta-cflags)

ifeq ($(CFG_UNWIND),y)
ta_rv32-platform-cflags += -fno-omit-frame-pointer
ta_rv32-platform-cflags += -funwind-tables
endif
ta_rv32-platform-aflags += $(platform-aflags-generic)
ta_rv32-platform-aflags += $(platform-aflags-debug-info)
ta_rv32-platform-aflags += $(rv32-platform-aflags)
ta_rv32-platform-aflags += $(cfi-ta-aflags)

ta_rv32-platform-cxxflags += -fpic
ta_rv32-platform-cxxflags += $(cfi-ta-cflags)
ta_rv32-platform-cxxflags += $(rv32-platform-cxxflags)
ta_rv32-platform-cxxflags += $(platform-cflags-optimization)
ta_rv32-platform-cxxflags += $(platform-cflags-debug-info)

ta-mk-file-export-vars-ta_rv32 += CFG_RV32_ta_rv32
ta-mk-file-export-vars-ta_rv32 += ta_rv32-platform-cppflags
ta-mk-file-export-vars-ta_rv32 += ta_rv32-platform-cflags
ta-mk-file-export-vars-ta_rv32 += ta_rv32-platform-aflags
ta-mk-file-export-vars-ta_rv32 += ta_rv32-platform-cxxflags

ta-mk-file-export-add-ta_rv32 += CROSS_COMPILE ?= riscv32-unknown-linux-gnu-_nl_
ta-mk-file-export-add-ta_rv32 += CROSS_COMPILE32 ?= $$(CROSS_COMPILE)_nl_
ta-mk-file-export-add-ta_rv32 += CROSS_COMPILE_ta_rv32 ?= $$(CROSS_COMPILE32)_nl_
ta-mk-file-export-add-ta_rv32 += COMPILER ?= gcc_nl_
ta-mk-file-export-add-ta_rv32 += COMPILER_ta_rv32 ?= $$(COMPILER)_nl_
ta-mk-file-export-add-ta_rv32 += PYTHON3 ?= python3_nl_
endif

ifneq ($(filter ta_rv64,$(ta-targets)),)
# Variables for ta-target/sm "ta_rv64"
CFG_RV64_ta_rv64 := y
arch-bits-ta_rv64 := 64
ta_rv64-platform-cppflags += $(rv64-platform-cppflags)
ta_rv64-platform-cppflags += $(cfi-ta-cppflags)
ta_rv64-platform-cflags += $(rv64-platform-cflags)
ta_rv64-platform-cflags += $(platform-cflags-optimization)
ta_rv64-platform-cflags += $(platform-cflags-debug-info)
ta_rv64-platform-cflags += -fpic
ta_rv64-platform-cflags += $(cfi-ta-cflags)
ta_rv64-platform-cflags += $(rv64-platform-cflags-generic)
ifeq ($(CFG_UNWIND),y)
ta_rv64-platform-cflags += -fno-omit-frame-pointer
endif
ifeq ($(rv64-platform-hard-float-enabled),y)
ta_rv64-platform-cflags += $(rv64-platform-cflags-hard-float)
else
ta_rv64-platform-cflags += $(rv64-platform-cflags-no-hard-float)
endif
ta_rv64-platform-aflags += $(platform-aflags-generic)
ta_rv64-platform-aflags += $(platform-aflags-debug-info)
ta_rv64-platform-aflags += $(rv64-platform-aflags)
ta_rv64-platform-aflags += $(cfi-ta-aflags)

ta_rv64-platform-cxxflags += -fpic
ta_rv64-platform-cxxflags += $(cfi-ta-cflags)
ta_rv64-platform-cxxflags += $(platform-cflags-optimization)
ta_rv64-platform-cxxflags += $(platform-cflags-debug-info)

ta-mk-file-export-vars-ta_rv64 += CFG_RV64_ta_rv64
ta-mk-file-export-vars-ta_rv64 += ta_rv64-platform-cppflags
ta-mk-file-export-vars-ta_rv64 += ta_rv64-platform-cflags
ta-mk-file-export-vars-ta_rv64 += ta_rv64-platform-aflags
ta-mk-file-export-vars-ta_rv64 += ta_rv64-platform-cxxflags

ta-mk-file-export-add-ta_rv64 += CROSS_COMPILE64 ?= $$(CROSS_COMPILE)_nl_
ta-mk-file-export-add-ta_rv64 += CROSS_COMPILE_ta_rv64 ?= $$(CROSS_COMPILE64)_nl_
ta-mk-file-export-add-ta_rv64 += COMPILER ?= gcc_nl_
ta-mk-file-export-add-ta_rv64 += COMPILER_ta_rv64 ?= $$(COMPILER)_nl_
ta-mk-file-export-add-ta_rv64 += PYTHON3 ?= python3_nl_
endif

# Set cross compiler prefix for each TA target
$(foreach sm, $(ta-targets), $(eval CROSS_COMPILE_$(sm) ?= $(CROSS_COMPILE$(arch-bits-$(sm)))))
