# SpacemiT K1 and K3: OP-TEE runs in S-mode, under the M-mode firmware.
PLATFORM_FLAVOR ?= k1
ifeq ($(filter k1 k3,$(PLATFORM_FLAVOR)),)
$(error Unsupported platform flavor "$(PLATFORM_FLAVOR)")
endif

$(call force,CFG_RV64_core,y)

# X60 (K1) and X100 (K3) cores: RV64GCV; V is left off for now
$(call force,CFG_RISCV_ISA_C,y)
$(call force,CFG_RISCV_FPU,y)
ifeq ($(PLATFORM_FLAVOR),k3)
CFG_RISCV_ISA_SVPBMT ?= y
CFG_RISCV_ISA_SVINVAL ?= y
CFG_RISCV_ISA_ZICBOM ?= y
endif

$(call force,CFG_CORE_LARGE_PHYS_ADDR,y)
$(call force,CFG_CORE_RESERVED_SHM,n)
$(call force,CFG_CORE_DYN_SHM,y)

CFG_DT ?= y
# The external DT is in normal DRAM, written through the caches
CFG_EXT_DT_CACHED ?= y

# No Zkr and no TRNG driver yet: software PRNG
$(call force,CFG_WITH_SOFTWARE_PRNG,y)
$(call force,CFG_HWRNG_PTA,n)
$(call force,CFG_RISCV_ZKR_RNG,n)

$(call force,CFG_CORE_SANITIZE_KADDRESS,n)

CFG_TEE_CORE_NB_CORE ?= 8
CFG_NUM_THREADS ?= 8
CFG_BOOT_SYNC_CPU ?= y

# The interrupt controller S-mode contexts belong to the REE: no native
# interrupts yet
$(call force,CFG_RISCV_PLIC,n)
$(call force,CFG_RISCV_APLIC,n)
$(call force,CFG_RISCV_APLIC_MSI,n)
$(call force,CFG_RISCV_IMSIC,n)

# Console through the SBI debug console (DBCN): the REE owns the UART
CFG_RISCV_SBI_CONSOLE ?= y
CFG_16550_UART ?= n

CFG_RISCV_SBI_MPXY ?= y
CFG_RISCV_SBI_MPXY_RPMI ?= y
# The core heap holds the MPXY shared memory of each hart and one
# notification buffer per RPMI channel, sized by the M-mode firmware
CFG_CORE_HEAP_SIZE ?= 0x40000

$(call force,CFG_RISCV_M_MODE,n)
$(call force,CFG_RISCV_S_MODE,y)
$(call force,CFG_RISCV_TIME_SOURCE_RDTIME,y)
CFG_RISCV_MTIME_RATE ?= 24000000
CFG_RISCV_SBI ?= y
CFG_RISCV_WITH_M_MODE_SM ?= y

supported-ta-targets = ta_rv64

# TEE memory: board defaults
ifeq ($(PLATFORM_FLAVOR),k3)
CFG_TDDRAM_START ?= 0x1c0000000
else
CFG_TDDRAM_START ?= 0x36000000
endif
CFG_TDDRAM_SIZE ?= 0x02000000
CFG_TEE_RAM_VA_SIZE ?= 0x00200000
