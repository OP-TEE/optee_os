PLATFORM_FLAVOR ?= bpi_zero

$(call force,CFG_SECURE_TIME_SOURCE_CNTPCT,y)
$(call force,CFG_8250_UART,y)

ifeq ($(PLATFORM_FLAVOR),bpi_zero)
include core/arch/arm/cpu/cortex-a7.mk
$(call force,CFG_SUN8I_H2_PLUS,y)
$(call force,CFG_ARM32_core,y)
$(call force,CFG_GIC,y)
$(call force,CFG_WITH_LPAE,n)
$(call force,CFG_WITH_PAGER,n)

CFG_CRYPTO_SIZE_OPTIMIZATION ?= n
CFG_NUM_THREADS ?= 4
CFG_TEE_CORE_NB_CORE ?= 4
CFG_BOOT_SECONDARY_REQUEST ?= y
CFG_PSCI_ARM32 ?= y
CFG_NS_ENTRY_ADDR ?= 0x42000000
CFG_DT ?= y
CFG_INIT_CNTVOFF ?= y
CFG_SECONDARY_INIT_CNTFRQ ?= y
CFG_TZDRAM_START ?= 0x5c000000
CFG_TZDRAM_SIZE ?= 0x03e00000
CFG_SHMEM_START ?= 0x5fe00000
CFG_SHMEM_SIZE ?= 0x00200000
endif

ifeq ($(PLATFORM_FLAVOR),sun8i_t113)
include core/arch/arm/cpu/cortex-a7.mk
$(call force,CFG_SUN8I_T113,y)
$(call force,CFG_ARM32_core,y)
$(call force,CFG_GIC,y)
$(call force,CFG_TZC380,y)
$(call force,CFG_WITH_LPAE,n)
$(call force,CFG_WITH_PAGER,n)
$(call force,CFG_PSCI_ARM32,y)
$(call force,CFG_BOOT_SECONDARY_REQUEST,y)
$(call force,CFG_INIT_CNTVOFF,y)
$(call force,CFG_TEE_CORE_NB_CORE,2)

CFG_NUM_THREADS ?= 2
CFG_DT ?= y
# Console: UART0 to UART5
CFG_SUNXI_CONSOLE_UART ?= 0

# The T113-S3 has 128 MiB of DRAM in the package.
CFG_DRAM_BASE ?= 0x40000000
CFG_DRAM_SIZE ?= 0x08000000
# OP-TEE takes the top 8 MiB of DRAM. The low part holds the U-Boot load
# addresses and the kernel decompressor; U-Boot relocates below OP-TEE.
CFG_TZDRAM_SIZE ?= 0x00600000
CFG_SHMEM_SIZE ?= 0x00200000
CFG_SHMEM_START ?= ($(CFG_DRAM_BASE) + $(CFG_DRAM_SIZE) - $(CFG_SHMEM_SIZE))
CFG_TZDRAM_START ?= ($(CFG_SHMEM_START) - $(CFG_TZDRAM_SIZE))

# HUK and die ID from the eFuse
CFG_SUNXI_SID ?= y
# PRNG seed from the secure Crypto Engine TRNG
CFG_SUNXI_CE_TRNG ?= y
# Hash, HMAC and ciphers on the secure Crypto Engine. Off by default: the
# CE clocks and reset are shared, so Linux must not use its CE driver
# (sun8i-ce) at the same time.
CFG_SUNXI_CE_CRYPTO_DRIVER ?= n
endif

# The CE drivers know only the secure CE of the T113
ifneq ($(PLATFORM_FLAVOR),sun8i_t113)
$(call force,CFG_SUNXI_CE_TRNG,n,Only on sun8i_t113)
$(call force,CFG_SUNXI_CE_CRYPTO_DRIVER,n,Only on sun8i_t113)
endif

ifeq ($(PLATFORM_FLAVOR),sun50i_a64)
include core/arch/arm/cpu/cortex-armv8-0.mk
$(call force,CFG_ARM64_core,y)

CFG_TZDRAM_START ?= 0x40000000
CFG_TZDRAM_SIZE  ?= 0x2000000
CFG_SHMEM_START  ?= 0x44000000
CFG_SHMEM_SIZE   ?= 0x00400000
CFG_TEE_CORE_NB_CORE ?= 4
CFG_TZC380 ?= y
endif

ifeq ($(PLATFORM_FLAVOR),sun50i_a133)
include core/arch/arm/cpu/cortex-armv8-0.mk
$(call force,CFG_ARM64_core,y)
$(call force,CFG_WITH_ARM_TRUSTED_FW,y)

CFG_DRAM_BASE    ?= 0x40000000
CFG_DRAM_SIZE	 ?= 0x80000000
CFG_BL31_SIZE	 ?= 0x80000
CFG_TZDRAM_START ?= ($(CFG_DRAM_BASE) + $(CFG_BL31_SIZE))
CFG_TZDRAM_SIZE  ?= 0x2000000
CFG_SHMEM_START  ?= ($(CFG_TZDRAM_START) + $(CFG_TZDRAM_SIZE))
CFG_SHMEM_SIZE   ?= 0x00400000
CFG_TEE_CORE_NB_CORE ?= 4
CFG_TZC380 ?= y

CFG_SUNXI_SID ?= y
endif

ifeq ($(platform-flavor-armv8),1)
$(call force,CFG_WITH_ARM_TRUSTED_FW,y)
endif

CFG_WITH_STATS ?= y
