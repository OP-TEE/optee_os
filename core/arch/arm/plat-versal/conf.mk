PLATFORM_FLAVOR ?= generic

# CFG_INSECURE defaults to y in mk/config.mk, but that file is included
# after this one (see core/core.mk). Set the default here as well since
# the HUK key check below depends on it.
CFG_INSECURE ?= y

include core/arch/arm/cpu/cortex-armv8-0.mk

CFG_MMAP_REGIONS ?= 24

$(call force,CFG_SECURE_TIME_SOURCE_CNTPCT,y)
$(call force,CFG_WITH_ARM_TRUSTED_FW,y)
ifeq ($(PLATFORM_FLAVOR),net)
$(call force,CFG_TEE_CORE_NB_CORE,16)
else
$(call force,CFG_TEE_CORE_NB_CORE,2)
endif
$(call force,CFG_ARM_GICV3,y)
$(call force,CFG_PL011,y)
$(call force,CFG_GIC,y)

# Disable core ASLR for two reasons:
# 1. There is no source for ALSR seed, as TF-a does not provide a
#    DTB to OP-TEE. Hardware RNG is also not currently supported.
# 2. Xilinx's bootgen can't find the OP-TEE entry point from the TEE.elf file
#    used to generate boot.bin. Enabling ASLR requires an update to TF-A.
$(call force,CFG_CORE_ASLR,n)

CFG_CRYPTO_WITH_CE ?= y
CFG_CORE_DYN_SHM   ?= y
CFG_WITH_STATS     ?= y
CFG_ARM64_core     ?= y

ifeq ($(PLATFORM_FLAVOR),net)
CFG_TZDRAM_START   ?= 0x22200000
CFG_TZDRAM_SIZE    ?= 0x02700000
CFG_SHMEM_START    ?= 0x24900000
CFG_SHMEM_SIZE     ?= 0x01800000
else
CFG_TZDRAM_START   ?= 0x60000000
CFG_TZDRAM_SIZE    ?= 0x10000000
CFG_SHMEM_START    ?= 0x70000000
CFG_SHMEM_SIZE     ?= 0x08000000
endif

ifeq ($(CFG_ARM64_core),y)
$(call force,CFG_CORE_ARM64_PA_BITS,43)
else
$(call force,CFG_ARM32_core,y)
endif

# GPIO
CFG_VERSAL_GPIO ?= y

# Debug information
CFG_VERSAL_TRACE_PMC ?= n
CFG_VERSAL_TRACE_PLM ?= n

$(call force, CFG_VERSAL_MBOX,y)
$(call force, CFG_VERSAL_PMC,y)

# PMC configuration
ifeq ($(PLATFORM_FLAVOR),net)
CFG_VERSAL_PMC_IPI_ID ?= 1
else
CFG_VERSAL_PMC_IPI_ID ?= 3
endif

# IPI timeout in microseconds
CFG_VERSAL_MBOX_TIMEOUT ?= 200000

# TRNG driver
$(call force, CFG_VERSAL_RNG_DRV,y)
$(call force, CFG_WITH_SOFTWARE_PRNG,n)

# TRNG configuration
ifeq ($(PLATFORM_FLAVOR),net)
CFG_VERSAL_TRNG_SEED_LIFE ?= 256
CFG_VERSAL_TRNG_DF_MUL ?= 7
else
CFG_VERSAL_TRNG_SEED_LIFE ?= 3
CFG_VERSAL_TRNG_DF_MUL ?= 2
endif

# eFuse and BBRAM driver
ifeq ($(PLATFORM_FLAVOR),net)
$(call force, CFG_VERSAL_NET_NVM,y)
else
$(call force, CFG_VERSAL_NVM,y)
endif

# Crypto driver
CFG_VERSAL_CRYPTO_DRIVER ?= y
ifeq ($(CFG_VERSAL_CRYPTO_DRIVER),y)
# Disable Fault Mitigation: triggers false positives due to
# the driver's software fallback operations - need further work
CFG_FAULT_MITIGATION ?= n

ifeq ($(PLATFORM_FLAVOR),net)
CFG_VERSAL_PKI ?= y

ifeq ($(CFG_VERSAL_PKI),y)
CFG_VERSAL_PKI_COUNTER_MEASURES ?= n
CFG_VERSAL_PKI_PWCT ?= y
endif
else
$(call force, CFG_VERSAL_PKI,n)
endif
endif

# SHA3-384 crypto engine
CFG_VERSAL_SHA3_384 ?= y

# PM driver
CFG_VERSAL_PM ?= y

# Physical Unclonable Function
CFG_VERSAL_PUF ?= y

# Enable Hardware Unique Key driver
CFG_VERSAL_HUK ?= y
# AES-GCM supported key sources for HUK:
#     6  : eFUSE USR 0
#     7  : eFuse USR 1
#    11  : PUF KEK
#    12  : AES User Key 0 (devel)
CFG_VERSAL_HUK_KEY ?= 12
ifneq ($(CFG_VERSAL_HUK_KEY),$(filter 6 7 11 12,$(firstword $(CFG_VERSAL_HUK_KEY))))
$(error Invalid value: CFG_VERSAL_HUK_KEY=$(CFG_VERSAL_HUK_KEY))
endif

ifeq ($(CFG_VERSAL_HUK_KEY),12)
ifneq ($(CFG_INSECURE),y)
$(error CFG_VERSAL_HUK_KEY=12 uses a development key and requires CFG_INSECURE=y)
endif
endif

ifeq ($(PLATFORM_FLAVOR),net)
CFG_VERSAL_OCP ?= y
endif

CFG_VERSAL_LOADER_PTA ?= y

CFG_TEE_RAM_VA_SIZE ?= 4194304
CFG_CORE_HEAP_SIZE ?= 524288
