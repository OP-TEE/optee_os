CFG_QCOM_LM_PROFILE ?= n

# Low memory profile: 512 KB of TZDRAM and no user TAs. It has to stay above
# the defaults below, the first assignment wins.
ifeq ($(CFG_QCOM_LM_PROFILE),y)
CFG_TZDRAM_SIZE ?= 0x80000
CFG_TEE_RAM_VA_SIZE ?= 0x80000
CFG_CORE_HEAP_SIZE ?= 0x8000
CFG_NUM_THREADS ?= 2

# Nothing runs at EL0 without user TAs, so there are no user address spaces.
# Allocating their page tables on demand leaves out the static pool for them.
CFG_WITH_USER_TA ?= n
CFG_CORE_PREALLOC_EL0_TBLS ?= y
CFG_CORE_UNMAP_CORE_AT_EL0 ?= n
CFG_TA_FLOAT_SUPPORT ?= n

CFG_REE_FS ?= n
CFG_PREALLOC_RPC_CACHE ?= n

# Random data comes from the CSRNG, nothing else needs a crypto library
CFG_CRYPTO ?= n

# This profile has no DT: its configuration describes the platform
$(call force,CFG_DT,n)

# TME-Lite IPC; its carveout follows TZDRAM and is left out of the DRAM in
# target_config.h
CFG_QCOM_TMEL_COM ?= y
ifeq ($(CFG_QCOM_TMEL_COM),y)
$(call force,CFG_QCOM_MBOX,y,required by CFG_QCOM_TMEL_COM)
$(call force,CFG_DRIVERS_MAILBOX,y,required by CFG_QCOM_MBOX)
endif
else
# Only the default profile describes the platform in a DT
$(call force,CFG_EMBED_DTB,y)
CFG_EMBED_DTB_SOURCE_FILE ?= qcom/ipq5210-rdp504.dts
endif

$(call force,CFG_TEE_CORE_NB_CORE,4)
CFG_NUM_THREADS ?= 4

# GICv2 can't route individual interrupts to EL3: delegate TF-A-owned ones
$(call force,CFG_QCOM_GICV2_EL3_INTR_DELEGATION,y)

CFG_QCOM_DIAG_LOG ?= $(CFG_TEE_CORE_DEBUG)

CFG_TZDRAM_START ?= 0x87D80000
# The embedded DT puts the TME-Lite IPC carveout in the last part of the
# memory OP-TEE is given, so TZDRAM ends before it
CFG_TZDRAM_SIZE ?= (0x280000 - $(CFG_TMEL_COM_IPCBUF_CARVEOUT_SIZE))
CFG_TEE_RAM_VA_SIZE ?= $(CFG_TZDRAM_SIZE)

$(call force,CFG_QCOM_CSRNG,y)
$(call force,CFG_WITH_SOFTWARE_PRNG,n)

CFG_HWRNG_PTA ?= y
CFG_HWRNG_QUALITY ?= 1024
CFG_HWRNG_RATE ?= 0
