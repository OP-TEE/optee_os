$(call force,CFG_QCOM_RAMBLUR_PIMEM_V3,y)
$(call force,CFG_QCOM_RAMBLUR_PIMEM_DT,y)

CFG_TA_RAM_VA_SIZE ?= 0x1c00000

$(call force,CFG_EMBED_DTB,y)
CFG_EMBED_DTB_SOURCE_FILE ?= qcom/lemans-evk.dts

CFG_DRIVERS_CLK ?= y
CFG_DRIVERS_QCOM_CLK ?= y

CFG_QCOM_TLMM ?= y

CFG_QCOM_DIAG_LOG ?= $(CFG_TEE_CORE_DEBUG)
CFG_QCOM_GENI_SPI ?= y
ifeq ($(CFG_QCOM_GENI_SPI),y)
$(call force,CFG_QCOM_ICB,y)
$(call force,CFG_QCOM_CMD_DB,y)
$(call force,CFG_QCOM_RPMH_CLIENT,y)
endif

ifneq ($(CFG_INSECURE),y)
CFG_QCOM_QFPROM_FUSEPROV ?= y
endif

CFG_QCOM_PAS_PTA ?= y

ifeq ($(CFG_QCOM_PAS_PTA),y)
# PAS subsystems map their controller windows at runtime from the reserved VA
# pool (never released). The six DSP windows total ~146.5 MB; the 60 MB default
# fits only one, so reserve 256 MB with headroom.
CFG_RESERVED_VASPACE_SIZE ?= (256 * 1024 * 1024)
CFG_IN_TREE_EARLY_TAS += qcom_pas/cff7d191-7ca0-4784-af13-48223b9a4fbe
CFG_QCOM_PAS_AUTH ?= y
$(call force,CFG_QCOM_CLK_HOYA_PAS,y)
endif

CFG_QCOM_HWKM ?= y

ifeq ($(CFG_QCOM_PAS_AUTH),y)
$(call force,CFG_QCOM_FUSE_PTA,y)
# This chip's OEM_CONFIG2 fuse row has a per-root-cert hash function
# select bit; targets without it always use SHA-384.
$(call force,CFG_QCOM_SEGMENT_HASH_SELECT,y)
endif

ifneq ($(filter y,$(CFG_QCOM_QFPROM_FUSEPROV) $(CFG_QCOM_FUSE_PTA)),)
$(call force,CFG_QCOM_QFPROM,y)
$(call force,CFG_QCOM_QFPROM_RPMH_CLIENT,y)
# This chip has the PIL anti-rollback and multi-root certificate fuse rows.
$(call force,CFG_QCOM_QFPROM_ARB_MRC,y)

# OEM-provisioned multi-root-certificate bitmasks (bit N = root cert N).
# Zero masks provision nothing, but a root already activated is still locked
# on every boot.
CFG_QCOM_MRC_ACTIVATION_BITMASK ?= 0
CFG_QCOM_MRC_REVOCATION_BITMASK ?= 0
endif

ifeq ($(CFG_QCOM_QFPROM_RPMH_CLIENT),y)
# Fuse blowing needs the smpa4 supply rail the SoC requires for
# programming, voted over RPMH.
$(call force,CFG_QCOM_RPMH_CLIENT,y)
$(call force,CFG_QCOM_CMD_DB,y)
endif

# QUPv3 serial-engine clock set-rate/DFS support. Set-rate votes CX/MX via
# RPMh, so pull cmd_db/RPMh client in whenever the clock config path is built.
CFG_QCOM_CLK_CFG ?= y
ifeq ($(CFG_QCOM_CLK_CFG),y)
$(call force,CFG_QCOM_CMD_DB,y)
$(call force,CFG_QCOM_RPMH_CLIENT,y)
endif

CFG_QCOM_ICB ?= y
ifeq ($(CFG_QCOM_ICB),y)
$(call force,CFG_QCOM_RPMH_CLIENT,y)
$(call force,CFG_QCOM_CMD_DB,y)
CFG_QCOM_ICB_MAX_CLIENTS = 12
endif
