CFG_DRIVERS_CLK ?= y
CFG_DRIVERS_QCOM_CLK ?= y

ifneq ($(CFG_INSECURE),y)
CFG_QCOM_QFPROM ?= y
CFG_QCOM_QFPROM_FUSEPROV ?= y

CFG_RPMB_FS ?= y
endif

CFG_QCOM_TLMM ?= y

CFG_QCOM_HWKM ?= y

# cff7d191-7ca0-4784-af13-48223b9a4fbe identifies the PAS early TA. Embed it
# so its normal-world PIL/PAS service is available before the REE filesystem.
CFG_QCOM_PAS_PTA ?= y

ifeq ($(CFG_QCOM_PAS_PTA),y)
CFG_RESERVED_VASPACE_SIZE ?= (60 * 1024 * 1024)
CFG_IN_TREE_EARLY_TAS += qcom_pas/cff7d191-7ca0-4784-af13-48223b9a4fbe
CFG_QCOM_PAS_AUTH ?= y
# One metadata slot per PAS ID: LMCU DTB, LMCU, TURING and IRIS
CFG_PAS_MD_SLOTS ?= 4
endif

ifeq ($(CFG_QCOM_PAS_AUTH),y)
$(call force,CFG_QCOM_FUSE_PTA,y)
endif

ifneq ($(filter y,$(CFG_QCOM_QFPROM_FUSEPROV) $(CFG_QCOM_FUSE_PTA)),)
$(call force,CFG_QCOM_QFPROM,y)
$(call force,CFG_QCOM_QFPROM_ARB_MRC,y)

# OEM-provisioned multi-root-certificate bitmasks (bit N = root cert N).
# Zero masks provision nothing, but a root already activated is still
# locked on every boot.
CFG_QCOM_MRC_ACTIVATION_BITMASK ?= 0
CFG_QCOM_MRC_REVOCATION_BITMASK ?= 0
endif

ifeq ($(CFG_QCOM_QFPROM),y)
$(call force,CFG_QCOM_QFPROM_RPM_CLIENT,y)
endif

ifeq ($(CFG_QCOM_QFPROM_RPM_CLIENT),y)
$(call force,CFG_QCOM_RPM_CLIENT,y)
endif

$(call force,CFG_QCOM_CSRNG,y)
CFG_WITH_SOFTWARE_PRNG ?= n

# OP-TEE load address; must match TF-A BL32_BASE. Overrides the bruin
# family default (0xa1400000), which is shared with other targets.
CFG_TZDRAM_START := 0xa1600000
CFG_TEE_RAM_VA_SIZE := 0x00200000
# TA RAM follows the TEE core region: 0xa1600000 + 0x200000 = 0xa1800000.
CFG_TA_RAM_VA_SIZE := 0x2100000

CFG_QCOM_RPM_CLIENT ?= y
ifeq ($(CFG_QCOM_RPM_CLIENT),y)
$(call force,CFG_QCOM_RPM_TRANSPORT_GLINK,y)
endif
