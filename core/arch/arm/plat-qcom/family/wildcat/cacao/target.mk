# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.

# Qualcomm Cacao platform configuration.

$(call force,CFG_TEE_CORE_NB_CORE,3)

# DARE-TZ secure memory regions. DARE is an in-line memory encryption
# IP on Wildcat; it is set up by the TME root-of-trust before OP-TEE
# runs, so no specific OP-TEE driver is needed.
CFG_TZDRAM_START ?= 0x80FCF000
CFG_TEE_RAM_VA_SIZE ?= 0x145000
CFG_TA_RAM_VA_SIZE ?= 0x300000

$(call force,CFG_QCOM_CSRNG,y)
CFG_WITH_SOFTWARE_PRNG ?= n

ifeq ($(CFG_QCOM_PAS_PTA),y)
CFG_IN_TREE_EARLY_TAS += qcom_pas/cff7d191-7ca0-4784-af13-48223b9a4fbe
CFG_QCOM_PAS_AUTH ?= y
endif

ifeq ($(CFG_QCOM_PAS_AUTH),y)
# The authentication reads the secure boot fuses and the anti-rollback
# state through the fuse PTA.
$(call force,CFG_QCOM_FUSE_PTA,y)
endif

# When enabled, CFG_QCOM_TME_INTF enables the TME interface: the
# functions that can communicate with TME. The messages are sent to TME
# through TF-A, so it needs CFG_QCOM_EL3_LSP_COMM. It is off by default
# as it also needs CFG_CORE_EL3_SPMC.
CFG_QCOM_TME_INTF ?= n
ifeq ($(CFG_QCOM_TME_INTF),y)
$(call force,CFG_QCBOR,y)
$(call force,CFG_QCOM_EL3_LSP_COMM,y)
# Image anti-rollback is tracked by TME for the images that have no fuse
# bank. It is reached through the fuse PTA, so only default it on once the
# fuse PTA is enabled.
ifeq ($(CFG_QCOM_FUSE_PTA),y)
CFG_QCOM_PAS_ARB_TME ?= y
endif
# The PIL images share ANTIROLLBACK_ROW9 with another image's counter, see
# secboot/cacao/secboot_img_arb_table.h. Keep the separate fuse bank off
# until the image ARB reader masks the row to the PIL counter bits.
CFG_QCOM_PAS_ARB_SEP_BANK ?= n
else
# There is no QFPROM driver here, so without TME there is nowhere to keep
# the image anti-rollback versions
CFG_QCOM_PAS_ARB ?= n
endif

# Fuse provisioning: off by default. When enabled it uses the security
# processor and the flat data format. It also needs CFG_CORE_EL3_SPMC=y and
# CFG_QCOM_PROVISION_BUFFER_AUTHENTICATED=y once the data window is confirmed
# to be secure and authenticated, see target_config.h.
CFG_QCOM_QFPROM_FUSEPROV ?= n
ifeq ($(CFG_QCOM_QFPROM_FUSEPROV),y)
CFG_QCOM_PROVISION_BACKEND ?= tme
CFG_QCOM_PROVISION_SEC_ELF_V3 ?= y
endif
