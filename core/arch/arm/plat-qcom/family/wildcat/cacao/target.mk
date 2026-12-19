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

# ICB (base/RPMh variant) depends on both RPMH_CLIENT and CMD_DB.
ifeq ($(CFG_QCOM_RPMH_CLIENT),y)
CFG_QCOM_ICB ?= y
endif

ifeq ($(CFG_QCOM_ICB),y)
# u_data.c defines 27 routes.
CFG_QCOM_ICB_MAX_CLIENTS = 27
endif
