# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
#

srcs-y += secboot.c
srcs-$(CFG_QCOM_PAS_ARB_SEP_BANK) += secboot_img_arb.c

incdirs-y += $(PLATFORM_FLAVOR)
