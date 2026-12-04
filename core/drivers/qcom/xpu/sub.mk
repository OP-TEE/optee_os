# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
#

srcs-$(CFG_QCOM_XPUV4)   += xpuv4.c
srcs-$(CFG_QCOM_XPU_TFA) += xpu_tfa.c

ifeq ($(CFG_QCOM_XPU_TFA),y)
$(call force,CFG_QCOM_TFA_COMM,y,required by CFG_QCOM_XPU_TFA)
endif

