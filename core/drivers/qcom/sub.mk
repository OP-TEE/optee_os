# SPDX-License-Identifier: BSD-3-Clause
#
# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
#
#

srcs-$(CFG_QCOM_RAMBLUR_PIMEM_V2) += ramblur/ramblur_pimem_v2.c
srcs-$(CFG_QCOM_RAMBLUR_PIMEM_V3) += ramblur/ramblur_pimem_v3.c
ifneq ($(filter y,$(CFG_QCOM_RAMBLUR_PIMEM_V2) $(CFG_QCOM_RAMBLUR_PIMEM_V3)),)
# A target whose DT describes the controller sets CFG_QCOM_RAMBLUR_PIMEM_DT,
# the others start it from their platform configuration
ifeq ($(CFG_QCOM_RAMBLUR_PIMEM_DT),y)
srcs-y += ramblur/ramblur_dt.c
else
srcs-y += ramblur/ramblur_non_dt.c
endif
endif
srcs-$(CFG_QCOM_CSRNG) += rng/qcom-csrng.c
srcs-$(CFG_QCOM_SEC_WDOG) += wdt/qcom-wdt.c

subdirs-$(CFG_QCOM_CMD_DB) += cmd_db
subdirs-$(CFG_QCOM_RPMH_CLIENT) += rpmh
subdirs-$(CFG_QCOM_RPM_CLIENT) += rpm
subdirs-$(CFG_QCOM_QFPROM) += qfprom
subdirs-$(CFG_QCOM_XPUV4) += xpu
subdirs-$(CFG_QCOM_TLMM) += tlmm
subdirs-$(CFG_QCOM_ICB) += icb
subdirs-$(CFG_QCOM_SMEM) += smem
ifneq ($(filter y,$(CFG_QCOM_CHIPINFO) $(CFG_QCOM_PLATFORMINFO)),)
subdirs-y += socinfo
endif
