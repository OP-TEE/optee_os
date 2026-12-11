# SPDX-License-Identifier: BSD-3-Clause
#
# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
#
#

srcs-$(CFG_QCOM_RAMBLUR_PIMEM_V2) += ramblur/ramblur_pimem_v2.c
srcs-$(CFG_QCOM_RAMBLUR_PIMEM_V3) += ramblur/ramblur_pimem_v3.c
srcs-$(CFG_QCOM_CSRNG) += rng/qcom-csrng.c
srcs-$(CFG_QCOM_SEC_WDOG) += wdt/qcom-wdt.c

subdirs-$(CFG_QCOM_CMD_DB) += cmd_db
subdirs-$(CFG_QCOM_RPMH_CLIENT) += rpmh
subdirs-$(CFG_QCOM_RPM_CLIENT) += rpm
subdirs-$(CFG_QCOM_EL3_LSP_COMM) += el3_lsp_comm
subdirs-$(CFG_QCOM_TME_INTF) += tme
subdirs-$(CFG_QCOM_QFPROM) += qfprom
subdirs-$(CFG_QCOM_SECBOOT) += secboot
# The FEC calculation alone, for targets without the memory mapped driver
# (the driver builds it itself)
# ToDo make this change come irrespective of the backend and dependent on
# target config, if that target has this feature then do else skip.
ifneq ($(CFG_QCOM_QFPROM),y)
srcs-$(CFG_QCOM_QFPROM_FEC_LIB) += qfprom/qfprom_fec.c
endif
subdirs-$(CFG_QCOM_XPUV4) += xpu
subdirs-$(CFG_QCOM_TLMM) += tlmm
subdirs-$(CFG_QCOM_ICB) += icb
