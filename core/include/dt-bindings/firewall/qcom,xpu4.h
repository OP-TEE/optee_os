/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef _DT_BINDINGS_FIREWALL_QCOM_XPU4_H
#define _DT_BINDINGS_FIREWALL_QCOM_XPU4_H

/*
 * QAD (Qualcomm Access Domain) vectors of the XPU4. A vector has one bit per
 * master, and bits 31 and 30 qualify the secure and the non-secure domain of
 * the application processor (APPS). Not every master is wired on every SoC.
 */

/* Secure APPS */
#define QAD_APPS_SEC		0x80000001
/* Secure and non-secure APPS */
#define QAD_ENV_APPS		0xc0000001

#define QAD_TME_ROM		0x00000002
#define QAD_DEBUG		0x00000008
#define QAD_AP_QC_BL		0x00000010
#define QAD_MSA			0x00000020
#define QAD_PRIME		0x00000040

#endif /* _DT_BINDINGS_FIREWALL_QCOM_XPU4_H */
