/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef TARGET_CONFIG_H
#define TARGET_CONFIG_H

#define GENI_UART_REG_BASE		UL(0x1A84000)

/*
 * The LM profile has no DT, so it gives the DRAM and the GIC bases here. DRAM1
 * is the second bank. With TME-Lite IPC, DRAM0 and DRAM2 are the parts of the
 * first bank below and above its carveout, which is secure memory.
 */
#ifndef CFG_DT
#define DRAM0_BASE			UL(0x80000000)
#ifdef CFG_QCOM_TMEL_COM
#define DRAM0_SIZE			(TMEL_COM_IPC_BUF_ADDR - DRAM0_BASE)
#else
#define DRAM0_SIZE			UL(0x80000000)
#endif
#define DRAM1_BASE			ULL(0x800000000)
#define DRAM1_SIZE			UL(0x80000000)
#ifdef CFG_QCOM_TMEL_COM
#define DRAM2_BASE			(TMEL_COM_IPC_BUF_ADDR + \
					 CFG_TMEL_COM_IPCBUF_CARVEOUT_SIZE)
#define DRAM2_SIZE			(UL(0x100000000) - DRAM2_BASE)
#endif

#define GICD_BASE			UL(0xB000000)
#define GICC_BASE			UL(0xB002000)
#endif

#define GICD_PIDR2			UL(0xFD8)

#define IMEM_BASE			UL(0x8600000)
#define IMEM_SIZE			UL(0x18000)

#define QCOM_RNG_REG_BASE		UL(0x4C5000)

#define QCOM_WDT_TMR_BASE		UL(0x0B117000)
#define QCOM_WDT_BARK_INT_ID		UL(0x23)

#define QCOM_EL3_INTR_DELEGATION_SVC_ID	UL(0x02001D03)

#define QCOM_RESET_SGI_INT_ID		UL(0xF)

#define QCOM_WDT_BITE_INT_ID		UL(0x136)
#define QCOM_XPU_VIOLATION_INT_ID	UL(0xB1)
#define QCOM_MEMNOC_ERROR_INT_ID	UL(0x3A)
#define QCOM_CNOC0_ERROR_INT_ID		UL(0x3B)
#define QCOM_CNOC1_ERROR_INT_ID		UL(0x3C)
#define QCOM_SNOC_ERROR_INT_ID		UL(0x9D)
#define QCOM_NSS_NOC_ERROR_INT_ID	UL(0xF2)

#define TME_QMP_LITE_INBOUND_MBOX_ADDR		UL(0x32090000)
#define TME_QMP_LITE_OUTBOUND_MBOX_ADDR		UL(0x32091000)

/* APCS_*_TZ_IPC_INTERRUPT */
#define TME_QMP_LITE_IRQ_OUT_REG_ADDR		UL(0x0B111004)

#endif /* TARGET_CONFIG_H */
