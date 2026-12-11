/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef TARGET_CONFIG_H
#define TARGET_CONFIG_H

/* Central GCC that owns QUPv3 wrapper 3. */
#define GCC_BASE			UL(0x00110000)
#define GCC_SIZE			UL(0x001e0000)

#define SECURITY_CONTROL_BASE		UL(0x360d4000)
#define SECURITY_CONTROL_SIZE		UL(0x10000)

#define GENI_UART_REG_BASE		UL(0x884000)
#define QCOM_RNG_REG_BASE		UL(0x010C1000)

#define GICD_BASE			UL(0x17000000)
#define GICR_BASE			UL(0x17080000)
#define AOP_CMD_DB_BASE			UL(0x87148000)
#define AOP_CMD_DB_SIZE			UL(0x2000)

#define MSG_RAM_SECTION_SIZE            UL(0x00001000)

#define RPMH_BASE_ADDR			UL(0x18900000)
#define RPMH_RSC_SIZE			UL(0x10000)

/*
 * AOSS_CC reset control, which owns the SOCCP subsystem-restart registers, and
 * the SOCCP CSR window holding its boot-suppress register.
 */
#define AOSS_CC_BASE			UL(0x0c2f0000)
#define AOSS_CC_SIZE			UL(0x00010000)

#define SOCCP_CSR_BASE			UL(0x00d40000)
#define SOCCP_CSR_SIZE			UL(0x0007f000)

#define TCSR_MUTEX_BASE			UL(0x01f40000)
#define TCSR_MUTEX_SIZE			UL(0xc0000)

#define HPASS_0_BASE			UL(0x04c00000)
#define HPASS_0_SIZE			UL(0x00100000)

#define HPASS_CC_BASE			UL(0x05508000)
#define HPASS_CC_SIZE			UL(0x00020000)

#define HPASS_TCSR_BASE			UL(0x05580000)
#define HPASS_TCSR_SIZE			UL(0x00020000)

#define HPASS_TCM_BASE			UL(0x05700000)
#define HPASS_TCM_SIZE			UL(0x00001000)

#define HPASS_1_BASE			UL(0x06000000)
#define HPASS_1_SIZE			UL(0x00100000)

#define HPASS_2_BASE			UL(0x06100000)
#define HPASS_2_SIZE			UL(0x00100000)

#define RPMH_PDC_GLOBAL_BASE		UL(0x0b5e6000)
#define RPMH_PDC_GLOBAL_SIZE		UL(0x0000a000)

#define QDSS_SOCCP_DMI_BASE		UL(0x11508000)
#define QDSS_SOCCP_DMI_SIZE		UL(0x00001000)

#define CDSP_0_BASE			UL(0x1f0c8000)
#define CDSP_0_SIZE			UL(0x00280000)

#define CDSP_1_BASE			UL(0x1f4c8000)
#define CDSP_1_SIZE			UL(0x00280000)

#define CDSP_2_BASE			UL(0x1f8c8000)
#define CDSP_2_SIZE			UL(0x00280000)

#define CDSP_3_BASE			UL(0x1fcc8000)
#define CDSP_3_SIZE			UL(0x00280000)

#define FUSE_CONTROLLER_SW_RANGE4_BASE	UL(0x360d4000)
#define FUSE_CONTROLLER_SW_RANGE4_SIZE	UL(0x00001000)

#define DRAM0_BASE			UL(0x80000000)
#define DRAM0_SIZE                     UL(0x80000000)
#define DRAM1_BASE                     ULL(0x880000000)
#define DRAM1_SIZE                     ULL(0x780000000)
#define DRAM2_BASE                     ULL(0x8800000000)
#define DRAM2_SIZE                     ULL(0x3800000000)

#define TLMM_BASE                      UL(0x0f000000)
#define TLMM_BASE_SIZE                 UL(0x01000000)

#ifdef CFG_QCOM_QFPROM_FUSEPROV
/*
 * Window holding the fuse provisioning data. The address and size have not
 * been confirmed for this target, check them against the producer of the
 * data before enabling the feature. The window must be secure memory that is
 * authenticated before this image runs.
 */
#define CFG_SEC_ELF_DDR_ADDR		UL(0x87452000)
#define CFG_SEC_ELF_DDR_SIZE		UL(0x1000)
#define PROVISION_WINDOW_MEM_AREA	MEM_AREA_RAM_SEC
/* The window is secure memory, so it must not be part of the non-secure DDR */
#define PROVISION_WINDOW_SECURE

/* Register reporting the download mode */
#define TCSR_BOOT_MISC_DETECT		UL(0x1FD9000)

/*
 * Still to be provided for this target, their values are not known. Without
 * them the corresponding check is not done:
 * - PROVISION_WRITE_PERM_ADDR and PROVISION_WRITE_PERM_MASK, to refuse
 *   programming once the write permission fuses are set
 * - PROVISION_READ_PERM_ADDR and PROVISION_WRITE_PERM_ADDR, the rows holding
 *   the read and write disable fuses of the regions
 * - PROVISION_V3_PERM_MASKS, the bits of those rows that guard each region,
 *   as { SECDAT_V3_REGION_xxx, mask } pairs. A region listed there is only
 *   read and programmed while neither of its fuses is disabled, it is
 *   skipped when both are, and programming fails when only one is.
 */
#endif /* CFG_QCOM_QFPROM_FUSEPROV */

#endif /* TARGET_CONFIG_H */
