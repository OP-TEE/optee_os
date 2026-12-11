/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef TARGET_CONFIG_H
#define TARGET_CONFIG_H

#define GICD_BASE			UL(0x17200000)
#define GICR_BASE			UL(0x17260000)

#define GCC_BASE			UL(0x00100000)
#define GCC_SIZE			UL(0x001f0000)

#define DRAM0_BASE			UL(0x80000000)
#define DRAM0_SIZE			UL(0x10000000)

#define GENI_UART_REG_BASE		UL(0xa94000)
#define QCOM_RNG_REG_BASE		UL(0x010c1000)

/*
 * Software-readable fuse range holding the secure-boot, OEM and device
 * identifier fuses.
 */
#define SECURITY_CONTROL_BASE		UL(0x221c8000)
#define SECURITY_CONTROL_SIZE		UL(0x00001000)

#ifdef CFG_QCOM_QFPROM_FUSEPROV
/* Register reporting the download mode */
#define TCSR_BOOT_MISC_DETECT		UL(0x1FD3000)

/*
 * The window holding the fuse provisioning data is not known for this
 * target. Define CFG_SEC_ELF_DDR_ADDR and CFG_SEC_ELF_DDR_SIZE from the
 * producer of the data before enabling the feature. The window must be
 * secure memory that is authenticated before this image runs, and then
 * PROVISION_WINDOW_MEM_AREA must be MEM_AREA_RAM_SEC and
 * PROVISION_WINDOW_SECURE must be defined, as on Nord:
 *
 * #define CFG_SEC_ELF_DDR_ADDR		UL(...)
 * #define CFG_SEC_ELF_DDR_SIZE		UL(...)
 * #define PROVISION_WINDOW_MEM_AREA	MEM_AREA_RAM_SEC
 * #define PROVISION_WINDOW_SECURE
 *
 * Also still to be provided, their values are not known. Without them the
 * corresponding check is not done:
 * - PROVISION_WRITE_PERM_ADDR and PROVISION_WRITE_PERM_MASK, to refuse
 *   programming once the write permission fuses are set
 * - PROVISION_READ_PERM_ADDR and PROVISION_WRITE_PERM_ADDR, the rows holding
 *   the read and write disable fuses of the regions
 * - PROVISION_V3_PERM_MASKS, the bits of those rows that guard each region,
 *   as { SECDAT_V3_REGION_xxx, mask } pairs. A region listed there is only
 *   read and programmed while neither of its fuses is disabled, it is
 *   skipped when both are, and programming fails when only one is.
 */
#ifndef CFG_SEC_ELF_DDR_ADDR
#error "CFG_QCOM_QFPROM_FUSEPROV=y needs the provisioning window, see above"
#endif
#endif /* CFG_QCOM_QFPROM_FUSEPROV */

#endif /* TARGET_CONFIG_H */
