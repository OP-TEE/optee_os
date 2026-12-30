/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef TARGET_CONFIG_H
#define TARGET_CONFIG_H

#define GENI_UART_REG_BASE		UL(0x884000)
#define QCOM_RNG_REG_BASE		UL(0x010C1000)

#define AOP_CMD_DB_BASE                 UL(0x87148000)
#define AOP_CMD_DB_SIZE                 UL(0x2000)

#define MSG_RAM_SECTION_SIZE            UL(0x00001000)

#define RPMH_BASE_ADDR                  UL(0x18900000)
#define RPMH_RSC_SIZE                   UL(0x10000)

#define TLMM_BASE			UL(0x0f000000)
#define TLMM_BASE_SIZE			UL(0x01000000)

#endif /* TARGET_CONFIG_H */
