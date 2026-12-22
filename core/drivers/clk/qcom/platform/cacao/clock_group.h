/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef _CLOCK_GROUP_H_
#define _CLOCK_GROUP_H_

#define LPASS_QDSP6SS                                           0xc00000
#define GCC_CFG_NOC_LPASS_CBCR                                  0x47174
#define GCC_LPASS_Q6SS_BOOT_GPLL0_MUXR                          0x47110
#define LPASS_QDSP6SS_RET_CFG                                   0xc0001c
#define LPASS_QDSP6SS_CORE_CMD_RCGR                             0xc41020
#define LPASS_QDSP6SS_CORE_CFG_RCGR                             0xc41024
#define LPASS_QDSP6SS_CORE_CBCR                                 0xc41040
#define LPASS_Q6_PLL_OFFSET                                     0xc40000
#define LPASS_LPASS_RSC_WAIT_EVENT_OVRD_MASK                    0x12e0018
#define LPASS_LPICX_NOC_CSRUNIT_LPASS_LPI_NOC_HS_CLK_ENABLE_LOW 0x18240a0
#define LPASS_AON_CC_LPI_NOC_HS_CBCR                            0x1221038
#define LPASS_AON_CC_Q6_AXIM_CBCR                               0x1221034
#define LPASS_AON_CC_LPASS_AUDIO_HM_BCR                         0x121108c
#define LPASS_AON_CC_LPASS_AUDIO_HM_GDSCR                       0x1211090
#define LPASS_AON_CC_SLEEP_CBCR                                 0x1218004
#define LPASS_AON_CC_AUDIO_HM_H_CBCR                            0x1211014
#define LPASS_AUDIO_CC_DIG_PLL_OPMODE                           0xfc9038
#define LPASS_LPASS_LPI_TCM_AXIS_HS_CBCR                        0x166c400
#define LPASS_LPI_TCM_256KB_BLOCK_BASE                          0x166c000
#define LPASS_LPI_TCM_256KB_BLOCK_STRIDE                        0x4
#define LPASS_LPI_TCM_256KB_BLOCK_MAXN                          31
#define LPASS_EE0_LPI_TCM_256KB_BLOCK_RET_VOTE                  0x166cd00
#define LPASS_LPASS_ALT_RESET_Q6SS                              0x12ea000
#define Q6RCG_CFG_VAL                                           0x100201
#define AOSS_CC_LPASS_RESTART                                   0x12f7014
#define LPASS_SYNC_RESET_CTRL                                   0x3e11000
#define RPMH_PDC_AUDIO_SYNC_RESET                               0x5e5000
#define TCSR_LPASS_HALTREQ                                      0xb3000
#define TCSR_LPASS_HALTACK                                      0xb3004
#define TCSR_LPASS_LPICX_NOC_QCHANNEL_QREQN                     0xb3018
#define TCSR_LPASS_LPICX_NOC_QCHANNEL_QACCEPTN                  0xb301c

#define LPASS_AUDIO_HM_BCR_BLK_ARES_COMPLETE                    BIT(31)
#define LPASS_AUDIO_HM_BCR_Q_FORCE_RESET                        BIT(2)
#define LPASS_AUDIO_HM_BCR_BLK_ARES                             BIT(0)
#define LPASS_AUDIO_HM_GDSCR_PWR_ON                             BIT(31)
#define LPASS_AUDIO_HM_GDSCR_SW_COLLAPSE                        BIT(0)
#define LPASS_AUDIO_CC_DIG_PLL_OPMODE_MASK                      0x7
#define LPASS_SYNC_RESET_CTRL_REQ_CHL_RSIDE                     BIT(1)
#define LPASS_SYNC_RESET_CTRL_RSP_CHL_WSIDE                     BIT(0)
#define RPMH_PDC_AUDIO_SYNC_RESET_AUDIO_SYNC_RESET              BIT(0)
#define AOSS_CC_LPASS_RESTART_SS_RESTART                        BIT(0)
#define TCSR_LPASS_HALT_ALL_MASK                                0x1fff
#define TCSR_LPASS_LPICX_NOC_QCHANNEL_QACCEPTN_MASK             BIT(0)
#define TCSR_LPASS_LPICX_NOC_QCHANNEL_QDENY_MASK                BIT(1)

#define TCSR_SPARE_CC_TCSR_AHB_ARES_1                           0x75000
#define TCSR_SPARE_CC_TCSR_AHB_ARES_2                           0x75004
#define TCSR_SPARE_CC_TCSR_AHB_ARES_3                           0x75008

#define TCSR_WDSS_LPI_CX_QACCEPTN                               BIT(16)
#define TCSR_WDSS_LPI_CX_QDENY                                  BIT(0)

#define TCSR_WDSS_LPI_CX_QREQN                                  BIT(0)
#define TCSR_UGPU_THROTTLE                                      BIT(2)
#define TCSR_UGPU_CLCLEAR                                       BIT(3)

#define TCSR_LMCU_0_RESET_OFFSET                                0xb3028
#define TCSR_LMCU_FUNC_RESET_ALT_ARES_EN                        BIT(2)
#define TCSR_LMCU_RESET_ARES_CTL                                0x0
#define TCSR_LMCU_RESET_SSR_HALTREQ                             0x8
#define TCSR_LMCU_RESET_SSR_HALTACK                             0xc

#define LPASS_LMCU_0_EE_MODE                                    0x1688000
#define LPASS_Q6_CURRENT_EE                                     0x1681000

#define LPASS_LMCU_0_CC_OFFSET                                  0x2220000

#define TCSR_LMCU_1_RESET_OFFSET                                0xb303c

#define LPASS_LMCU_1_EE_MODE                                    0x168c000

#define LPASS_LMCU_1_CC_OFFSET                                  0x2620000

#define LPASS_LMCU_CC_NOC_HS_CMD_RCGR                           0xa000
#define LPASS_LMCU_CC_NOC_HS_CFG_RCGR                           0xa004
#define LPASS_LMCU_PLL_OFFSET                                   0x9000

#define LMCURCG_CFG_VAL                                         0x100201

#endif /* _CLOCK_GROUP_H_ */
