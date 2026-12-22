/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef _CLOCK_GROUP_QCOM_H_
#define _CLOCK_GROUP_QCOM_H_

#include <platform_config.h>

#define GCC_SEC_CTRL_CFG_RCGR			0x39038
#define GCC_SEC_CTRL_CMD_RCGR			0x39034
#define QFPROM_CLOCK_DIVIDE			0x7

/*
 * PAS per-instance registers; the sequences and the subsystem register
 * layout are in hoya/clock_hoya.h.
 */

/* GCC config-NoC AHB and aggre-NoC AXI branches (within the GCC window) */
#define GCC_TURING_0_CFG_AHB_CBCR		0x41028
#define GCC_TURING_1_CFG_AHB_CBCR		0x12028
#define GCC_GPDSP_0_CFG_AHB_CBCR		0x16008
#define GCC_AGGRE_NOC_GPDSP_0_AXI_CBCR		0x16004
#define GCC_GPDSP_1_CFG_AHB_CBCR		0x15008
#define GCC_AGGRE_NOC_GPDSP_1_AXI_CBCR		0x15004

/* AOSS_CC_COMPUTESS_RESTART and AOSS_CC_GPDSP_RESTART bits */
#define COMPUTESS_RESTART_SS_0_BIT		BIT(0)
#define COMPUTESS_RESTART_SS_1_BIT		BIT(1)
#define GPDSP_RESTART_SS_0_BIT			BIT(0)
#define GPDSP_RESTART_SS_1_BIT			BIT(1)

/* RPMH_PDC_SYNC_RESET bits */
#define PDC_SYNC_RESET_GPDSP0_BIT		BIT(1)
#define PDC_SYNC_RESET_COMPUTE_BIT		BIT(9)
#define PDC_SYNC_RESET_GPDSP1_BIT		BIT(10)
#define PDC_SYNC_RESET_NSP_BIT			BIT(12)

/*
 * TCSR master-halt and power registers (within the TCSR mutex window). The
 * CDSP1 block sits 0x18 above CDSP0, the GP-DSP1 block 0x14 above GP-DSP0.
 */
#define TCSR_TURING_HALTREQ			0x34000
#define TCSR_TURING_HALTACK			0x34004
#define TCSR_TURING_MASTER_IDLE			0x34008
#define TCSR_TURING_PWR_ON			0x3400c
#define TCSR_TURING1_HALT_REQ			0x34018
#define TCSR_TURING1_HALT_ACK			0x3401c
#define TCSR_TURING1_MASTER_IDLE		0x34020
#define TCSR_TURING1_PWR_ON			0x34028
#define TCSR_TURING_BIT				BIT(0)

/*
 * QDSP6 boot / PLL / core CC blocks relative to the subsystem base; the
 * enable-processor window at TURINGNSP_BOOT_OFFSET (0x50000) covers all three.
 */
#define TURINGNSP_BOOT_OFFSET			0x02300000
#define TURINGNSP_PROC_WINDOW_SIZE		0x50000
#define TURINGNSP_Q6_PLL_OFFSET			0x02340000
#define TURINGNSP_CORE_CC_OFFSET		0x02348000

/* Offsets within the core clock-controller block (TURINGNSP_CORE_CC_OFFSET). */
#define QDSP6SS_CORE_CMD_RCGR			0x20
#define QDSP6SS_CORE_CFG_RCGR			0x24

/*
 * Q6 core RCG: source select = Q6 PLL, divider = 1. CFG_RCGR holds SRC_SEL at
 * bits [10:8] and SRC_DIV at bits [4:0].
 */
#define Q6RCG_SRC_SEL				0x2
#define Q6RCG_SRC_SEL_SHIFT			8
#define Q6RCG_SRC_DIV				0x1
#define Q6RCG_CFG_VALUE				(((Q6RCG_SRC_SEL) << \
						  (Q6RCG_SRC_SEL_SHIFT)) | \
						 (Q6RCG_SRC_DIV))

/*
 * LPASS / ADSP (QDSP6 v68/v69). All offsets are relative to LPASS_BASE; the
 * subsystem window is mapped once by the PAS PTA (pas_platform_mem_setup), so
 * the clock driver only derives sub-block bases as LPASS_BASE + offset.
 */
#define LPASS_PUB_OFFSET			0x00400000
#define LPASS_PLL_OFFSET			0x00440000
#define LPASS_CORE_CC_OFFSET			0x00448000
#define LPASS_AUDIO_CC_OFFSET			0x00780000
#define LPASS_AON_CC_OFFSET			0x00808000
#define LPASS_MCC_OFFSET			0x008d0000
#define LPASS_CORE_HM_CC_OFFSET			0x00d00000
#define LPASS_TOP_CC_OFFSET			0x01000000

/* Offsets within the QDSP6 PUB block (LPASS_PUB_OFFSET). */
#define LPASS_QDSP6SS_RET_CFG			0x1c

/* Offset within the MCC block (LPASS_MCC_OFFSET). */
#define LPASS_EFUSE_Q6SS_EVB_SEL		0xb000

/* Offsets within the core clock-controller block (LPASS_CORE_CC_OFFSET). */
#define LPASS_QDSP6SS_CORE_CMD_RCGR		0x0
#define LPASS_QDSP6SS_CORE_CFG_RCGR		0x4
#define LPASS_QDSP6SS_CORE_CBCR			0x20

/* Offsets within the always-on clock-controller block (LPASS_AON_CC_OFFSET). */
#define LPASS_AON_CC_Q6_AHBM_CBCR		0x101c
#define LPASS_AON_CC_Q6_AHBS_CBCR		0x1020
#define LPASS_AON_CC_AUDIO_HM_BCR		0x108c
#define LPASS_AON_CC_AUDIO_HM_GDSCR		0x1090
#define LPASS_AON_CC_CORE_HM_COLLAPSE_VOTE	0x4000
#define LPASS_AON_CC_AUDIO_ML_GDSCR		0xe090

/* Offsets within the LPASS top clock-controller block (LPASS_TOP_CC_OFFSET). */
#define LPASS_TOP_CC_CORE_HM_GDSCR		0x0
#define LPASS_TOP_CC_CORE_GDSCR_DEBUG_VOTE	0x2000
#define LPASS_TOP_CC_LPI_Q6_AXIM_HS_CBCR	0x4000
#define LPASS_TOP_CC_ISLAND_MODE_STATUS		0xa004
#define LPASS_ISLAND_MODE_BIT			BIT(0)

/* Offsets within the LPASS_CORE_HM clock controller. */
#define LPASS_CORE_HM_DIG_PLL_OPMODE		0x4
#define LPASS_CORE_HM_CORE_CMD_RCGR		0x1d000
#define LPASS_CORE_HM_CORE_CFG_RCGR		0x1d004
#define LPASS_CORE_HM_AF_NOC_QCHANNEL_CTL	0x41000
#define QCHANNEL_CTL_QREQN_BIT			BIT(0)
#define QCHANNEL_CTL_SW_OVERRIDE_EN_BIT		BIT(1)
#define QCHANNEL_CTL_QACCEPTN_BIT		BIT(4)
#define QCHANNEL_CTL_QDENY_BIT			BIT(5)
#define QCHANNEL_CTL_QACTIVE_BIT		BIT(6)

/* Offsets within the LPASS audio clock controller. */
#define LPASS_AUDIO_CC_PLL_MODE			0x0
#define LPASS_AUDIO_CC_PLL_OPMODE		0x2c
#define LPASS_AUDIO_CC_DIG_PLL_OPMODE		0x1004
#define LPASS_AUDIO_CC_RX_MCLK_CMD_RCGR		0x24004
#define LPASS_AUDIO_CC_RX_MCLK_MODE_MUXSEL	0x240d8

#define GDSCR_SW_COLLAPSE_BIT			BIT(0)
#define GDSCR_RETAIN_FF_ENABLE_BIT		BIT(11)
#define GDSCR_PWR_ON_BIT			BIT(31)
#define GDSCR_DEBUG_VOTE_RETENTION_BIT		BIT(0)
#define BCR_BLK_ARES_BIT			BIT(0)
#define RCGR_CFG_OFFSET				0x4
#define CFG_RCGR_SRC_DIV_MASK			GENMASK_32(4, 0)
#define CFG_RCGR_SRC_SEL_MASK			GENMASK_32(10, 8)
#define PLL_MODE_OUTCTRL_BIT			BIT(0)
#define PLL_MODE_BYPASSNL_BIT			BIT(1)
#define PLL_MODE_RESET_N_BIT			BIT(2)
#define PLL_OPMODE_MASK				GENMASK_32(2, 0)

/* GCC config-NoC LPASS access branch (offset within the GCC window). */
#define GCC_CFG_NOC_LPASS_CBCR			0x43024

/* LPASS subsystem restart, PDC sync reset and TCSR master halt. */
#define AOSS_CC_LPASS_RESTART			0x4f01c
#define LPASS_RESTART_SS_BIT			BIT(0)
#define PDC_SYNC_RESET_AUDIO_BIT		BIT(2)
#define TCSR_LPASS_HALTREQ			0x22000
#define TCSR_LPASS_HALTACK			0x22004
#define TCSR_LPASS_BIT				BIT(0)

/* LPASS AG NoC sideband manager, offsets from LPASS_AG_NOC_SBM_BASE. */
#define LPASS_AG_NOC_SBM_FLAGOUTCLR0_LOW	0x80
#define LPASS_AG_NOC_SBM_FLAGOUTSET0_LOW	0x88
#define LPASS_AG_NOC_SBM_SENSEIN0_LOW		0x100
#define LPASS_AG_NOC_SBM_PORT0_BIT		BIT(0)
#define LPASS_AG_NOC_SBM_PORT1_BIT		BIT(1)

/*
 * GP-DSP0 / GP-DSP1 (TURINGGDSP / TURINGGDSP1, QDSP6 v68/v69) sub-block offsets
 * relative to TURING_GDSP_{0,1}_BASE; identical for both instances.
 */
#define TURINGGDSP_GDSP_CC_OFFSET		0x00808000
#define TURINGGDSP_PUB_OFFSET			0x00c00000
#define TURINGGDSP_PLL_OFFSET			0x00c40000
#define TURINGGDSP_CORE_CC_OFFSET		0x00c48000

/* Offsets within the GDSP_CC block (TURINGGDSP_GDSP_CC_OFFSET). */
#define TURINGGDSP_Q6SS_AHBS_AON_CBCR		0x10

/* Offsets within the QDSP6 PUB block (TURINGGDSP_PUB_OFFSET). */
#define TURINGGDSP_QDSP6SS_DBG_CFG		0x18
#define TURINGGDSP_QDSP6SS_RET_CFG		0x1c

/* Offsets in the core clock-controller block (TURINGGDSP_CORE_CC_OFFSET). */
#define TURINGGDSP_QDSP6SS_CORE_CMD_RCGR	0x0
#define TURINGGDSP_QDSP6SS_CORE_CFG_RCGR	0x4
#define TURINGGDSP_QDSP6SS_CORE_CBCR		0x20

/* GCC config-NoC AHB / aggre-NoC AXI branches (within GCC window). */
#define GCC_GPDSP_0_CFG_AHB_CBCR		0x16008
#define GCC_AGGRE_NOC_GPDSP_0_AXI_CBCR		0x16004
#define GCC_GPDSP_1_CFG_AHB_CBCR		0x15008
#define GCC_AGGRE_NOC_GPDSP_1_AXI_CBCR		0x15004

/* AOSS_CC GP-DSP subsystem restart (within AOSS_CC window). */
#define AOSS_CC_GPDSP_RESTART			0x4f034
#define GPDSP_RESTART_SS_0_BIT			BIT(0)
#define GPDSP_RESTART_SS_1_BIT			BIT(1)

/* RPMH PDC global sync-reset bits for GP-DSP (in RPMH_PDC_GLOBAL window). */
#define PDC_SYNC_RESET_GPDSP0_BIT		BIT(1)
#define PDC_SYNC_RESET_GPDSP1_BIT		BIT(10)

/*
 * TCSR GP-DSP master-halt / power registers (offsets within the TCSR mutex
 * window). The GDSP1 block sits 0x14 above the GDSP0 block. Unlike the Turing
 * NSP, the reset sequence checks two master-idle bits (IL0 and IL1).
 */
#define TCSR_GPDSP0_HALT_REQ			0x32000
#define TCSR_GPDSP0_HALT_ACK			0x32004
#define TCSR_GPDSP0_IL0_MASTER_IDLE		0x32008
#define TCSR_GPDSP0_IL1_MASTER_IDLE		0x3200c
#define TCSR_GPDSP0_PWR_ON			0x32010
#define TCSR_GPDSP1_HALT_REQ			0x32014
#define TCSR_GPDSP1_HALT_ACK			0x32018
#define TCSR_GPDSP1_IL0_MASTER_IDLE		0x3201c
#define TCSR_GPDSP1_IL1_MASTER_IDLE		0x32020
#define TCSR_GPDSP1_PWR_ON			0x32024

#ifdef CFG_QCOM_CLK_CFG
/*
 * Full physical addresses; CBCR-to-CMD_RCGR distance is not architectural,
 * don't derive one from the other.
 */
#define GCC_QUPV3_WRAP0_S0_CBCR			(GCC_BASE + 0x1314c)
#define GCC_QUPV3_WRAP0_S0_CMD_RCGR		(GCC_BASE + 0x13154)
#define GCC_QUPV3_WRAP0_S1_CBCR			(GCC_BASE + 0x13280)
#define GCC_QUPV3_WRAP0_S1_CMD_RCGR		(GCC_BASE + 0x13288)
#define GCC_QUPV3_WRAP0_S2_CBCR			(GCC_BASE + 0x133b4)
#define GCC_QUPV3_WRAP0_S2_CMD_RCGR		(GCC_BASE + 0x133bc)
#define GCC_QUPV3_WRAP0_S3_CBCR			(GCC_BASE + 0x134e8)
#define GCC_QUPV3_WRAP0_S3_CMD_RCGR		(GCC_BASE + 0x134f0)
#define GCC_QUPV3_WRAP0_S4_CBCR			(GCC_BASE + 0x1361c)
#define GCC_QUPV3_WRAP0_S4_CMD_RCGR		(GCC_BASE + 0x13624)
#define GCC_QUPV3_WRAP0_S5_CBCR			(GCC_BASE + 0x13750)
#define GCC_QUPV3_WRAP0_S5_CMD_RCGR		(GCC_BASE + 0x13758)
#define GCC_QUPV3_WRAP0_S6_CBCR			(GCC_BASE + 0x13884)
#define GCC_QUPV3_WRAP0_S6_CMD_RCGR		(GCC_BASE + 0x1388c)

#define GCC_QUPV3_WRAP1_S0_CBCR			(GCC_BASE + 0x1414c)
#define GCC_QUPV3_WRAP1_S0_CMD_RCGR		(GCC_BASE + 0x14154)
#define GCC_QUPV3_WRAP1_S1_CBCR			(GCC_BASE + 0x14280)
#define GCC_QUPV3_WRAP1_S1_CMD_RCGR		(GCC_BASE + 0x14288)
#define GCC_QUPV3_WRAP1_S2_CBCR			(GCC_BASE + 0x143b4)
#define GCC_QUPV3_WRAP1_S2_CMD_RCGR		(GCC_BASE + 0x143bc)
#define GCC_QUPV3_WRAP1_S3_CBCR			(GCC_BASE + 0x144e8)
#define GCC_QUPV3_WRAP1_S3_CMD_RCGR		(GCC_BASE + 0x144f0)
#define GCC_QUPV3_WRAP1_S4_CBCR			(GCC_BASE + 0x1461c)
#define GCC_QUPV3_WRAP1_S4_CMD_RCGR		(GCC_BASE + 0x14624)
#define GCC_QUPV3_WRAP1_S5_CBCR			(GCC_BASE + 0x14750)
#define GCC_QUPV3_WRAP1_S5_CMD_RCGR		(GCC_BASE + 0x14758)
#define GCC_QUPV3_WRAP1_S6_CBCR			(GCC_BASE + 0x14884)
#define GCC_QUPV3_WRAP1_S6_CMD_RCGR		(GCC_BASE + 0x1488c)

#define GCC_QUPV3_WRAP2_S0_CBCR			(GCC_BASE + 0x1a14c)
#define GCC_QUPV3_WRAP2_S0_CMD_RCGR		(GCC_BASE + 0x1a154)
#define GCC_QUPV3_WRAP2_S1_CBCR			(GCC_BASE + 0x1a280)
#define GCC_QUPV3_WRAP2_S1_CMD_RCGR		(GCC_BASE + 0x1a288)
#define GCC_QUPV3_WRAP2_S2_CBCR			(GCC_BASE + 0x1a3b4)
#define GCC_QUPV3_WRAP2_S2_CMD_RCGR		(GCC_BASE + 0x1a3bc)
#define GCC_QUPV3_WRAP2_S3_CBCR			(GCC_BASE + 0x1a4e8)
#define GCC_QUPV3_WRAP2_S3_CMD_RCGR		(GCC_BASE + 0x1a4f0)
#define GCC_QUPV3_WRAP2_S4_CBCR			(GCC_BASE + 0x1a61c)
#define GCC_QUPV3_WRAP2_S4_CMD_RCGR		(GCC_BASE + 0x1a624)
#define GCC_QUPV3_WRAP2_S5_CBCR			(GCC_BASE + 0x1a750)
#define GCC_QUPV3_WRAP2_S5_CMD_RCGR		(GCC_BASE + 0x1a758)
#define GCC_QUPV3_WRAP2_S6_CBCR			(GCC_BASE + 0x1a884)
#define GCC_QUPV3_WRAP2_S6_CMD_RCGR		(GCC_BASE + 0x1a88c)

#define GCC_QUPV3_WRAP3_S0_CBCR			(GCC_BASE + 0xb414c)
#define GCC_QUPV3_WRAP3_S0_CMD_RCGR		(GCC_BASE + 0xb4154)

/* Wrapper gating clocks (core/core_2x/m_ahb/s_ahb): no RCG backs these. */
#define GCC_QUPV3_WRAP_0_M_AHB_CBCR		(GCC_BASE + 0x13004)
#define GCC_QUPV3_WRAP_0_S_AHB_CBCR		(GCC_BASE + 0x13008)
#define GCC_QUPV3_WRAP0_CORE_CBCR		(GCC_BASE + 0x1300c)
#define GCC_QUPV3_WRAP0_CORE_2X_CBCR		(GCC_BASE + 0x13018)

#define GCC_QUPV3_WRAP_1_M_AHB_CBCR		(GCC_BASE + 0x14004)
#define GCC_QUPV3_WRAP_1_S_AHB_CBCR		(GCC_BASE + 0x14008)
#define GCC_QUPV3_WRAP1_CORE_CBCR		(GCC_BASE + 0x1400c)
#define GCC_QUPV3_WRAP1_CORE_2X_CBCR		(GCC_BASE + 0x14018)

#define GCC_QUPV3_WRAP_2_M_AHB_CBCR		(GCC_BASE + 0x1a004)
#define GCC_QUPV3_WRAP_2_S_AHB_CBCR		(GCC_BASE + 0x1a008)
#define GCC_QUPV3_WRAP2_CORE_CBCR		(GCC_BASE + 0x1a00c)
#define GCC_QUPV3_WRAP2_CORE_2X_CBCR		(GCC_BASE + 0x1a018)

#define GCC_QUPV3_WRAP_3_M_AHB_CBCR		(GCC_BASE + 0xb4004)
#define GCC_QUPV3_WRAP_3_S_AHB_CBCR		(GCC_BASE + 0xb4008)
#define GCC_QUPV3_WRAP3_CORE_CBCR		(GCC_BASE + 0xb400c)
#define GCC_QUPV3_WRAP3_CORE_2X_CBCR		(GCC_BASE + 0xb4018)

/*
 * Shared branch-enable vote registers; branches gate through one of these,
 * not their own CBCR CLK_ENABLE bit.
 */
#define GCC_CLOCK_BRANCH_ENA_VOTE		(GCC_BASE + 0x3e040)
#define GCC_CLOCK_BRANCH_ENA_VOTE_1		(GCC_BASE + 0x3e048)
#define GCC_CLOCK_BRANCH_ENA_VOTE_2		(GCC_BASE + 0x3e050)
#define GCC_CLOCK_BRANCH_ENA_VOTE_3		(GCC_BASE + 0x3e058)

/* Vote-bit positions, named after their HWIO_..._CLK_ENA_SHFT counterparts. */

/* Bits within GCC_CLOCK_BRANCH_ENA_VOTE (base). */
#define QUPV3_WRAP3_S0_SHFT			25
#define QUPV3_WRAP3_CORE_SHFT			23
#define QUPV3_WRAP3_CORE_2X_SHFT		24
#define QUPV3_WRAP_3_M_AHB_SHFT			27
#define QUPV3_WRAP_3_S_AHB_SHFT			20

/* Bits within GCC_CLOCK_BRANCH_ENA_VOTE_1. */
#define QUPV3_WRAP0_S0_SHFT			10
#define QUPV3_WRAP0_S1_SHFT			11
#define QUPV3_WRAP0_S2_SHFT			12
#define QUPV3_WRAP0_S3_SHFT			13
#define QUPV3_WRAP0_S4_SHFT			14
#define QUPV3_WRAP0_S5_SHFT			15
#define QUPV3_WRAP0_S6_SHFT			16
#define QUPV3_WRAP0_CORE_SHFT			8
#define QUPV3_WRAP0_CORE_2X_SHFT		9
#define QUPV3_WRAP_0_M_AHB_SHFT			6
#define QUPV3_WRAP_0_S_AHB_SHFT			7
#define QUPV3_WRAP1_S0_SHFT			22
#define QUPV3_WRAP1_S1_SHFT			23
#define QUPV3_WRAP1_S2_SHFT			24
#define QUPV3_WRAP1_S3_SHFT			25
#define QUPV3_WRAP1_S4_SHFT			26
#define QUPV3_WRAP1_S5_SHFT			27
#define QUPV3_WRAP1_CORE_SHFT			19
#define QUPV3_WRAP1_CORE_2X_SHFT		18
#define QUPV3_WRAP_1_M_AHB_SHFT			20
#define QUPV3_WRAP_1_S_AHB_SHFT			21

/* Bits within GCC_CLOCK_BRANCH_ENA_VOTE_2. */
#define QUPV3_WRAP2_S0_SHFT			4
#define QUPV3_WRAP2_S1_SHFT			5
#define QUPV3_WRAP2_S2_SHFT			6
#define QUPV3_WRAP2_S3_SHFT			7
#define QUPV3_WRAP2_S4_SHFT			8
#define QUPV3_WRAP2_S5_SHFT			9
#define QUPV3_WRAP2_CORE_SHFT			0
#define QUPV3_WRAP2_CORE_2X_SHFT		3
#define QUPV3_WRAP_2_M_AHB_SHFT			2
#define QUPV3_WRAP_2_S_AHB_SHFT			1

/* Bits within GCC_CLOCK_BRANCH_ENA_VOTE_3. */
#define QUPV3_WRAP1_S6_SHFT			27
#define QUPV3_WRAP2_S6_SHFT			29

/*
 * PLL branch-enable vote register and bits for the PLLs QUP SE RCGs source
 * from; direct GCC write, not RPMh.
 */
#define GCC_PLL_BRANCH_ENA_VOTE			(GCC_BASE + 0x3e068)
#define GCC_PLL_VOTE_BIT_GPLL0			0
#define GCC_PLL_VOTE_BIT_GPLL4			4

#endif /* CFG_QCOM_CLK_CFG */

#endif /* _CLOCK_GROUP_QCOM_H_ */
