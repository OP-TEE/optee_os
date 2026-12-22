global-incdirs-y += .
global-incdirs-y += platform/$(PLATFORM_FLAVOR)

srcs-y += clk.c
srcs-$(CFG_QCOM_PAS_PTA) += platform/$(PLATFORM_FLAVOR)/clock-pas.c
srcs-$(CFG_QCOM_PAS_PTA) += qdsp6ss.c
incdirs-$(CFG_QCOM_CLK_HOYA_PAS) += hoya
subdirs-$(CFG_QCOM_CLK_HOYA_PAS) += hoya

ifeq ($(CFG_QCOM_CLK_CFG),y)
srcs-y += platform/$(PLATFORM_FLAVOR)/clk_cfg.c
srcs-y += clk_ops.c
srcs-y += rail_vote.c
srcs-$(CFG_QCOM_RPMH_CLIENT) += rail_rpmh.c
srcs-$(CFG_QCOM_RPM_CLIENT) += rail_rpm.c
endif

incdirs-y += .
incdirs-$(CFG_QCOM_PAS_PTA) += platform/$(PLATFORM_FLAVOR)
incdirs-$(CFG_QCOM_CLK_CFG) += platform/$(PLATFORM_FLAVOR)
