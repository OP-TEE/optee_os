global-incdirs-y += .
srcs-y += main.c
srcs-$(CFG_ARM32_core) += plat_init.S
srcs-$(CFG_SUN8I_H2_PLUS) += psci.c
srcs-$(CFG_SUN8I_T113) += psci_t113.c sun8i_t113.c
