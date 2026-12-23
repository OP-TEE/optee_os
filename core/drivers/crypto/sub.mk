global-incdirs-$(CFG_CRYPTO_DRIVER) += crypto_api/include

subdirs-$(CFG_CRYPTO_DRIVER) += crypto_api

subdirs-$(CFG_NXP_CAAM) += caam

subdirs-$(CFG_NXP_SE05X) += se050

subdirs-$(CFG_STM32_CRYPTO_DRIVER) += stm32

subdirs-$(CFG_ASPEED_CRYPTO_DRIVER) += aspeed

subdirs-$(CFG_VERSAL_CRYPTO_DRIVER) += versal

subdirs-$(CFG_AMD_ASU_SUPPORT) += asu_driver

subdirs-$(CFG_HISILICON_CRYPTO_DRIVER) += hisilicon

subdirs-$(CFG_IMX_ELE) += ele

subdirs-$(CFG_QCOM_HWKM) += qcom

subdirs-$(CFG_MARVELL_CRYPTO_DRIVER) += marvell

subdirs-$(CFG_SUNXI_CE_CRYPTO_DRIVER) += sunxi_ce
