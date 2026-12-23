# CFG_SUNXI_CE_CRYPTO_DRIVER, when enabled, embeds the hash, HMAC and
# cipher drivers on the secure Allwinner Crypto Engine.

ifeq ($(CFG_SUNXI_CE_CRYPTO_DRIVER),y)

$(call force,CFG_CRYPTO_DRIVER,y)
CFG_CRYPTO_DRIVER_DEBUG ?= 0

$(call force,CFG_CRYPTO_DRV_HASH,y,Mandated by CFG_SUNXI_CE_CRYPTO_DRIVER)
$(call force,CFG_CRYPTO_DRV_MAC,y,Mandated by CFG_SUNXI_CE_CRYPTO_DRIVER)
$(call force,CFG_CRYPTO_DRV_CIPHER,y,Mandated by CFG_SUNXI_CE_CRYPTO_DRIVER)

endif # CFG_SUNXI_CE_CRYPTO_DRIVER
