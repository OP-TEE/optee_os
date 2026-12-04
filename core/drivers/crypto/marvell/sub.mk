srcs-$(CFG_CRYPTO_DRV_AUTHENC) += authenc.c
srcs-$(CFG_CRYPTO_DRV_CIPHER) += cipher.c
srcs-$(CFG_CRYPTO_DRV_MAC) += hmac.c

ifeq ($(CFG_MARVELL_EHSM_CRYPTO),y)
srcs-y += mrvl_ehsm_cryp.c

srcs-y += ehsm/ehsm.c ehsm/ehsm-aes.c ehsm/ehsm-hmac.c
incdirs-y += ehsm/include
endif

