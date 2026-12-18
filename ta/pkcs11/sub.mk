# Enable PKCS#11 TA's C_DigestKey support
CFG_PKCS11_TA_ALLOW_DIGEST_KEY ?= y

# Enable PKCS#11 TA's TEE Identity based authentication support
CFG_PKCS11_TA_AUTH_TEE_IDENTITY ?= y

# PKCS#11 TA heap size can be customized if 32kB is not enough
CFG_PKCS11_TA_HEAP_SIZE ?= (32 * 1024)

# Defines the number of PKCS11 token implemented by the PKCS11 TA
CFG_PKCS11_TA_TOKEN_COUNT ?= 3

# When enabled, embed support for object checksum value computation
CFG_PKCS11_TA_CHECK_VALUE_ATTRIBUTE ?= y

# When enabled, C_InitToken provisions the token with a private, sensitive and
# non-extractable AES-256 secret key labelled "HUK derived key". The key value
# is derived from the hardware unique key (HUK): it is unique per device and
# per token, and the same after each re-initialization of the token. The key
# can only derive keys, with CKM_AES_CBC_ENCRYPT_DATA. Keys derived from it are
# sensitive, non-extractable AES keys that can derive further keys the same
# way, and those keys can be extracted if the client asks so.
CFG_PKCS11_TA_HUK_DERIVED_KEY ?= n

# When enabled, embed support for CKM_RSA_X_509 (a.k.a. Raw RSA) ciphering
# and authentication. The feature can be needed for some TLS v1.2 connections.
# Raw RSA can be unsafe if client uses a weak clear data padding scheme.
CFG_PKCS11_TA_RSA_X_509 ?= n

global-incdirs-y += include
global-incdirs-y += src
subdirs-y += src
