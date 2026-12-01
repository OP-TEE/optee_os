user-ta-uuid := cff7d191-7ca0-4784-af13-48223b9a4fbe

ifneq ($(PLATFORM),qcom)
user-ta-skip := y
endif

CFG_QCOM_PAS_AUTH ?= n

# Image anti-rollback: with CFG_QCOM_PAS_AUTH, refuse images whose OEM
# metadata version is below the PIL anti-rollback fuse floor, and advance the
# floor once a newer image is verified. On by default; a target that does not
# support it yet opts out in its target.mk.
CFG_QCOM_PAS_ARB ?= y

# Keep the image anti-rollback state in TME (per SW_ID) instead of the PIL
# anti-rollback fuse counter. Needs CFG_QCOM_TME_INTF in the core.
CFG_QCOM_PAS_ARB_TME ?= n

# Platform-specific configs may override these default values
CFG_PAS_MD_SLOTS ?= 8
CFG_PAS_TA_HEAP_SIZE ?= (128 * 1024)
