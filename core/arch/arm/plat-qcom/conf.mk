# Qualcomm platform support

PLATFORM_FLAVOR ?= kodiak

# The default value CFG_INSECURE ?= y is assigned in mk/config.mk.
# But mk/config.mk is included after $(platform-dir)/conf.mk from
# core/core.mk.
# Since we are making decision based on CFG_INSECURE for enabling
# certain platform features, we need to set it early here also.
CFG_INSECURE ?= y

$(call force,CFG_GIC,y)
$(call force,CFG_SECURE_TIME_SOURCE_CNTPCT,y)
$(call force,CFG_ARM64_core,y)
$(call force,CFG_WITH_ARM_TRUSTED_FW,y)
$(call force,CFG_CORE_ARM64_PA_BITS,40)
$(call force,CFG_CORE_LARGE_PHYS_ADDR,y)
$(call force,CFG_CORE_RESERVED_SHM,n)
$(call force,CFG_CRYPTO_WITH_CE,y)
$(call force,CFG_HW_UNIQUE_KEY_LENGTH,32)

CFG_QCOM_GENI_UART ?= y

# The GENI UART is shared with the Linux kernel and an excessively long
# wait period may lead to RCU stall warnings depending on system load.
# Make this value configurable per platform.
CFG_QCOM_GENI_UART_RDY_WAIT_USEC ?= 1000

ta-targets = ta_arm64
supported-ta-targets ?= ta_arm64

# Architecture family mapping
HOYA_ARCH_CHIPSETS := kodiak lemans monaco talos
BOBCAT_ARCH_CHIPSETS := ipq96xx ipq52xx
WILDCAT_ARCH_CHIPSETS := nord cacao eliza
BRUIN_ARCH_CHIPSETS := shikra agatti

ifneq (,$(filter $(PLATFORM_FLAVOR),$(HOYA_ARCH_CHIPSETS)))
QCOM_ARCH_FAMILY := hoya
else ifneq (,$(filter $(PLATFORM_FLAVOR),$(BOBCAT_ARCH_CHIPSETS)))
QCOM_ARCH_FAMILY := bobcat
else ifneq (,$(filter $(PLATFORM_FLAVOR),$(WILDCAT_ARCH_CHIPSETS)))
QCOM_ARCH_FAMILY := wildcat
else ifneq (,$(filter $(PLATFORM_FLAVOR),$(BRUIN_ARCH_CHIPSETS)))
QCOM_ARCH_FAMILY := bruin
else
$(error Unsupported PLATFORM_FLAVOR: $(PLATFORM_FLAVOR))
endif

# Include family/target specific configurations if present
-include core/arch/arm/plat-qcom/family/$(QCOM_ARCH_FAMILY)/qcom-arch.mk
-include core/arch/arm/plat-qcom/family/$(QCOM_ARCH_FAMILY)/$(PLATFORM_FLAVOR)/target.mk

# Both drivers would initialize the same TA window
ifeq ($(CFG_QCOM_RAMBLUR_PIMEM_V2)-$(CFG_QCOM_RAMBLUR_PIMEM_V3),y-y)
$(error CFG_QCOM_RAMBLUR_PIMEM_V2 and CFG_QCOM_RAMBLUR_PIMEM_V3 are exclusive)
endif

# The fuse PTA reports the secure-boot state, which the secboot driver reads.
# The secboot driver does not need the QFPROM driver.
ifeq ($(CFG_QCOM_FUSE_PTA),y)
$(call force,CFG_QCOM_SECBOOT,y)
endif
# CFG_QCOM_EL3_LSP_COMM talks to an EL3 SPMC LSP and reads the SP manifest.
# CFG_CORE_EL3_SPMC sets CFG_CORE_FFA and CFG_DT, which it needs.
$(eval $(call cfg-depends-all,CFG_QCOM_EL3_LSP_COMM,CFG_CORE_EL3_SPMC))

ifeq ($(CFG_QCOM_PAS_AUTH),y)
# Authentication flow needs larger temporary allocations.
# Override any family/target defaults when PAS auth is enabled.
CFG_PAS_TA_HEAP_SIZE := (1024 * 1024)
endif

# Image anti-rollback kept in TME is reached through the fuse PTA and talks
# to TME over the TME interface.
ifeq ($(CFG_QCOM_PAS_ARB_TME),y)
ifneq ($(CFG_QCOM_TME_INTF),y)
$(error CFG_QCOM_PAS_ARB_TME=y requires CFG_QCOM_TME_INTF=y)
endif
ifneq ($(CFG_QCOM_FUSE_PTA),y)
$(error CFG_QCOM_PAS_ARB_TME=y requires CFG_QCOM_FUSE_PTA=y)
endif
endif

# Image anti-rollback kept in fuse rows is read and programmed
# through TME, and reached through the fuse PTA.
ifeq ($(CFG_QCOM_PAS_ARB_SEP_BANK),y)
ifneq ($(CFG_QCOM_TME_INTF),y)
$(error CFG_QCOM_PAS_ARB_SEP_BANK=y requires CFG_QCOM_TME_INTF=y)
endif
ifneq ($(CFG_QCOM_FUSE_PTA),y)
$(error CFG_QCOM_PAS_ARB_SEP_BANK=y requires CFG_QCOM_FUSE_PTA=y)
endif
endif

# A target that embeds its DT names the DTS of its base board
ifneq ($(strip $(CFG_EMBED_DTB_SOURCE_FILE)),)
# The embedded DTB is OP-TEE's own, leave the non-secure DTB alone
$(call force,CFG_EXTERNAL_DT,n)
# x2 is not a DTB (get_aslr_seed() would read it with CFG_DT=y)
$(call force,CFG_DT_ADDR,0)
# Qualcomm clocks are acquired by name, not described in DT
CFG_DRIVERS_CLK_DT ?= n
endif

# Format of the fuse provisioning data: n for the segmented rev 2 format, y
# for the flat rev 3 format (see CFG_QCOM_QFPROM_FUSEPROV).
CFG_QCOM_PROVISION_SEC_ELF_V3 ?= n

# Fuse access used by the provisioning: qfprom for the memory mapped fuse
# controller, tme for the security processor. The tme backend supports the
# flat rev 3 format only.
CFG_QCOM_PROVISION_BACKEND ?= qfprom
ifeq ($(CFG_QCOM_PROVISION_BACKEND),tme)
CFG_QCOM_PROVISION_BACKEND_TME := y
$(call force,CFG_QCOM_TME_INTF,y)
$(call force,CFG_QCOM_QFPROM_FEC_LIB,y)
ifneq ($(CFG_QCOM_PROVISION_SEC_ELF_V3),y)
$(error CFG_QCOM_PROVISION_BACKEND=tme needs CFG_QCOM_PROVISION_SEC_ELF_V3=y)
endif
else ifeq ($(CFG_QCOM_PROVISION_BACKEND),qfprom)
CFG_QCOM_PROVISION_BACKEND_TME := n
ifeq ($(CFG_QCOM_PROVISION_SEC_ELF_V3),y)
$(error CFG_QCOM_PROVISION_SEC_ELF_V3=y needs CFG_QCOM_PROVISION_BACKEND=tme)
endif
else
$(error Unsupported CFG_QCOM_PROVISION_BACKEND: $(CFG_QCOM_PROVISION_BACKEND))
endif

# The TME interface may have been forced on by the backend above, after the
# target configuration was read, so make sure what it needs is enabled.
ifeq ($(CFG_QCOM_TME_INTF),y)
$(call force,CFG_QCBOR,y)
$(call force,CFG_QCOM_EL3_LSP_COMM,y)
endif

# Commit the anti-rollback state through the security processor before the
# fuses are programmed. This is irreversible, and the security processor
# expects it once the boot is declared good, so it stays off until that
# timing is confirmed for the target.
CFG_QCOM_TME_ARB ?= n
ifeq ($(CFG_QCOM_TME_ARB)-$(CFG_QCOM_PROVISION_BACKEND_TME),y-n)
$(error CFG_QCOM_TME_ARB=y needs CFG_QCOM_PROVISION_BACKEND=tme)
endif

# The flat rev 3 format carries no hash or signature. It must only be enabled
# when the memory holding it is secure and was authenticated before OP-TEE
# starts.
CFG_QCOM_PROVISION_BUFFER_AUTHENTICATED ?= n
ifeq ($(CFG_QCOM_PROVISION_SEC_ELF_V3)-$(CFG_QCOM_PROVISION_BUFFER_AUTHENTICATED),y-n)
$(error CFG_QCOM_PROVISION_SEC_ELF_V3=y needs CFG_QCOM_PROVISION_BUFFER_AUTHENTICATED=y)
endif
