/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __AUTH_PAS_FUSE_H
#define __AUTH_PAS_FUSE_H

#include <stdbool.h>
#include <stdint.h>
#include <tee_api_types.h>

struct pas_device_ids {
	uint32_t oem_id;
	uint32_t model_id;
	uint32_t jtag_id;
	uint32_t serial_num;
};

struct pas_fuse_hw_binding_info {
	struct pas_device_ids ids;
	bool use_serial_num_override;
};

enum pas_secboot_state {
	PAS_SECBOOT_OFF,
	PAS_SECBOOT_ON,
	PAS_SECBOOT_UNKNOWN,
};

#ifdef CFG_QCOM_PAS_AUTH
TEE_Result pas_fuse_open(void);

void pas_fuse_close(void);
#else
static inline TEE_Result pas_fuse_open(void)
{
	return TEE_SUCCESS;
}

static inline void pas_fuse_close(void)
{
}
#endif /* CFG_QCOM_PAS_AUTH */

TEE_Result pas_fuse_get_secboot_state(enum pas_secboot_state *state);

TEE_Result pas_fuse_get_root_anchor(uint8_t *anchor);

TEE_Result pas_fuse_get_hw_binding_info(struct pas_fuse_hw_binding_info *info);

TEE_Result pas_fuse_get_soc_hw_version(uint32_t *fam_dev);

TEE_Result pas_fuse_get_eku_enforcement_en(bool *eku_enforced);

/*
 * Segment/hash-table digest size for @root_cert_sel; unrelated to
 * cert-chain or root-of-trust hashing.
 */
TEE_Result pas_fuse_get_segment_hash_len(uint32_t root_cert_sel,
					 uint32_t *hash_len);

struct pas_fuse_mrc_info {
	uint32_t num_roots;
	uint32_t activation_bitmask;
	uint32_t revocation_bitmask;
};

TEE_Result pas_fuse_get_mrc_info(struct pas_fuse_mrc_info *info);

TEE_Result pas_fuse_get_pil_rollback_version(uint32_t *dev_ver);

TEE_Result pas_fuse_blow_pil_rollback_version(uint32_t version);

/*
 * Get the OEM anti-rollback version TME tracks for @sw_id. @valid is false if
 * no ARB version applies to the image; @version is then 0. Needs
 * CFG_QCOM_PAS_ARB_TME in the core, TEE_ERROR_NOT_SUPPORTED otherwise.
 */
TEE_Result pas_fuse_get_arb_version(uint32_t sw_id, uint32_t *version,
				    bool *valid);

/*
 * Ask TME to commit the image versions it recorded into the anti-rollback
 * fuses. Irreversible. Needs CFG_QCOM_PAS_ARB_TME in the core.
 */
TEE_Result pas_fuse_update_rollback_version(void);

/*
 * Get the anti-rollback version of the fuse bank of the image with @sw_id.
 * @valid is false if the image has no bank or anti-rollback is not enabled;
 * @version is then 0. Needs CFG_QCOM_PAS_ARB_SEP_BANK in the core,
 * TEE_ERROR_NOT_SUPPORTED otherwise.
 */
TEE_Result pas_fuse_get_image_arb_version(uint32_t sw_id, uint32_t *version,
					  bool *valid);

/*
 * Advance the anti-rollback fuse bank of the image with @sw_id to @version.
 * Irreversible. Needs CFG_QCOM_PAS_ARB_SEP_BANK in the core.
 */
TEE_Result pas_fuse_blow_image_arb_version(uint32_t sw_id, uint32_t version);

#endif /* __AUTH_PAS_FUSE_H */
