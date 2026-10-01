// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <config.h>
#include <auth/pas_fuse.h>
#include <auth/pas_mbn.h>
#include <auth/pas_meta.h>
#include <auth/pas_policy.h>
#include <auth/pas_sig.h>
#include <auth/pas_sig_auth.h>
#include <pta_qcom_fuse.h>
#include <string_ext.h>
#include <tee_internal_api.h>
#include <utee_defines.h>
#include <util.h>

#define SECBOOT_DEFAULT_ROOT_CERT_SEL	0U

TEE_Result pas_sig_auth_verify_image(const struct pas_hash_segment_info *hs,
				     uint32_t root_cert_sel,
				     const uint8_t *anchor)
{
	uint32_t rot_hash_algo = TEE_ALG_SHA384;
	TEE_Result res = TEE_ERROR_GENERIC;
	struct pas_fuse_mrc_info mrc = { };
	uint8_t *signed_copy = NULL;
	const uint8_t *roots = NULL;
	uint32_t sig_hash_algo = 0;
	const uint8_t *leaf = NULL;
	bool eku_enforced = false;
	uint32_t sig_algo = 0;
	size_t signed_len = 0;
	size_t roots_len = 0;
	size_t leaf_len = 0;

	res = pas_fuse_get_mrc_info(&mrc);
	if (res) {
		EMSG("PAS auth: cannot read MRC info: %#"PRIx32, res);
		return res;
	}

	if (mrc.num_roots > 1) {
		res = pas_sig_check_root_cert_index(root_cert_sel,
						    mrc.activation_bitmask,
						    mrc.revocation_bitmask);
		if (res) {
			EMSG("PAS auth: root cert %#"PRIx32" not usable",
			     root_cert_sel);
			return res;
		}
	} else {
		/* A single root is used whatever the metadata selects. */
		root_cert_sel = SECBOOT_DEFAULT_ROOT_CERT_SEL;
	}

	res = pas_fuse_get_eku_enforcement_en(&eku_enforced);
	if (res) {
		EMSG("PAS auth: cannot read EKU enforcement fuse: %#"PRIx32,
		     res);
		return res;
	}

	res = pas_sig_verify_cert_chain(hs->oem_certs, hs->oem_certs_size,
					eku_enforced, mrc.num_roots,
					root_cert_sel, &leaf,
					&leaf_len, &roots, &roots_len);
	if (res) {
		EMSG("PAS auth: OEM cert chain invalid: %#"PRIx32, res);
		return res;
	}

	res = pas_sig_check_root_of_trust(rot_hash_algo,
					  PTA_QCOM_FUSE_ROOT_OF_TRUST_SIZE,
					  roots, roots_len, anchor);
	if (res) {
		EMSG("PAS auth: root-of-trust mismatch");
		return res;
	}

	res = pas_sig_algo_from_leaf(leaf, leaf_len, &sig_algo,
				     &sig_hash_algo);
	if (res) {
		EMSG("PAS auth: cannot determine signature algorithm: %#"PRIx32,
		     res);
		return res;
	}

	res = pas_meta_get_signed_region_copy(hs, &signed_copy, &signed_len);
	if (res)
		return res;

	res = pas_sig_verify_signature(sig_algo, sig_hash_algo, leaf,
				       leaf_len, signed_copy, signed_len,
				       hs->oem_sig, hs->oem_sig_size);
	TEE_Free(signed_copy);
	if (res) {
		EMSG("PAS auth: OEM signature verify failed: %#"PRIx32, res);
		return res;
	}

	return TEE_SUCCESS;
}

static TEE_Result get_arb_rollback_state(const struct pas_hash_segment_info *hs,
					 uint32_t pas_id,
					 struct pas_oem_metadata *meta,
					 uint32_t *dev_ver)
{
	enum pas_arb_fuse_bank bank = PAS_ARB_HLOS_FUSE_BANK;
	TEE_Result res = TEE_ERROR_GENERIC;

	res = pas_policy_expected_arb_bank(pas_id, &bank);
	if (res)
		return res;
	if (bank != PAS_ARB_HLOS_FUSE_BANK) {
		EMSG("PAS ARB: pas_id=%#"PRIx32" needs a dedicated fuse bank",
		     pas_id);
		return TEE_ERROR_NOT_SUPPORTED;
	}

	res = pas_meta_get(hs, meta);
	if (res) {
		EMSG("PAS ARB: bad or missing OEM metadata");
		return res;
	}

	return pas_fuse_get_pil_rollback_version(dev_ver);
}

TEE_Result pas_sig_auth_check_rollback(const struct pas_hash_segment_info *hs,
				       uint32_t pas_id,
				       enum pas_secboot_state secboot_state)
{
	struct pas_oem_metadata meta = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t dev_ver = 0;

	if (secboot_state == PAS_SECBOOT_OFF)
		return TEE_SUCCESS;

	res = get_arb_rollback_state(hs, pas_id, &meta, &dev_ver);
	if (res)
		return res;

	if (meta.anti_rollback < dev_ver) {
		EMSG("PAS ARB: image version %#"PRIx32" < device %#"PRIx32,
		     meta.anti_rollback, dev_ver);
		return TEE_ERROR_SECURITY;
	}

	return TEE_SUCCESS;
}

TEE_Result pas_sig_auth_commit_rollback(const struct pas_hash_segment_info *hs,
					uint32_t pas_id,
					enum pas_secboot_state secboot_state)
{
	struct pas_oem_metadata meta = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t dev_ver = 0;

	if (secboot_state == PAS_SECBOOT_OFF)
		return TEE_SUCCESS;

	res = get_arb_rollback_state(hs, pas_id, &meta, &dev_ver);
	if (res)
		return res;

	/* The floor may have moved since INIT_IMAGE checked this image */
	if (meta.anti_rollback < dev_ver) {
		EMSG("PAS ARB: image version %#"PRIx32" < device %#"PRIx32,
		     meta.anti_rollback, dev_ver);
		return TEE_ERROR_SECURITY;
	}

	/* Equal to the floor: nothing to advance */
	if (meta.anti_rollback == dev_ver)
		return TEE_SUCCESS;

	res = pas_fuse_blow_pil_rollback_version(meta.anti_rollback);
	if (res) {
		EMSG("PAS ARB: fuse advance to %#"PRIx32" failed: %#"PRIx32,
		     meta.anti_rollback, res);
		return res;
	}

	return TEE_SUCCESS;
}

TEE_Result pas_sig_auth_segment_hash_len(const struct pas_md_slot *slot,
					 uint32_t *segment_hash_len)
{
	uint32_t root_cert_sel = SECBOOT_DEFAULT_ROOT_CERT_SEL;
	TEE_Result res = TEE_ERROR_GENERIC;

	res = pas_meta_get_root_cert_sel(slot->meta_data,
					 slot->meta_data_size,
					 &root_cert_sel);
	if (res == TEE_ERROR_NO_DATA)
		root_cert_sel = SECBOOT_DEFAULT_ROOT_CERT_SEL;
	else if (res)
		return res;

	res = pas_fuse_get_segment_hash_len(root_cert_sel, segment_hash_len);
	if (res) {
		EMSG("PAS auth: segment hash size read failed: %#"PRIx32, res);
		return TEE_ERROR_NOT_SUPPORTED;
	}

	return TEE_SUCCESS;
}
