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

static TEE_Result check_sw_binding(const struct pas_mbn *mbn, uint32_t pas_id)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t expected = 0;
	uint32_t sw_id = 0;

	res = pas_policy_expected_swid(pas_id, &expected);
	if (res) {
		EMSG("PAS auth: no SW_ID binding for pas_id %#"PRIx32, pas_id);
		return res;
	}

	res = pas_meta_get_sw_id(mbn, &sw_id);
	if (res)
		return res;

	if (sw_id != expected) {
		EMSG("PAS auth: SW_ID got %#"PRIx32" want %#"PRIx32,
		     sw_id, expected);
		return TEE_ERROR_SECURITY;
	}

	return TEE_SUCCESS;
}

static TEE_Result check_oem_model_binding(const struct pas_mbn *mbn,
					  const struct pas_device_ids *ids)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t model_id = 0;
	uint32_t oem_id = 0;
	bool bound = false;

	res = pas_meta_is_oem_id_bound(mbn, &bound);
	if (res)
		return res;

	if (bound) {
		res = pas_meta_get_oem_id(mbn, &oem_id);
		if (res)
			return res;
	}

	if (bound && oem_id != ids->oem_id) {
		EMSG("PAS auth: OEM_ID got %#"PRIx32" want %#"PRIx32,
		     oem_id, ids->oem_id);
		return TEE_ERROR_SECURITY;
	}

	res = pas_meta_is_model_id_bound(mbn, &bound);
	if (res)
		return res;

	if (bound) {
		res = pas_meta_get_model_id(mbn, &model_id);
		if (res)
			return res;
	}

	if (bound && model_id != ids->model_id) {
		EMSG("PAS auth: MODEL_ID got %#"PRIx32" want %#"PRIx32,
		     model_id, ids->model_id);
		return TEE_ERROR_SECURITY;
	}

	return TEE_SUCCESS;
}

static TEE_Result check_jtag_binding(const struct pas_mbn *mbn,
				     const struct pas_device_ids *ids)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t hw_id = 0;
	bool bound = false;

	res = pas_meta_is_jtag_id_bound(mbn, &bound);
	if (res)
		return res;

	if (!bound)
		return TEE_SUCCESS;

	res = pas_meta_get_hw_id(mbn, &hw_id);
	if (res)
		return res;

	if (hw_id == ids->jtag_id)
		return TEE_SUCCESS;

	EMSG("PAS auth: HW_ID got %#"PRIx32" want %#"PRIx32, hw_id,
	     ids->jtag_id);
	return TEE_ERROR_SECURITY;
}

static TEE_Result check_serial_binding(const struct pas_mbn *mbn,
				       const struct pas_device_ids *ids,
				       bool use_serial_num_override)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	bool matches = false;
	bool bound = false;

	res = pas_meta_is_serial_bound(mbn, &bound);
	if (res)
		return res;

	if (!bound && !use_serial_num_override)
		return TEE_SUCCESS;

	if (!ids->serial_num) {
		EMSG("PAS auth: serial binding required, no fused serial");
		return TEE_ERROR_SECURITY;
	}

	res = pas_meta_serial_num_matches(mbn, ids->serial_num, &matches);
	if (res)
		return res;

	if (matches)
		return TEE_SUCCESS;

	EMSG("PAS auth: serial number %#"PRIx32" not in metadata allow-list",
	     ids->serial_num);
	return TEE_ERROR_SECURITY;
}

static TEE_Result check_soc_vers_binding(const struct pas_mbn *mbn)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t fam_dev = 0;
	bool matches = false;
	bool bound = false;

	res = pas_meta_is_soc_version_bound(mbn, &bound);
	if (res)
		return res;

	if (!bound)
		return TEE_SUCCESS;

	res = pas_fuse_get_soc_hw_version(&fam_dev);
	if (res)
		return res;

	res = pas_meta_soc_version_matches(mbn, fam_dev, &matches);
	if (res)
		return res;

	if (matches)
		return TEE_SUCCESS;

	EMSG("PAS auth: SOC_HW_VERSION %#"PRIx32" not in metadata allow-list",
	     fam_dev);
	return TEE_ERROR_SECURITY;
}

static TEE_Result check_hw_binding(const struct pas_mbn *mbn)
{
	struct pas_fuse_hw_binding_info info = { };
	TEE_Result res = TEE_ERROR_GENERIC;

	res = pas_meta_validate_options(mbn);
	if (res)
		return res;

	res = pas_fuse_get_hw_binding_info(&info);
	if (res)
		return res;

	res = check_oem_model_binding(mbn, &info.ids);
	if (res)
		return res;

	res = check_jtag_binding(mbn, &info.ids);
	if (res)
		return res;

	res = check_serial_binding(mbn, &info.ids,
				   info.use_serial_num_override);
	if (res)
		return res;

	return check_soc_vers_binding(mbn);
}

static TEE_Result verify_oem_signature(const struct pas_mbn *hs,
				       uint32_t pas_id,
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
	uint32_t root_cert_sel = SECBOOT_DEFAULT_ROOT_CERT_SEL;
	uint32_t sig_algo = 0;
	uint32_t sel = 0;
	size_t signed_len = 0;
	size_t roots_len = 0;
	size_t leaf_len = 0;

	if (!hs->oem_certs || !hs->oem_sig || !hs->signed_region) {
		EMSG("PAS auth: metadata is not OEM-signed");
		return TEE_ERROR_SECURITY;
	}

	if (pas_meta_get_oem_root_cert_sel(hs, &sel) == TEE_SUCCESS)
		root_cert_sel = sel;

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

	res = pas_meta_validate_version(hs);
	if (res == TEE_ERROR_NO_DATA) {
		res = TEE_ERROR_SECURITY;
		EMSG("PAS auth: bad or missing OEM metadata");
		return res;
	}
	if (res == TEE_ERROR_BAD_FORMAT) {
		EMSG("PAS auth: bad or missing OEM metadata");
		return res;
	}
	if (res)
		return res;

	res = check_sw_binding(hs, pas_id);
	if (res)
		return res;

	res = check_hw_binding(hs);
	if (res)
		return res;

	res = pas_sig_algo_from_leaf(leaf, leaf_len, &sig_algo,
				     &sig_hash_algo);
	if (res) {
		EMSG("PAS auth: cannot determine signature algorithm: %#"PRIx32,
		     res);
		return res;
	}

	res = pas_mbn_get_signed_data(hs, &signed_copy, &signed_len);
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

/*
 * Where the anti-rollback version of an image is kept. There is one store per
 * kind of backing, selected per image by get_rollback_store(), so that the
 * check and the commit do not depend on which one is in use.
 */
struct pas_arb_state {
	/* SW_ID the version is kept for, where the store is keyed by it */
	uint32_t sw_id;
	/* Version of the image being loaded */
	uint32_t image_ver;
	/* Version the device will not go below */
	uint32_t dev_ver;
	/* False if the store tracks no version for the image */
	bool valid;
};

struct pas_arb_store {
	/* DIAG: name of the store, for the diagnostic log */
	const char *name;
	/* Read the version of the image and the one held by the device */
	TEE_Result (*get_state)(const struct pas_mbn *hs, uint32_t pas_id,
				struct pas_arb_state *state);
	/* Raise the version held by the device to that of the image */
	TEE_Result (*advance)(const struct pas_arb_state *state);
};

/* Shared PIL counter, one version for all the images */
static TEE_Result hlos_get_state(const struct pas_mbn *hs, uint32_t pas_id,
				 struct pas_arb_state *state)
{
	enum pas_arb_fuse_bank bank = PIL_HLOS_FUSE_BANK;
	TEE_Result res = TEE_ERROR_GENERIC;

	res = pas_policy_expected_arb_bank(pas_id, &bank);
	if (res)
		return res;
	if (bank != PIL_HLOS_FUSE_BANK) {
		EMSG("PAS ARB: pas_id=%#"PRIx32" needs a dedicated fuse bank",
		     pas_id);
		return TEE_ERROR_NOT_SUPPORTED;
	}

	res = pas_meta_get_anti_rollback(hs, &state->image_ver);
	if (res) {
		EMSG("PAS ARB: bad or missing OEM metadata");
		return res;
	}

	state->valid = true;

	return pas_fuse_get_pil_rollback_version(&state->dev_ver);
}

static TEE_Result hlos_advance(const struct pas_arb_state *state)
{
	return pas_fuse_blow_pil_rollback_version(state->image_ver);
}

/*
 * Kept by TME, per SW_ID rather than in a shared counter. TME advances the
 * version on its own, from the image that was authenticated.
 */
static TEE_Result tme_get_state(const struct pas_mbn *hs,
				uint32_t pas_id __unused,
				struct pas_arb_state *state)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	res = pas_meta_get_anti_rollback(hs, &state->image_ver);
	if (res) {
		EMSG("PAS ARB: bad or missing OEM metadata");
		return res;
	}

	res = pas_meta_get_sw_id(hs, &state->sw_id);
	if (res) {
		EMSG("PAS ARB: bad or missing OEM metadata");
		return res;
	}

	return pas_fuse_get_arb_version(state->sw_id, &state->dev_ver,
					&state->valid);
}

static TEE_Result tme_advance(const struct pas_arb_state *state __unused)
{
	return pas_fuse_update_rollback_version();
}

/*
 * Fuse bank of the image's own, selected by its SW_ID from the policy. The
 * version is kept in the row the platform maps that SW_ID to, which several
 * images may share. It does not apply to an image that has no row, or if the
 * device has image anti-rollback turned off.
 */
static TEE_Result sep_bank_get_state(const struct pas_mbn *hs, uint32_t pas_id,
				     struct pas_arb_state *state)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	res = pas_policy_expected_swid(pas_id, &state->sw_id);
	if (res)
		return res;

	res = pas_meta_get_anti_rollback(hs, &state->image_ver);
	if (res) {
		EMSG("PAS ARB: bad or missing OEM metadata");
		return res;
	}

	return pas_fuse_get_image_arb_version(state->sw_id, &state->dev_ver,
					      &state->valid);
}

static TEE_Result sep_bank_advance(const struct pas_arb_state *state)
{
	return pas_fuse_blow_image_arb_version(state->sw_id,
					       state->image_ver);
}

static const struct pas_arb_store hlos_store = {
	.name = "shared counter",
	.get_state = hlos_get_state,
	.advance = hlos_advance,
};

static const struct pas_arb_store tme_store = {
	.name = "TME",
	.get_state = tme_get_state,
	.advance = tme_advance,
};

static const struct pas_arb_store sep_bank_store = {
	.name = "separate bank",
	.get_state = sep_bank_get_state,
	.advance = sep_bank_advance,
};

/*
 * DIAG: temporary diagnostic, remove before committing. Logged with EMSG as
 * the TA log level only shows errors by default.
 */
static void arb_diag(const char *tag, const struct pas_mbn *hs,
		     uint32_t pas_id, const struct pas_arb_store *store,
		     const struct pas_arb_state *state, TEE_Result res)
{
	enum pas_arb_fuse_bank bank = PIL_HLOS_FUSE_BANK;
	uint32_t meta_sw_id = 0;
	uint32_t pol_sw_id = 0;

	(void)pas_meta_get_sw_id(hs, &meta_sw_id);
	(void)pas_policy_expected_swid(pas_id, &pol_sw_id);
	(void)pas_policy_expected_arb_bank(pas_id, &bank);

	EMSG("DIAG PAS ARB %s: pas_id=%#"PRIx32" store=%s get_state=%#"PRIx32
	     " meta_sw_id=%#"PRIx32" policy_sw_id=%#"PRIx32" bank=%d"
	     " image=%#"PRIx32" dev=%#"PRIx32" valid=%d",
	     tag, pas_id, store->name, res, meta_sw_id, pol_sw_id, (int)bank,
	     state->image_ver, state->dev_ver, (int)state->valid);
}

/*
 * The store of the image: the fuse bank of its own if the policy gives it one
 * and the platform supports that, otherwise TME if the platform keeps the
 * versions there, otherwise the shared PIL counter.
 */
static TEE_Result get_rollback_store(uint32_t pas_id,
				     const struct pas_arb_store **store)
{
	enum pas_arb_fuse_bank bank = PIL_HLOS_FUSE_BANK;
	TEE_Result res = TEE_ERROR_GENERIC;

	if (IS_ENABLED(CFG_QCOM_PAS_ARB_SEP_BANK)) {
		res = pas_policy_expected_arb_bank(pas_id, &bank);
		if (res)
			return res;
		if (bank == PIL_SEPARATE_FUSE_BANK) {
			*store = &sep_bank_store;
			return TEE_SUCCESS;
		}
	}

	if (IS_ENABLED(CFG_QCOM_PAS_ARB_TME))
		*store = &tme_store;
	else
		*store = &hlos_store;

	return TEE_SUCCESS;
}

static TEE_Result check_anti_rollback(const struct pas_mbn *hs,
				      uint32_t pas_id)
{
	const struct pas_arb_store *store = NULL;
	struct pas_arb_state state = { };
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!IS_ENABLED(CFG_QCOM_PAS_ARB))
		return TEE_SUCCESS;

	res = get_rollback_store(pas_id, &store);
	if (res)
		return res;

	res = store->get_state(hs, pas_id, &state);
	arb_diag("check", hs, pas_id, store, &state, res); /* DIAG */
	if (res)
		return res;

	if (!state.valid)
		return TEE_SUCCESS;

	if (state.image_ver < state.dev_ver) {
		EMSG("PAS ARB: image version %#"PRIx32" < device %#"PRIx32,
		     state.image_ver, state.dev_ver);
		return TEE_ERROR_SECURITY;
	}

	return TEE_SUCCESS;
}

TEE_Result pas_sig_auth_commit_rollback(const struct pas_mbn *hs,
					uint32_t pas_id,
					enum pas_secboot_state secboot_state)
{
	const struct pas_arb_store *store = NULL;
	struct pas_arb_state state = { };
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!IS_ENABLED(CFG_QCOM_PAS_ARB))
		return TEE_SUCCESS;

	if (secboot_state == PAS_SECBOOT_OFF)
		return TEE_SUCCESS;

	res = get_rollback_store(pas_id, &store);
	if (res)
		return res;

	res = store->get_state(hs, pas_id, &state);
	arb_diag("commit", hs, pas_id, store, &state, res); /* DIAG */
	if (res)
		return res;

	if (!state.valid)
		return TEE_SUCCESS;

	/* The floor may have moved since INIT_IMAGE checked this image */
	if (state.image_ver < state.dev_ver) {
		EMSG("PAS ARB: image version %#"PRIx32" < device %#"PRIx32,
		     state.image_ver, state.dev_ver);
		return TEE_ERROR_SECURITY;
	}

	/* Equal to the floor: nothing to advance */
	if (state.image_ver == state.dev_ver)
		return TEE_SUCCESS;

	res = store->advance(&state);
	if (res)
		EMSG("PAS ARB: advance to %#"PRIx32" failed: %#"PRIx32,
		     state.image_ver, res);

	return res;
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

TEE_Result pas_sig_auth_verify_image(const struct pas_mbn *hs,
				     const uint8_t *meta_data,
				     size_t meta_data_size,
				     uint32_t pas_id,
				     uint32_t segment_hash_len,
				     const uint8_t *anchor)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	if (hs->uie_encrypted) {
		EMSG("PAS auth: UIE image encryption not supported");
		return TEE_ERROR_NOT_SUPPORTED;
	}

	if (hs->qc_certs || hs->qc_sig) {
		EMSG("PAS auth: QC-countersigned images are not supported");
		return TEE_ERROR_NOT_SUPPORTED;
	}

	res = verify_oem_signature(hs, pas_id, anchor);
	if (res)
		return res;

	res = pas_meta_verify_elf_headers_hash(meta_data, meta_data_size,
					       hs->hash_table,
					       segment_hash_len);
	if (res)
		return res;

	return check_anti_rollback(hs, pas_id);
}
