// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <auth/pas_fuse.h>
#include <auth/pas_mbn.h>
#include <auth/pas_meta.h>
#include <auth/pas_policy.h>
#include <elf32.h>
#include <elf64.h>
#include <stddef.h>
#include <string.h>
#include <string_ext.h>
#include <tee_internal_api.h>
#include <utee_defines.h>
#include <util.h>

#define SECBOOT_METADATA_MAJOR_V0	0U
#define SECBOOT_METADATA_MAJOR_V1	1U
#define SECBOOT_METADATA_MINOR		0U
#define SECBOOT_META_OEM_INDEPENDENT_ID	0x0001U

TEE_Result pas_meta_get_root_cert_sel(const uint8_t *meta_data,
				      size_t meta_data_size,
				      uint32_t *root_cert_sel)
{
	struct pas_mbn_header_v6 header = { };
	TEE_Result res = TEE_ERROR_GENERIC;
	const uint8_t *oem_meta = NULL;
	const uint8_t *qc_meta = NULL;
	const uint8_t *segment = NULL;
	size_t oem_metadata_size = 0;
	size_t qc_metadata_size = 0;
	size_t segment_size = 0;
	uint32_t version = 0;
	size_t hdr_size = 0;
	size_t offset = 0;

	if (!meta_data || !meta_data_size || !root_cert_sel)
		return TEE_ERROR_BAD_PARAMETERS;

	res = pas_mbn_get_hash_segment(meta_data, meta_data_size, &segment,
				       &segment_size);
	if (res)
		return res;

	if (segment_size < sizeof(header))
		return TEE_ERROR_BAD_FORMAT;

	memcpy(&header, segment, sizeof(header));
	version = header.version;
	if (version != PAS_MBN_VERSION_6) {
		EMSG("PAS auth: unsupported MBN version %#"PRIx32, version);
		return TEE_ERROR_BAD_FORMAT;
	}

	hdr_size = sizeof(header);
	if (segment_size < hdr_size)
		return TEE_ERROR_BAD_FORMAT;

	offset = hdr_size;
	res = pas_mbn_get_region(segment, segment_size, &offset,
				 header.qc_metadata_size, &qc_meta,
				 &qc_metadata_size);
	if (res)
		return res;

	res = pas_mbn_get_region(segment, segment_size, &offset,
				 header.oem_metadata_size, &oem_meta,
				 &oem_metadata_size);
	if (res)
		return res;

	if (!oem_meta)
		return TEE_ERROR_NO_DATA;

	if (oem_metadata_size != sizeof(struct pas_oem_metadata))
		return TEE_ERROR_BAD_FORMAT;

	memcpy(root_cert_sel, oem_meta +
	       offsetof(struct pas_oem_metadata, root_cert_sel),
	       sizeof(*root_cert_sel));

	return TEE_SUCCESS;
}

TEE_Result pas_meta_verify_elf_headers_hash(const uint8_t *meta_data,
					    size_t meta_data_size,
					    const uint8_t *hash_table,
					    uint32_t hash_len)
{
	uint8_t digest[TEE_SHA384_HASH_SIZE] = { };
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	TEE_Result res = TEE_ERROR_GENERIC;
	size_t digest_len = sizeof(digest);
	size_t phdr_entry_len = 0;
	size_t elf_hdr_len = 0;
	size_t phdr_count = 0;
	size_t hdr_len = 0;
	uint32_t algo = 0;

	if (!meta_data || !meta_data_size || !hash_table)
		return TEE_ERROR_BAD_PARAMETERS;

	switch (hash_len) {
	case TEE_SHA256_HASH_SIZE:
		algo = TEE_ALG_SHA256;
		break;
	case TEE_SHA384_HASH_SIZE:
		algo = TEE_ALG_SHA384;
		break;
	default:
		return TEE_ERROR_NOT_SUPPORTED;
	}

	if (meta_data_size < EI_NIDENT)
		return TEE_ERROR_BAD_FORMAT;

	if (meta_data[EI_MAG0] != ELFMAG0 || meta_data[EI_MAG1] != ELFMAG1 ||
	    meta_data[EI_MAG2] != ELFMAG2 || meta_data[EI_MAG3] != ELFMAG3)
		return TEE_ERROR_BAD_FORMAT;

	if (meta_data[EI_CLASS] == ELFCLASS64) {
		const Elf64_Ehdr *ehdr = (const void *)meta_data;

		if (meta_data_size < sizeof(*ehdr))
			return TEE_ERROR_BAD_FORMAT;
		elf_hdr_len = ehdr->e_ehsize;
		phdr_entry_len = ehdr->e_phentsize;
		phdr_count = ehdr->e_phnum;
	} else if (meta_data[EI_CLASS] == ELFCLASS32) {
		const Elf32_Ehdr *ehdr = (const void *)meta_data;

		if (meta_data_size < sizeof(*ehdr))
			return TEE_ERROR_BAD_FORMAT;
		elf_hdr_len = ehdr->e_ehsize;
		phdr_entry_len = ehdr->e_phentsize;
		phdr_count = ehdr->e_phnum;
	} else {
		return TEE_ERROR_BAD_FORMAT;
	}

	if (MUL_OVERFLOW(phdr_entry_len, phdr_count, &hdr_len) ||
	    ADD_OVERFLOW(hdr_len, elf_hdr_len, &hdr_len) ||
	    hdr_len > meta_data_size)
		return TEE_ERROR_BAD_FORMAT;

	res = TEE_AllocateOperation(&op, algo, TEE_MODE_DIGEST, 0);
	if (res != TEE_SUCCESS)
		return res;

	res = TEE_DigestDoFinal(op, meta_data, hdr_len, digest, &digest_len);
	if (res != TEE_SUCCESS)
		goto out;

	if (digest_len != hash_len ||
	    consttime_memcmp(digest, hash_table, hash_len) != 0)
		res = TEE_ERROR_SECURITY;
	else
		res = TEE_SUCCESS;
out:
	TEE_FreeOperation(op);
	memzero_explicit(digest, sizeof(digest));

	return res;
}

TEE_Result pas_meta_get(const struct pas_hash_segment_info *hs,
			struct pas_oem_metadata *meta)
{
	const uint8_t *m = NULL;

	if (!hs || !meta)
		return TEE_ERROR_BAD_PARAMETERS;

	if (!hs->oem_meta || !hs->oem_meta_size)
		return TEE_ERROR_NO_DATA;

	if (hs->oem_meta_size != sizeof(struct pas_oem_metadata))
		return TEE_ERROR_BAD_FORMAT;

	m = hs->oem_meta;
	memcpy(meta, m, sizeof(*meta));

	return TEE_SUCCESS;
}

static void mask_meta_block(uint8_t *copy, size_t copy_len,
			    const uint8_t *block, size_t block_len,
			    const uint8_t *base)
{
	size_t off = 0;

	if (!block || !block_len)
		return;

	off = (size_t)(block - base);
	if (off < copy_len && block_len <= copy_len - off)
		memset(copy + off, 0, block_len);
}

static void zero_field(uint8_t *copy, size_t copy_len, size_t off)
{
	if (off + sizeof(uint32_t) <= copy_len)
		memset(copy + off, 0, sizeof(uint32_t));
}

TEE_Result
pas_meta_get_signed_region_copy(const struct pas_hash_segment_info *hs,
				uint8_t **out, size_t *out_len)
{
	uint8_t *copy = NULL;

	if (!hs || !hs->signed_region || !hs->signed_region_size || !out ||
	    !out_len)
		return TEE_ERROR_BAD_PARAMETERS;

	copy = TEE_Malloc(hs->signed_region_size, TEE_MALLOC_FILL_ZERO);
	if (!copy)
		return TEE_ERROR_OUT_OF_MEMORY;

	memcpy(copy, hs->signed_region, hs->signed_region_size);

	zero_field(copy, hs->signed_region_size,
		   offsetof(struct pas_mbn_header_v6, qc_signature_size));
	zero_field(copy, hs->signed_region_size,
		   offsetof(struct pas_mbn_header_v6, qc_cert_chain_size));
	mask_meta_block(copy, hs->signed_region_size, hs->qc_meta,
			hs->qc_meta_size, hs->signed_region);

	*out = copy;
	*out_len = hs->signed_region_size;

	return TEE_SUCCESS;
}

static TEE_Result check_metadata_version(const struct pas_oem_metadata *meta)
{
	if ((meta->major == SECBOOT_METADATA_MAJOR_V0 ||
	     meta->major == SECBOOT_METADATA_MAJOR_V1) &&
	    meta->minor == SECBOOT_METADATA_MINOR)
		return TEE_SUCCESS;

	EMSG("PAS auth: unsupported metadata version %#"PRIx32".%#"PRIx32,
	     meta->major, meta->minor);
	return TEE_ERROR_SECURITY;
}

static TEE_Result check_sw_binding(const struct pas_oem_metadata *meta,
				   uint32_t pas_id)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t expected = 0;

	res = pas_policy_expected_swid(pas_id, &expected);
	if (res) {
		EMSG("PAS auth: no SW_ID binding for pas_id %#"PRIx32, pas_id);
		return res;
	}

	if (meta->sw_id != expected) {
		EMSG("PAS auth: SW_ID got %#"PRIx32" want %#"PRIx32,
		     meta->sw_id, expected);
		return TEE_ERROR_SECURITY;
	}

	return TEE_SUCCESS;
}

static uint32_t pas_meta_option(uint32_t flags, uint32_t shift)
{
	return (flags >> shift) & PAS_META_OPTION_MASK;
}

static bool pas_meta_option_sn_gated(uint32_t flags, uint32_t shift)
{
	return pas_meta_option(flags, shift) == PAS_META_OPTION_ENABLE_SN;
}

static TEE_Result check_metadata_options(const struct pas_oem_metadata *meta)
{
	if (pas_meta_option(meta->flags,
			    PAS_META_FLAG_ROOT_REVOKE_ACTIVATE_SHIFT) <=
	    PAS_META_OPTION_MAX &&
	    pas_meta_option(meta->flags, PAS_META_FLAG_UIE_KEY_SWITCH_SHIFT) <=
	    PAS_META_OPTION_MAX &&
	    pas_meta_option(meta->flags, PAS_META_FLAG_DEBUG_SHIFT) <=
	    PAS_META_OPTION_MAX)
		return TEE_SUCCESS;

	EMSG("PAS auth: reserved metadata option value, flags=%#"PRIx32,
	     meta->flags);
	return TEE_ERROR_SECURITY;
}

static TEE_Result check_independent_ids(const struct pas_oem_metadata *meta)
{
	if (meta->oem_id != SECBOOT_META_OEM_INDEPENDENT_ID) {
		EMSG("PAS auth: OEM_ID got %#"PRIx32" want %#x",
		     meta->oem_id, SECBOOT_META_OEM_INDEPENDENT_ID);
		return TEE_ERROR_SECURITY;
	}

	if (meta->model_id) {
		EMSG("PAS auth: MODEL_ID got %#"PRIx32" want 0",
		     meta->model_id);
		return TEE_ERROR_SECURITY;
	}

	return TEE_SUCCESS;
}

static TEE_Result check_oem_model_binding(const struct pas_oem_metadata *meta,
					  const struct pas_device_ids *ids)
{
	bool oem_independent = meta->flags &
				BIT32(PAS_META_FLAG_OEM_ID_INDEPENDENT);
	bool model_independent = false;

	/*
	 * v0 metadata has no MODEL_ID_INDEPENDENT bit: OEM_ID_INDEPENDENT
	 * covers both IDs, which then hold fixed values, not the device's.
	 */
	if (meta->major == SECBOOT_METADATA_MAJOR_V0) {
		if (oem_independent)
			return check_independent_ids(meta);
	} else {
		model_independent = meta->flags &
				    BIT32(PAS_META_FLAG_MODEL_ID_INDEPENDENT);
	}

	if (!oem_independent && meta->oem_id != ids->oem_id) {
		EMSG("PAS auth: OEM_ID got %#"PRIx32" want %#"PRIx32,
		     meta->oem_id, ids->oem_id);
		return TEE_ERROR_SECURITY;
	}

	if (!model_independent && meta->model_id != ids->model_id) {
		EMSG("PAS auth: MODEL_ID got %#"PRIx32" want %#"PRIx32,
		     meta->model_id, ids->model_id);
		return TEE_ERROR_SECURITY;
	}

	return TEE_SUCCESS;
}

/*
 * v0 metadata is bound to the SoC version when it says so and to the JTAG ID
 * otherwise; v1 metadata has a flag for each binding.
 */
static bool uses_jtag_id(const struct pas_oem_metadata *meta)
{
	if (meta->major == SECBOOT_METADATA_MAJOR_V0)
		return !(meta->flags &
			 BIT32(PAS_META_FLAG_IN_USE_SOC_HW_VERSION));

	return meta->flags & BIT32(PAS_META_FLAG_IN_USE_JTAG_ID);
}

static TEE_Result check_jtag_binding(const struct pas_oem_metadata *meta,
				     const struct pas_device_ids *ids)
{
	if (!uses_jtag_id(meta))
		return TEE_SUCCESS;

	if (meta->hw_id == ids->jtag_id)
		return TEE_SUCCESS;

	EMSG("PAS auth: HW_ID got %#"PRIx32" want %#"PRIx32, meta->hw_id,
	     ids->jtag_id);
	return TEE_ERROR_SECURITY;
}

static TEE_Result check_serial_binding(const struct pas_oem_metadata *meta,
				       const struct pas_device_ids *ids,
				       bool use_serial_num_override)
{
	static const uint32_t sn_gated_shifts[] = {
		PAS_META_FLAG_DEBUG_SHIFT,
		PAS_META_FLAG_ROOT_REVOKE_ACTIVATE_SHIFT,
		PAS_META_FLAG_UIE_KEY_SWITCH_SHIFT,
	};
	bool sn_gated = false;
	size_t i = 0;

	for (i = 0; i < ARRAY_SIZE(sn_gated_shifts); i++) {
		if (pas_meta_option_sn_gated(meta->flags, sn_gated_shifts[i])) {
			sn_gated = true;
			break;
		}
	}

	if (!(meta->flags & BIT32(PAS_META_FLAG_USE_SERIAL_NUMBER)) &&
	    !use_serial_num_override && !sn_gated)
		return TEE_SUCCESS;

	if (!ids->serial_num) {
		EMSG("PAS auth: serial binding required, no fused serial");
		return TEE_ERROR_SECURITY;
	}

	for (i = 0; i < ARRAY_SIZE(meta->serial_num); i++) {
		if (meta->serial_num[i] &&
		    meta->serial_num[i] == ids->serial_num)
			return TEE_SUCCESS;
	}

	EMSG("PAS auth: serial number %#"PRIx32" not in metadata allow-list",
	     ids->serial_num);
	return TEE_ERROR_SECURITY;
}

static TEE_Result check_soc_vers_binding(const struct pas_oem_metadata *meta)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t fam_dev = 0;
	size_t i = 0;

	if (!(meta->flags & BIT32(PAS_META_FLAG_IN_USE_SOC_HW_VERSION)))
		return TEE_SUCCESS;

	res = pas_fuse_get_soc_hw_version(&fam_dev);
	if (res)
		return res;

	for (i = 0; i < ARRAY_SIZE(meta->soc_vers); i++) {
		if (meta->soc_vers[i] == fam_dev)
			return TEE_SUCCESS;
	}

	EMSG("PAS auth: SOC_HW_VERSION %#"PRIx32" not in metadata allow-list",
	     fam_dev);
	return TEE_ERROR_SECURITY;
}

static TEE_Result check_hw_binding(const struct pas_oem_metadata *meta)
{
	struct pas_fuse_hw_binding_info info = { };
	TEE_Result res = TEE_ERROR_GENERIC;

	res = check_metadata_options(meta);
	if (res)
		return res;

	res = pas_fuse_get_hw_binding_info(&info);
	if (res)
		return res;

	res = check_oem_model_binding(meta, &info.ids);
	if (res)
		return res;

	res = check_jtag_binding(meta, &info.ids);
	if (res)
		return res;

	res = check_serial_binding(meta, &info.ids,
				   info.use_serial_num_override);
	if (res)
		return res;

	return check_soc_vers_binding(meta);
}

/*
 * Version 1.0 metadata may leave out both hardware bindings, which would let
 * the image load on any chip. Only TZ apps may be signed that way, and PAS
 * does not load any.
 */
static TEE_Result check_hw_independence(const struct pas_oem_metadata *meta)
{
	const uint32_t hw_bindings =
		BIT32(PAS_META_FLAG_IN_USE_SOC_HW_VERSION) |
		BIT32(PAS_META_FLAG_IN_USE_JTAG_ID);

	if (meta->major != SECBOOT_METADATA_MAJOR_V1 ||
	    meta->minor != SECBOOT_METADATA_MINOR ||
	    (meta->flags & hw_bindings))
		return TEE_SUCCESS;

	EMSG("PAS auth: hardware independent metadata, flags=%#"PRIx32,
	     meta->flags);
	return TEE_ERROR_SECURITY;
}

TEE_Result pas_meta_check(const struct pas_hash_segment_info *hs,
			  uint32_t pas_id,
			  enum pas_secboot_state secboot_state,
			  struct pas_oem_metadata *meta)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	if (hs->uie_encrypted) {
		EMSG("PAS auth: UIE image encryption not supported");
		return TEE_ERROR_NOT_SUPPORTED;
	}

	if (hs->qc_certs || hs->qc_sig || hs->qc_meta) {
		EMSG("PAS auth: QC-countersigned images are not supported");
		return TEE_ERROR_NOT_SUPPORTED;
	}

	if (!hs->oem_certs || !hs->oem_sig || !hs->signed_region) {
		EMSG("PAS auth: metadata is not OEM-signed");
		return TEE_ERROR_SECURITY;
	}

	res = pas_meta_get(hs, meta);
	if (res == TEE_ERROR_NO_DATA)
		res = TEE_ERROR_SECURITY;
	if (res) {
		EMSG("PAS auth: bad or missing OEM metadata");
		return res;
	}

	res = check_hw_independence(meta);
	if (res)
		return res;

	/* A non-secure device does not refuse an image over these checks. */
	if (secboot_state == PAS_SECBOOT_OFF)
		return TEE_SUCCESS;

	res = check_metadata_version(meta);
	if (res)
		return res;

	res = check_sw_binding(meta, pas_id);
	if (res)
		return res;

	return check_hw_binding(meta);
}
