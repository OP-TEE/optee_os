// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <config.h>
#include <drivers/qcom/qfprom/qfprom.h>
#include <drivers/qcom/secboot/secboot.h>
#include <drivers/qcom/tme/tme_intf.h>
#include <inttypes.h>
#include <kernel/pseudo_ta.h>
#include <kernel/ts_manager.h>
#include <pta_qcom_fuse.h>
#include <string.h>
#include <tee_api_types.h>
#include <trace.h>

#define TA_PAS_UUID { 0xcff7d191, 0x7ca0, 0x4784, \
		{ 0xaf, 0x13, 0x48, 0x22, 0x3b, 0x9a, 0x4f, 0xbe} }

#define PTA_NAME "qcom_fuse.pta"

static TEE_Result get_secboot_state(uint32_t param_types,
				    TEE_Param params[TEE_NUM_PARAMS])
{
	const uint32_t exp_pt = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_OUTPUT,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE);
	TEE_Result res = TEE_ERROR_GENERIC;
	bool en = false;

	if (param_types != exp_pt)
		return TEE_ERROR_BAD_PARAMETERS;

	res = qcom_secboot_is_enabled(&en);
	if (res)
		return res;

	params[0].value.a = en;

	return TEE_SUCCESS;
}

static TEE_Result get_root_of_trust(uint32_t param_types,
				    TEE_Param params[TEE_NUM_PARAMS])
{
	const uint32_t exp_pt = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_OUTPUT,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE);

	if (param_types != exp_pt)
		return TEE_ERROR_BAD_PARAMETERS;

	if (params[0].memref.size < PTA_QCOM_FUSE_ROOT_OF_TRUST_SIZE) {
		params[0].memref.size = PTA_QCOM_FUSE_ROOT_OF_TRUST_SIZE;
		return TEE_ERROR_SHORT_BUFFER;
	}

	params[0].memref.size = PTA_QCOM_FUSE_ROOT_OF_TRUST_SIZE;

	return qcom_secboot_get_root_of_trust(params[0].memref.buffer,
					      PTA_QCOM_FUSE_ROOT_OF_TRUST_SIZE);
}

static TEE_Result get_device_ids(uint32_t param_types,
				 TEE_Param params[TEE_NUM_PARAMS])
{
	const uint32_t exp_pt = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_OUTPUT,
						TEE_PARAM_TYPE_VALUE_OUTPUT,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE);
	struct qcom_secboot_device_ids ids = { };
	TEE_Result res = TEE_ERROR_GENERIC;

	if (param_types != exp_pt)
		return TEE_ERROR_BAD_PARAMETERS;

	res = qcom_secboot_get_device_ids(&ids);
	if (res)
		return res;

	params[0].value.a = ids.oem_id;
	params[0].value.b = ids.model_id;
	params[1].value.a = ids.jtag_id;
	params[1].value.b = ids.serial_num;

	return TEE_SUCCESS;
}

static TEE_Result get_soc_hw_version(uint32_t param_types,
				     TEE_Param params[TEE_NUM_PARAMS])
{
	const uint32_t exp_pt = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_OUTPUT,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE);
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t fam_dev = 0;

	if (param_types != exp_pt)
		return TEE_ERROR_BAD_PARAMETERS;

	res = qcom_secboot_get_soc_hw_version(&fam_dev);
	if (res)
		return res;

	params[0].value.a = fam_dev;
	return TEE_SUCCESS;
}

static TEE_Result get_segment_hash_len(uint32_t param_types,
				       TEE_Param params[TEE_NUM_PARAMS])
{
	const uint32_t exp_pt = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INOUT,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE);
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t hash_len = 0;

	if (param_types != exp_pt)
		return TEE_ERROR_BAD_PARAMETERS;

	res = qcom_secboot_get_segment_hash_len(params[0].value.a,
						&hash_len);
	if (res)
		return res;

	params[0].value.b = hash_len;
	return TEE_SUCCESS;
}

static TEE_Result get_eku_enforcement_en(uint32_t param_types,
					 TEE_Param params[TEE_NUM_PARAMS])
{
	const uint32_t exp_pt = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_OUTPUT,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE);
	TEE_Result res = TEE_ERROR_GENERIC;
	bool en = false;

	if (param_types != exp_pt)
		return TEE_ERROR_BAD_PARAMETERS;

	res = qcom_secboot_get_eku_enforcement_en(&en);
	if (res)
		return res;

	params[0].value.a = en;

	return TEE_SUCCESS;
}

static TEE_Result get_use_serial_num(uint32_t param_types,
				     TEE_Param params[TEE_NUM_PARAMS])
{
	const uint32_t exp_pt = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_OUTPUT,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE);
	TEE_Result res = TEE_ERROR_GENERIC;
	bool en = false;

	if (param_types != exp_pt)
		return TEE_ERROR_BAD_PARAMETERS;

	res = qcom_secboot_is_use_serial_num_enabled(&en);
	if (res)
		return res;

	params[0].value.a = en;

	return TEE_SUCCESS;
}

static TEE_Result get_pil_rollback_version(uint32_t param_types,
					   TEE_Param params[TEE_NUM_PARAMS])
{
	const uint32_t exp_pt = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_OUTPUT,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE);
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t version = 0;

	if (param_types != exp_pt)
		return TEE_ERROR_BAD_PARAMETERS;

	res = qcom_secboot_get_pil_rollback_version(&version);
	if (res)
		return res;

	params[0].value.a = version;
	return TEE_SUCCESS;
}

static TEE_Result blow_pil_rollback_version(uint32_t param_types,
					    TEE_Param params[TEE_NUM_PARAMS])
{
	const uint32_t exp_pt = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE);

	if (param_types != exp_pt)
		return TEE_ERROR_BAD_PARAMETERS;

	return qcom_secboot_blow_pil_rollback_version(params[0].value.a);
}

static TEE_Result get_mrc_info(uint32_t param_types,
			       TEE_Param params[TEE_NUM_PARAMS])
{
	const uint32_t exp_pt = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_OUTPUT,
						TEE_PARAM_TYPE_VALUE_OUTPUT,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE);
	struct qcom_secboot_mrc_info info = { };
	TEE_Result res = TEE_ERROR_GENERIC;

	if (param_types != exp_pt)
		return TEE_ERROR_BAD_PARAMETERS;

	res = qcom_secboot_get_mrc_info(&info);
	if (res)
		return res;

	params[0].value.a = info.num_roots;
	params[1].value.a = info.activation_bitmask;
	params[1].value.b = info.revocation_bitmask;

	return TEE_SUCCESS;
}

static TEE_Result get_arb_version(uint32_t param_types,
				  TEE_Param params[TEE_NUM_PARAMS])
{
	const uint32_t exp_pt = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INOUT,
						TEE_PARAM_TYPE_VALUE_OUTPUT,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE);
	uint8_t qti_version = 0;
	uint8_t qti_valid = 0;
	uint8_t oem_version = 0;
	uint8_t oem_valid = 0;
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!IS_ENABLED(CFG_QCOM_PAS_ARB_TME))
		return TEE_ERROR_NOT_SUPPORTED;

	if (param_types != exp_pt)
		return TEE_ERROR_BAD_PARAMETERS;

	res = tme_get_arb_version_number(params[0].value.a, &oem_version,
					 &qti_version, &oem_valid,
					 &qti_valid);
	/* DIAG: temporary, remove before committing */
	EMSG("DIAG TME GET_ARB_VERSION: sw_id=%#"PRIx32" res=%#"PRIx32
	     " oem=%u(valid=%u) qti=%u(valid=%u)",
	     params[0].value.a, res, oem_version, oem_valid, qti_version,
	     qti_valid);
	if (res)
		return res;

	params[0].value.b = oem_version;
	params[1].value.a = oem_valid == TME_ARB_VERSION_IS_VALID;

	return TEE_SUCCESS;
}

static TEE_Result update_rollback_version(uint32_t param_types)
{
	if (!IS_ENABLED(CFG_QCOM_PAS_ARB_TME))
		return TEE_ERROR_NOT_SUPPORTED;

	if (param_types != TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE,
					   TEE_PARAM_TYPE_NONE,
					   TEE_PARAM_TYPE_NONE,
					   TEE_PARAM_TYPE_NONE))
		return TEE_ERROR_BAD_PARAMETERS;

	return tme_update_rollback_version();
}

static TEE_Result get_image_arb_version(uint32_t param_types,
					TEE_Param params[TEE_NUM_PARAMS])
{
	const uint32_t exp_pt = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INOUT,
						TEE_PARAM_TYPE_VALUE_OUTPUT,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE);
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t version = 0;
	bool valid = false;

	if (!IS_ENABLED(CFG_QCOM_PAS_ARB_SEP_BANK))
		return TEE_ERROR_NOT_SUPPORTED;

	if (param_types != exp_pt)
		return TEE_ERROR_BAD_PARAMETERS;

	res = qcom_secboot_get_image_arb_version(params[0].value.a, &version,
						 &valid);
	if (res)
		return res;

	params[0].value.b = version;
	params[1].value.a = valid;

	return TEE_SUCCESS;
}

static TEE_Result blow_image_arb_version(uint32_t param_types,
					 TEE_Param params[TEE_NUM_PARAMS])
{
	const uint32_t exp_pt = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE);

	if (!IS_ENABLED(CFG_QCOM_PAS_ARB_SEP_BANK))
		return TEE_ERROR_NOT_SUPPORTED;

	if (param_types != exp_pt)
		return TEE_ERROR_BAD_PARAMETERS;

	return qcom_secboot_blow_image_arb_version(params[0].value.a,
						   params[0].value.b);
}

static TEE_Result invoke_command(void *sess_ctx __unused,
				 uint32_t cmd_id,
				 uint32_t param_types,
				 TEE_Param params[TEE_NUM_PARAMS])
{
	switch (cmd_id) {
	case PTA_QCOM_FUSE_GET_SECBOOT_STATE:
		return get_secboot_state(param_types, params);
	case PTA_QCOM_FUSE_GET_ROOT_OF_TRUST:
		return get_root_of_trust(param_types, params);
	case PTA_QCOM_FUSE_GET_DEVICE_IDS:
		return get_device_ids(param_types, params);
	case PTA_QCOM_FUSE_GET_SOC_HW_VERSION:
		return get_soc_hw_version(param_types, params);
	case PTA_QCOM_FUSE_GET_SEGMENT_HASH_LEN:
		return get_segment_hash_len(param_types, params);
	case PTA_QCOM_FUSE_GET_EKU_ENFORCEMENT_EN:
		return get_eku_enforcement_en(param_types, params);
	case PTA_QCOM_FUSE_GET_USE_SERIAL_NUM:
		return get_use_serial_num(param_types, params);
	case PTA_QCOM_FUSE_GET_PIL_ROLLBACK_VERSION:
		return get_pil_rollback_version(param_types, params);
	case PTA_QCOM_FUSE_BLOW_PIL_ROLLBACK_VERSION:
		return blow_pil_rollback_version(param_types, params);
	case PTA_QCOM_FUSE_GET_MRC_INFO:
		return get_mrc_info(param_types, params);
	case PTA_QCOM_FUSE_GET_ARB_VERSION:
		return get_arb_version(param_types, params);
	case PTA_QCOM_FUSE_UPDATE_ROLLBACK_VERSION:
		return update_rollback_version(param_types);
	case PTA_QCOM_FUSE_GET_IMAGE_ARB_VERSION:
		return get_image_arb_version(param_types, params);
	case PTA_QCOM_FUSE_BLOW_IMAGE_ARB_VERSION:
		return blow_image_arb_version(param_types, params);
	default:
		return TEE_ERROR_NOT_IMPLEMENTED;
	}
}

static TEE_Result open_session(uint32_t pt __unused,
			       TEE_Param params[TEE_NUM_PARAMS] __unused,
			       void **sess_ctx __unused)
{
	struct ts_session *s = ts_get_calling_session();
	TEE_UUID ta_uuid = TA_PAS_UUID;
	struct ts_ctx *ctx = NULL;

	if (!s)
		return TEE_ERROR_ACCESS_DENIED;

	ctx = s->ctx;
	if (memcmp(&ctx->uuid, &ta_uuid, sizeof(TEE_UUID)))
		return TEE_ERROR_ACCESS_DENIED;

	return TEE_SUCCESS;
}

pseudo_ta_register(.uuid = PTA_QCOM_FUSE_UUID,
		   .name = PTA_NAME,
		   .flags = PTA_DEFAULT_FLAGS,
		   .open_session_entry_point = open_session,
		   .invoke_command_entry_point = invoke_command);
