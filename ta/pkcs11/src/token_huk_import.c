// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

/*
 * Import of a HUK derived key into a token (CFG_PKCS11_TA_HUK_DERIVED_KEY)
 */

#include <pkcs11_ta.h>
#include <pta_system.h>
#include <string_ext.h>
#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <util.h>

#include "attributes.h"
#include "object.h"
#include "pkcs11_attributes.h"
#include "pkcs11_helpers.h"
#include "pkcs11_token.h"

/* AES-256 key derived from the HUK, see huk_derived_key_prepare() */
#define HUK_DERIVED_KEY_SIZE		32
#define HUK_DERIVED_KEY_LABEL		"HUK derived key"
/* Key derivation context, followed by the token ID */
#define HUK_DERIVED_KEY_CONTEXT		"PKCS11 token HUK derived key"

struct huk_key_attr {
	uint32_t id;
	void *data;
	size_t size;
};

/*
 * Derive the key from the HUK through the system PTA, as the trusted_keys TA
 * does. The PTA binds the derivation to the TA UUID; the context string and
 * the token ID make the key unique per token.
 */
static TEE_Result derive_huk_key(struct ck_token *token, uint8_t *key,
				 size_t key_size)
{
	uint8_t extra[sizeof(HUK_DERIVED_KEY_CONTEXT) + sizeof(uint32_t)] = { };
	uint32_t param_types = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
					       TEE_PARAM_TYPE_MEMREF_OUTPUT,
					       TEE_PARAM_TYPE_NONE,
					       TEE_PARAM_TYPE_NONE);
	TEE_TASessionHandle sess = TEE_HANDLE_NULL;
	TEE_Param params[TEE_NUM_PARAMS] = { };
	uint32_t token_id = get_token_id(token);
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t ret_orig = 0;

	TEE_MemMove(extra, HUK_DERIVED_KEY_CONTEXT,
		    sizeof(HUK_DERIVED_KEY_CONTEXT));
	TEE_MemMove(extra + sizeof(HUK_DERIVED_KEY_CONTEXT), &token_id,
		    sizeof(token_id));

	res = TEE_OpenTASession(&(const TEE_UUID)PTA_SYSTEM_UUID,
				TEE_TIMEOUT_INFINITE, 0, NULL, &sess,
				&ret_orig);
	if (res)
		return res;

	params[0].memref.buffer = extra;
	params[0].memref.size = sizeof(extra);
	params[1].memref.buffer = key;
	params[1].memref.size = key_size;

	res = TEE_InvokeTACommand(sess, TEE_TIMEOUT_INFINITE,
				  PTA_SYSTEM_DERIVE_TA_UNIQUE_KEY,
				  param_types, params, &ret_orig);

	TEE_CloseTASession(sess);

	return res;
}

static void free_attrs(struct obj_attrs *attrs)
{
	if (!attrs)
		return;

	memzero_explicit(attrs, sizeof(*attrs) + attrs->attrs_size);
	TEE_Free(attrs);
}

/* The only mechanism the HUK derived key and its children can derive with */
static const uint32_t huk_key_derive_mechanism =
	PKCS11_CKM_AES_CBC_ENCRYPT_DATA;

static enum pkcs11_rc add_attributes(struct obj_attrs **head,
				     const struct huk_key_attr *attrs,
				     size_t count)
{
	enum pkcs11_rc rc = PKCS11_CKR_OK;
	size_t i = 0;

	for (i = 0; i < count && !rc; i++)
		rc = add_attribute(head, attrs[i].id, attrs[i].data,
				   attrs[i].size);

	return rc;
}

/*
 * Keys derived from the HUK derived key (children) are AES keys that stay
 * sensitive and cannot be extracted, whatever the client asks for in the
 * derivation template. They can derive keys of their own (grandchildren) with
 * the same mechanism, which get no template from here: the client chooses
 * their attributes, including CKA_EXTRACTABLE. The template is not inherited
 * by grandchildren, see create_attributes_from_template().
 */
static enum pkcs11_rc create_derive_template(struct obj_attrs **out)
{
	uint32_t class = PKCS11_CKO_SECRET_KEY;
	uint32_t type = PKCS11_CKK_AES;
	uint8_t bfalse = PKCS11_FALSE;
	uint8_t btrue = PKCS11_TRUE;
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	const struct huk_key_attr attrs[] = {
		{ PKCS11_CKA_CLASS, &class, sizeof(class) },
		{ PKCS11_CKA_KEY_TYPE, &type, sizeof(type) },
		{ PKCS11_CKA_SENSITIVE, &btrue, sizeof(btrue) },
		{ PKCS11_CKA_EXTRACTABLE, &bfalse, sizeof(bfalse) },
		{ PKCS11_CKA_ENCRYPT, &bfalse, sizeof(bfalse) },
		{ PKCS11_CKA_DERIVE, &btrue, sizeof(btrue) },
		{ PKCS11_CKA_ALLOWED_MECHANISMS,
		  (void *)&huk_key_derive_mechanism,
		  sizeof(huk_key_derive_mechanism) },
	};

	rc = init_attributes_head(out);
	if (rc)
		return rc;

	rc = add_attributes(out, attrs, ARRAY_SIZE(attrs));
	if (rc) {
		TEE_Free(*out);
		*out = NULL;
	}

	return rc;
}

/*
 * Attributes of the key, as if a client had imported it with C_CreateObject.
 * The key can only derive keys, with CKM_AES_CBC_ENCRYPT_DATA, and its
 * derivation template keeps the derived keys in the token.
 */
static enum pkcs11_rc create_huk_key_attributes(struct obj_attrs **out,
						uint8_t *key, size_t key_size)
{
	char label[] = HUK_DERIVED_KEY_LABEL;
	uint32_t class = PKCS11_CKO_SECRET_KEY;
	uint32_t type = PKCS11_CKK_AES;
	struct obj_attrs *derive_template = NULL;
	struct obj_attrs *template = NULL;
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	uint8_t bfalse = PKCS11_FALSE;
	uint8_t btrue = PKCS11_TRUE;
	const struct huk_key_attr attrs[] = {
		{ PKCS11_CKA_CLASS, &class, sizeof(class) },
		{ PKCS11_CKA_KEY_TYPE, &type, sizeof(type) },
		{ PKCS11_CKA_LABEL, label, sizeof(label) - 1 },
		{ PKCS11_CKA_TOKEN, &btrue, sizeof(btrue) },
		{ PKCS11_CKA_PRIVATE, &btrue, sizeof(btrue) },
		{ PKCS11_CKA_SENSITIVE, &btrue, sizeof(btrue) },
		{ PKCS11_CKA_EXTRACTABLE, &bfalse, sizeof(bfalse) },
		{ PKCS11_CKA_MODIFIABLE, &bfalse, sizeof(bfalse) },
		{ PKCS11_CKA_COPYABLE, &bfalse, sizeof(bfalse) },
		{ PKCS11_CKA_DESTROYABLE, &bfalse, sizeof(bfalse) },
		{ PKCS11_CKA_DERIVE, &btrue, sizeof(btrue) },
		{ PKCS11_CKA_ALLOWED_MECHANISMS,
		  (void *)&huk_key_derive_mechanism,
		  sizeof(huk_key_derive_mechanism) },
		{ PKCS11_CKA_VALUE, key, key_size },
	};

	rc = create_derive_template(&derive_template);
	if (rc)
		return rc;

	rc = init_attributes_head(&template);
	if (rc)
		goto out;

	rc = add_attributes(&template, attrs, ARRAY_SIZE(attrs));
	if (rc)
		goto out;

	rc = add_attribute(&template, PKCS11_CKA_DERIVE_TEMPLATE,
			   derive_template, sizeof(*derive_template) +
			   derive_template->attrs_size);
	if (rc)
		goto out;

	rc = create_attributes_from_template(out, template,
					     sizeof(*template) +
					     template->attrs_size,
					     NULL, PKCS11_FUNCTION_IMPORT,
					     PKCS11_PROCESSING_IMPORT,
					     PKCS11_CKO_UNDEFINED_ID);
	if (rc)
		goto out;

	/*
	 * The import path marks the key as neither always sensitive nor never
	 * extractable, but its value comes from the HUK and never left the
	 * TEE. Keys derived from it inherit these flags.
	 */
	rc = set_attribute(out, PKCS11_CKA_ALWAYS_SENSITIVE, &btrue,
			   sizeof(btrue));
	if (rc)
		goto out;

	rc = set_attribute(out, PKCS11_CKA_NEVER_EXTRACTABLE, &btrue,
			   sizeof(btrue));
	if (rc)
		goto out;

	rc = set_check_value_attr(out);
	if (rc)
		goto out;

	rc = check_created_attrs_against_processing(PKCS11_PROCESSING_IMPORT,
						    *out);
	if (rc)
		goto out;

	/* Same rules as for an object created by a client */
	rc = check_attrs_misc_integrity(*out);
out:
	if (rc) {
		free_attrs(*out);
		*out = NULL;
	}
	free_attrs(template);
	TEE_Free(derive_template);

	return rc;
}

/*
 * C_InitToken calls this before it changes the token state, so that a failure
 * to derive the key leaves the token as it was.
 */
enum pkcs11_rc huk_derived_key_prepare(struct ck_token *token,
				       struct obj_attrs **attrs)
{
	uint8_t key[HUK_DERIVED_KEY_SIZE] = { };
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	TEE_Result res = TEE_ERROR_GENERIC;

	*attrs = NULL;

	res = derive_huk_key(token, key, sizeof(key));
	if (res) {
		EMSG("HUK key derivation failed: %#"PRIx32, res);
		rc = tee2pkcs_error(res);
	} else {
		rc = create_huk_key_attributes(attrs, key, sizeof(key));
	}

	memzero_explicit(key, sizeof(key));

	return rc;
}

/*
 * Store the key from huk_derived_key_prepare() as a token object, once
 * C_InitToken has removed all the token objects: the token gets the key back
 * after each initialization, with the same value. Takes ownership of @attrs.
 */
enum pkcs11_rc huk_derived_key_provision(struct ck_token *token,
					 struct obj_attrs *attrs)
{
	uint32_t tee_obj_flags = TEE_DATA_FLAG_ACCESS_READ |
				 TEE_DATA_FLAG_ACCESS_WRITE |
				 TEE_DATA_FLAG_ACCESS_WRITE_META;
	TEE_ObjectHandle hdl = TEE_HANDLE_NULL;
	enum pkcs11_rc rc = PKCS11_CKR_GENERAL_ERROR;
	struct pkcs11_object *obj = NULL;
	TEE_Result res = TEE_ERROR_GENERIC;

	obj = create_token_object(attrs, NULL, token);
	if (!obj) {
		free_attrs(attrs);
		return PKCS11_CKR_DEVICE_MEMORY;
	}

	/* On failure only obj->uuid is NULL, obj itself is still allocated */
	rc = create_object_uuid(token, obj);
	if (rc)
		goto err;

	res = TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE,
					 obj->uuid, sizeof(TEE_UUID),
					 tee_obj_flags, TEE_HANDLE_NULL, attrs,
					 sizeof(*attrs) + attrs->attrs_size,
					 &hdl);
	if (res) {
		rc = tee2pkcs_error(res);
		goto err;
	}

	rc = register_persistent_object(token, obj->uuid);
	if (rc) {
		TEE_CloseAndDeletePersistentObject1(hdl);
		goto err;
	}

	TEE_CloseObject(hdl);

	/* Loaded again from storage when a client uses the key */
	free_attrs(obj->attributes);
	obj->attributes = NULL;

	LIST_INSERT_HEAD(&token->object_list, obj, link);

	DMSG("PKCS11 token %u: provisioned HUK derived key",
	     get_token_id(token));

	return PKCS11_CKR_OK;

err:
	if (obj->uuid)
		destroy_object_uuid(token, obj);
	free_attrs(obj->attributes);
	TEE_Free(obj);

	return rc;
}
