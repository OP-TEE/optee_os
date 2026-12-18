// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Marvell
 */

#include <assert.h>
#include <inttypes.h>
#include <string.h>
#include <trace.h>

#include <ehsm.h>
#include <ehsm-aes.h>
#include <ehsm-hmac.h>
#include "mrvl_ehsm_cryp.h"

static struct mutex ehsm_lock = MUTEX_INITIALIZER;

static struct mrvl_ehsm_engine engine = {
	.lock = &ehsm_lock,
	.context_count = 0
};

void mrvl_ehsm_cryp_lock(void)
{
	mutex_lock(engine.lock);
}

void mrvl_ehsm_cryp_unlock(void)
{
	mutex_unlock(engine.lock);
}

#ifdef CFG_EHSM_CONTEXT_STORE_SUPPORT
bool mrvl_ehsm_aes_cryp_get(void)
{
	bool cryp_allowed = false;

	mutex_lock(engine.lock);
	if (engine.context_count < EHSM_AES_MAX_CONTEXT_SLOTS) {
		cryp_allowed = true;
		engine.context_count++;
	}
	mutex_unlock(engine.lock);

	return cryp_allowed;
}

void mrvl_ehsm_aes_cryp_put(void)
{
	mutex_lock(engine.lock);
	assert(engine.context_count);
	engine.context_count--;
	mutex_unlock(engine.lock);
}

TEE_Result  mrvl_ehsm_aes_context_store(uint32_t *pcontext_id)
{
	TEE_Result res = TEE_SUCCESS;
	uint32_t *ehsm_pcontext = NULL;
	struct ehsm_result r = {};

	ehsm_pcontext = mrvl_ehsm_mem_alloc(sizeof(uint32_t));
	if (!ehsm_pcontext) {
		res = TEE_ERROR_OUT_OF_MEMORY;
		goto out;
	}

	r = ehsm_context_store(&engine.ehandle, CONTEXT_AES,
			       ehsm_pcontext, NULL);
	if (r.sec_ret != SEC_NO_ERROR) {
		EMSG("eHSM aes context store failed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
		res = TEE_ERROR_GENERIC;
		goto out;
	} else {
		FMSG("eHSM aes context store passed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
	}

	*pcontext_id = *ehsm_pcontext;

out:
	mrvl_ehsm_mem_free(ehsm_pcontext);

	return res;
}

TEE_Result  mrvl_ehsm_aes_context_load(uint32_t context_id)
{
	TEE_Result res = TEE_SUCCESS;
	struct ehsm_result r = {};

	r = ehsm_context_load(&engine.ehandle, CONTEXT_AES, context_id, NULL);
	if (r.sec_ret != SEC_NO_ERROR) {
		EMSG("eHSM aes context load failed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
		res = TEE_ERROR_GENERIC;
	} else {
		FMSG("eHSM aes context load passed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
	}

	return res;
}

TEE_Result  mrvl_ehsm_aes_context_release(uint32_t context_id)
{
	TEE_Result res = TEE_SUCCESS;
	struct ehsm_result r = {};

	r = ehsm_context_release(&engine.ehandle, CONTEXT_AES,
				 context_id, NULL);
	if (r.sec_ret != SEC_NO_ERROR) {
		EMSG("eHSM aes context free failed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
		res = TEE_ERROR_GENERIC;
	} else {
		FMSG("eHSM aes context free passed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
	}

	return res;
}
#else
bool ehsm_aes_engine_initialized;

bool mrvl_ehsm_aes_cryp_get(void)
{
	bool cryp_allowed = false;

	mutex_lock(engine.lock);
	if (!ehsm_aes_engine_initialized) {
		ehsm_aes_engine_initialized = true;
		cryp_allowed = true;
	}
	mutex_unlock(engine.lock);

	return cryp_allowed;
}

void mrvl_ehsm_aes_cryp_put(void)
{
	mutex_lock(engine.lock);
	ehsm_aes_engine_initialized = false;
	mutex_unlock(engine.lock);
}

TEE_Result  mrvl_ehsm_aes_context_store(uint32_t *pcontext_id __unused)
{
	return TEE_SUCCESS;
}

TEE_Result  mrvl_ehsm_aes_context_load(uint32_t context_id __unused)
{
	return TEE_SUCCESS;
}

TEE_Result  mrvl_ehsm_aes_context_release(uint32_t context_id __unused)
{
	return TEE_SUCCESS;
}
#endif

void *mrvl_ehsm_mem_alloc(size_t size)
{
	void *ptr = NULL;
	size_t alloc_size = 0;

	if (ROUNDUP_OVERFLOW(size, EHSM_ALIGNMENT, &alloc_size))
		return NULL;

	ptr = memalign(EHSM_ALIGNMENT, alloc_size);
	if (!ptr)
		return NULL;

	memset(ptr, 0, size);

	return ptr;
}

void mrvl_ehsm_mem_free(void *ptr)
{
	free(ptr);
}

TEE_Result mrvl_ehsm_cryp_initialize(void)
{
	TEE_Result res = TEE_SUCCESS;
	enum sec_return ret = SEC_NO_ERROR;

	ret = ehsm_initialize(&engine.ehandle, EHSM_CRYPTO_MAILBOX);
	if (ret != SEC_NO_ERROR) {
		EMSG("eHSM aes to initialize failed, ret : %u", ret);
		res = TEE_ERROR_GENERIC;
	} else {
		FMSG("eHSM aes to initialize passed, ret : %u", ret);
	}

	return res;
}

TEE_Result mrvl_ehsm_aes_gcm_init(bool is_dec, void *key_data, size_t key_size,
				  uint32_t aad_size, uint32_t tag_size,
				  uint32_t iv_size, void *iv_data,
				  bool endian_swap)
{
	TEE_Result res = TEE_SUCCESS;
	struct ehsm_result r = {};

	res = mrvl_ehsm_cryp_initialize();
	if (res)
		return res;

	r = ehsm_aes_zeroize(&engine.ehandle);
	if (r.sec_ret != SEC_NO_ERROR) {
		EMSG("eHSM aes zeroize failed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
		return TEE_ERROR_GENERIC;
	}
	FMSG("eHSM aes zeroize passed, sec_ret: %u hw_status: %u",
	     r.sec_ret, r.hw_status);

	r = ehsm_aes_load_key(&engine.ehandle, key_size * 8, key_data, 0, 0);
	if (r.sec_ret != SEC_NO_ERROR) {
		EMSG("eHSM load key failed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
		return TEE_ERROR_GENERIC;
	}
	FMSG("eHSM load key passed, sec_ret: %u hw_status: %u",
	     r.sec_ret, r.hw_status);

	/* Special case (iv_size = 0) to capture a 12-bytes input IV. */
	if (iv_size == 12)
		iv_size = 0;

	r = ehsm_aes_gcm_init(&engine.ehandle, !is_dec, aad_size, tag_size,
			      iv_size, iv_data, endian_swap);
	if (r.sec_ret != SEC_NO_ERROR) {
		EMSG("eHSM aes gcm init failed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
		return TEE_ERROR_GENERIC;
	}
	FMSG("eHSM aes gcm init passed, sec_ret: %u hw_status: %u",
	     r.sec_ret, r.hw_status);

	return res;
}

TEE_Result mrvl_ehsm_aes_gcm_update_payload(const void *src, uint32_t src_len,
					    void *dst, uint32_t dst_len,
					    bool new)
{
	TEE_Result res = TEE_SUCCESS;
	struct ehsm_result r = {};
	uint32_t len = MIN(src_len, dst_len);

	r = ehsm_aes_process(&engine.ehandle, src, dst, len, 0, new, 0, 0,
			     NULL, NULL);
	if (r.sec_ret != SEC_NO_ERROR) {
		EMSG("eHSM aes process failed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
		res = TEE_ERROR_GENERIC;
	} else {
		FMSG("eHSM aes process passed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
	}

	return res;
}

TEE_Result mrvl_ehsm_aes_gcm_final(const void *src, uint32_t src_len,
				   void *dst, uint32_t dst_len, bool new)
{
	TEE_Result res = TEE_SUCCESS;
	struct ehsm_result r = {};
	uint32_t len = MIN(src_len, dst_len);

	r = ehsm_aes_process(&engine.ehandle, src, dst, len, 0, new, 1, 0,
			     NULL, NULL);
	if (r.sec_ret != SEC_NO_ERROR) {
		EMSG("eHSM aes process failed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
		res = TEE_ERROR_GENERIC;
	} else {
		FMSG("eHSM aes process passed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
	}

	return res;
}

TEE_Result mrvl_ehsm_aes_init(uint8_t aes_mode, bool is_dec,
			      void *key_data, size_t key_size,
			      void *key2_data, size_t key2_size,
			      uint8_t *iv_data, bool endian_swap)
{
	TEE_Result res = TEE_SUCCESS;
	struct ehsm_result r = {};

	res = mrvl_ehsm_cryp_initialize();
	if (res)
		return res;

	r = ehsm_aes_zeroize(&engine.ehandle);
	if (r.sec_ret != SEC_NO_ERROR) {
		EMSG("eHSM aes zeroize failed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
		return TEE_ERROR_GENERIC;
	}
	FMSG("eHSM aes zeroize passed, sec_ret: %u hw_status: %u",
	     r.sec_ret, r.hw_status);

	r = ehsm_aes_load_key(&engine.ehandle, key_size * 8, key_data, 0,
			      endian_swap);
	if (r.sec_ret != SEC_NO_ERROR) {
		EMSG("eHSM load key failed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
		return TEE_ERROR_GENERIC;
	}
	FMSG("eHSM load key passed, sec_ret: %u hw_status: %u",
	     r.sec_ret, r.hw_status);

	if (key2_size) {
		r = ehsm_aes_load_key(&engine.ehandle, key2_size * 8,
				      key2_data, 1, endian_swap);
		if (r.sec_ret != SEC_NO_ERROR) {
			EMSG("eHSM load key2 failed, sec_ret: %u hw_status: %u",
			     r.sec_ret, r.hw_status);
			return TEE_ERROR_GENERIC;
		}
		FMSG("eHSM load key2 passed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
	}

	r = ehsm_aes_init(&engine.ehandle, !is_dec, key_size * 8, aes_mode, 0,
			  endian_swap);
	if (r.sec_ret != SEC_NO_ERROR) {
		EMSG("eHSM aes init failed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
		return TEE_ERROR_GENERIC;
	}
	FMSG("eHSM aes init passed, sec_ret: %u hw_status: %u",
	     r.sec_ret, r.hw_status);

	r = ehsm_aes_load_iv(&engine.ehandle, iv_data, endian_swap);
	if (r.sec_ret != SEC_NO_ERROR) {
		EMSG("eHSM aes load iv failed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
		return TEE_ERROR_GENERIC;
	}
	FMSG("eHSM aes load iv passed, sec_ret: %u hw_status: %u",
	     r.sec_ret, r.hw_status);

	return res;
}

TEE_Result mrvl_ehsm_aes_update_payload(const void *src, uint32_t src_len,
					void *dst, uint32_t dst_len, bool new)
{
	TEE_Result res = TEE_SUCCESS;
	struct ehsm_result r = {};
	uint32_t len = MIN(src_len, dst_len);

	r = ehsm_aes_process(&engine.ehandle, src, dst, len, 0, new, 0, 0,
			     NULL, NULL);
	if (r.sec_ret != SEC_NO_ERROR) {
		EMSG("eHSM aes update failed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
		res = TEE_ERROR_GENERIC;
	} else {
		FMSG("eHSM aes update passed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
	}

	return res;
}

TEE_Result mrvl_ehsm_aes_final(const void *src, uint32_t src_len,
			       void *dst, uint32_t dst_len, bool new)
{
	TEE_Result res = TEE_SUCCESS;
	struct ehsm_result r = {};
	uint32_t len = MIN(src_len, dst_len);

	r = ehsm_aes_process(&engine.ehandle, src, dst, len, 0, new, 1, 0,
			     NULL, NULL);
	if (r.sec_ret != SEC_NO_ERROR) {
		EMSG("eHSM aes final failed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
		res = TEE_ERROR_GENERIC;
	} else {
		FMSG("eHSM aes final passed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
	}

	return res;
}

TEE_Result mrvl_ehsm_hmac_all_in_one(enum ehsm_hash_alg hash_alg,
				     const void *key, size_t key_len,
				     const void *src, size_t len,
				     void *digest, bool endian_swap)
{
	TEE_Result res = TEE_SUCCESS;
	struct ehsm_result r = {};

	res = mrvl_ehsm_cryp_initialize();
	if (res)
		return res;

	/* key_len is capped to one block by the caller */
	r = ehsm_hmac_all_in_one(&engine.ehandle, hash_alg, key, key_len,
				 src, len, digest, endian_swap);
	if (r.sec_ret != SEC_NO_ERROR) {
		EMSG("eHSM hmac failed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
		res = TEE_ERROR_GENERIC;
	} else {
		FMSG("eHSM hmac passed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);
	}

	r = ehsm_hmac_zeroize(&engine.ehandle);
	if (r.sec_ret != SEC_NO_ERROR)
		EMSG("eHSM hmac zeroize failed, sec_ret: %u hw_status: %u",
		     r.sec_ret, r.hw_status);

	return res;
}

bool mrvl_ehsm_hmac_supported(void)
{
	uint32_t shadow = 0;
	uint32_t rot = 0;

	mrvl_ehsm_cryp_lock();
	if (mrvl_ehsm_cryp_initialize()) {
		mrvl_ehsm_cryp_unlock();
		return false;
	}
	shadow = ehsm_read_csr(&engine.ehandle, EHSM_SHADOW_REG_STATUS);
	rot = ehsm_read_csr(&engine.ehandle, EHSM_ROOT_TRUST_STATUS);
	mrvl_ehsm_cryp_unlock();

	FMSG("eHSM shadow status %#"PRIx32" root trust %#"PRIx32, shadow, rot);

	if (!(shadow & BIT(EHSM_RT_SHADOW_VALID_BIT)))
		return false;

	return !(rot & EHSM_RT_DISABLE_MASK);
}
