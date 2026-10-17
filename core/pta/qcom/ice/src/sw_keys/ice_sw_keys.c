// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <arm.h>
#include <assert.h>
#include <crypto/crypto.h>
#include <io.h>
#include <mm/core_memprot.h>
#include <string.h>
#include <string_ext.h>
#include <trace.h>

#include "sw_keys/ice_sw_keys.h"
#include "ice_config.h"

/*
 * Register the ICE (Inline Crypto Engine) LUT keys register region so this
 * PTA can program key slots. register_phys_mem_pgdir() aligns the base and
 * size to the page directory granularity itself.
 */
register_phys_mem_pgdir(MEM_AREA_IO_SEC, ICE_LUT_KEYS, ICE_LUT_KEYS_SIZE);

/*
 * Virtual base of the ICE LUT-keys region, resolved once on first use.
 * All register accesses go through io_*_off() helpers relative to this.
 *
 * It is not protected by a lock: PTA commands can run concurrently from
 * several sessions, but every caller resolves the same address and the
 * store is a single aligned word, so the race is benign.
 */
static vaddr_t ice_base;

/*
 * ice_get_base() - Get the virtual base of the ICE LUT-keys region
 * @base: Output virtual base address
 *
 * Maps the region on first use and caches the result for later calls.
 */
static TEE_Result ice_get_base(vaddr_t *base)
{
	if (!ice_base) {
		ice_base = (vaddr_t)phys_to_virt(ICE_LUT_KEYS, MEM_AREA_IO_SEC,
						 ICE_LUT_KEYS_SIZE);
		if (!ice_base) {
			EMSG("ICE: failed to map LUT-keys region");
			return TEE_ERROR_GENERIC;
		}
	}

	*base = ice_base;
	return TEE_SUCCESS;
}

/*
 * ice_key_is_all_zeros() - Check whether a key is all zeros
 * @key: Key bytes
 * @key_len: Number of bytes in @key
 *
 * Every byte of @key is examined regardless of its value, so the time
 * taken does not depend on the key contents.
 */
static bool ice_key_is_all_zeros(const uint8_t *key, size_t key_len)
{
	uint8_t acc = 0;
	size_t i = 0;

	for (i = 0; i < key_len; i++)
		acc |= key[i];

	return !acc;
}

/*
 * ice_write_key_to_regs() - Write key material into a key slot
 * @base: Virtual base of the ICE LUT-keys region
 * @index: Key slot index
 * @reg_start: First CRYPTOCFG_r_n register to write
 * @key: Key bytes, may be NULL when @key_len is 0
 * @key_len: Number of bytes in @key, must be a multiple of 4
 * @fill_word: Value written to the remaining registers of the region
 *
 * Writes @key into consecutive CRYPTOCFG_r_n registers starting at
 * @reg_start. Each 4-byte group is packed little-endian so the key bytes
 * appear in natural order in the register file (key byte 0 in the register
 * LSB). Remaining registers up to ICE_KEY_REG_SIZE are filled with
 * @fill_word.
 */
static void ice_write_key_to_regs(vaddr_t base, uint32_t index,
				  uint32_t reg_start, const uint8_t *key,
				  uint32_t key_len, uint32_t fill_word)
{
	uint32_t i;
	uint32_t num_words = key_len / 4;
	uint32_t max_words = ICE_KEY_REG_SIZE / 4;

	assert(!(key_len % 4));

	for (i = 0; i < num_words && i < max_words; i++)
		io_write32_off(base,
			       ICE_CRYPTOCFG_r_n_OFF(index, reg_start + i),
			       get_unaligned_le32(&key[i * 4]));

	for (; i < max_words; i++)
		io_write32_off(base,
			       ICE_CRYPTOCFG_r_n_OFF(index, reg_start + i),
			       fill_word);
}

/*
 * ice_wipe_key_regs() - Overwrite all data registers of a key slot
 * @base: Virtual base of the ICE LUT-keys region
 * @index: Key slot index
 *
 * Fills the slot with random data. Fails rather than falling back to a
 * fixed pattern if the RNG can't be read, so a slot is never left holding
 * predictable "wiped" key material.
 */
static TEE_Result ice_wipe_key_regs(vaddr_t base, uint32_t index)
{
	uint8_t rand_data[ICE_AES256_KEY_SIZE * 2];
	uint32_t i;

	if (crypto_rng_read(rand_data, sizeof(rand_data)) != TEE_SUCCESS) {
		EMSG("ICE: RNG read failed, refusing to wipe slot %u", index);
		return TEE_ERROR_BAD_STATE;
	}

	for (i = 0; i < ICE_CRYPTOCFG_DATA_REGS; i++)
		io_write32_off(base, ICE_CRYPTOCFG_r_n_OFF(index, i),
			       get_unaligned_le32(&rand_data[i * 4]));

	return TEE_SUCCESS;
}

/*
 * ice_configure_slot() - Program the configuration register of a key slot
 * @base: Virtual base of the ICE LUT-keys region
 * @index: Key slot index
 * @cap_index: Cipher mode (enum ice_capability_index_type)
 * @data_unit_size: Data-unit size for XTS tweak calculation
 *		    (enum ice_data_unit_type)
 *
 * Programs CRYPTOCFG_r_16 with the cipher mode (CAPIDX) and data-unit size
 * (DUSIZE), then sets CFGE to mark the slot configuration valid/enabled.
 */
static void ice_configure_slot(vaddr_t base, uint32_t index,
			       uint32_t cap_index, uint32_t data_unit_size)
{
	size_t off = ICE_CRYPTOCFG_r_16_OFF(index);

	io_write32_off_field(base, off, ICE_CRYPTOCFG_r_16_CAPIDX_BMSK,
			     cap_index);
	io_write32_off_field(base, off, ICE_CRYPTOCFG_r_16_DUSIZE_BMSK,
			     data_unit_size);
	io_write32_off_field(base, off, ICE_CRYPTOCFG_r_16_CFGE_BMSK, 0x1);
}

/*
 * ice_select_sw_key() - Select the software (LUT) key as the key source
 * @base: Virtual base of the ICE LUT-keys region
 * @index: Key slot index
 */
static void ice_select_sw_key(vaddr_t base, uint32_t index)
{
	size_t off = ICE_CRYPTOCFG_r_17_OFF(index);

	io_write32_off_field(base, off, ICE_CRYPTOCFG_r_17_KEY_SELECTION_BMSK,
			     ICE_KEY_SELECTION_LUT_SW_KEY);
	io_write32_off_field(base, off, ICE_CRYPTOCFG_r_17_DECR_BYPASS_BMSK, 0);
	io_write32_off_field(base, off, ICE_CRYPTOCFG_r_17_ENCR_BYPASS_BMSK, 0);
}

/*
 * ice_check_data_unit_size() - Validate a data-unit size
 * @data_unit_size: Data-unit size (enum ice_data_unit_type)
 *
 * Returns TEE_SUCCESS if @data_unit_size is supported by ICE.
 */
static TEE_Result ice_check_data_unit_size(uint32_t data_unit_size)
{
	switch (data_unit_size) {
	case ICE_DATA_UNIT_SIZE_512:
	case ICE_DATA_UNIT_SIZE_1024:
	case ICE_DATA_UNIT_SIZE_2048:
	case ICE_DATA_UNIT_SIZE_4096:
	case ICE_DATA_UNIT_SIZE_8192:
	case ICE_DATA_UNIT_SIZE_16384:
	case ICE_DATA_UNIT_SIZE_32768:
	case ICE_DATA_UNIT_SIZE_65536:
		return TEE_SUCCESS;
	default:
		EMSG("ICE set_key: invalid data_unit_size 0x%x",
		     data_unit_size);
		return TEE_ERROR_BAD_PARAMETERS;
	}
}

/*
 * ice_get_key_layout() - Get the key and salt sizes for a cipher mode
 * @cap_index: Cipher mode (enum ice_capability_index_type)
 * @key_size: Output key size in bytes
 * @salt_size: Output salt (XTS tweak key) size in bytes, 0 for CBC
 *
 * ECB modes are rejected to match set_config_ice_key_common().
 */
static TEE_Result ice_get_key_layout(uint32_t cap_index, uint32_t *key_size,
				     uint32_t *salt_size)
{
	switch (cap_index) {
	case ICE_CIPHER_MODE_XTS_128:
		*key_size = ICE_AES128_KEY_SIZE;
		*salt_size = ICE_AES128_KEY_SIZE;
		return TEE_SUCCESS;
	case ICE_CIPHER_MODE_CBC_128:
		*key_size = ICE_AES128_KEY_SIZE;
		*salt_size = 0;
		return TEE_SUCCESS;
	case ICE_CIPHER_MODE_XTS_256:
		*key_size = ICE_AES256_KEY_SIZE;
		*salt_size = ICE_AES256_KEY_SIZE;
		return TEE_SUCCESS;
	case ICE_CIPHER_MODE_CBC_256:
		*key_size = ICE_AES256_KEY_SIZE;
		*salt_size = 0;
		return TEE_SUCCESS;
	default:
		EMSG("ICE set_key: unsupported cap_index %u", cap_index);
		return TEE_ERROR_BAD_PARAMETERS;
	}
}

/*
 * ice_program_slot() - Program key, salt and configuration into a key slot
 * @base: Virtual base of the ICE LUT-keys region
 * @index: Key slot index
 * @cap_index: Cipher mode (enum ice_capability_index_type)
 * @data_unit_size: Data-unit size (enum ice_data_unit_type)
 * @key: Key bytes followed by @salt_size salt bytes
 * @key_size: Key size in bytes
 * @salt_size: Salt size in bytes, 0 for CBC
 *
 * The slot is disabled while it is reconfigured so ICE can't use stale key
 * data, then its key source and configuration are written before the key.
 * The key and salt writes below cover all 16 data registers of the slot, so
 * no separate wipe of the old key is needed.
 */
static void ice_program_slot(vaddr_t base, uint32_t index, uint32_t cap_index,
			     uint32_t data_unit_size, const uint8_t *key,
			     uint32_t key_size, uint32_t salt_size)
{
	io_write32_off(base, ICE_CRYPTOCFG_r_16_OFF(index), 0x0);

	/* Don't inherit a hardware key selection left in CRYPTOCFG_r_17 */
	ice_select_sw_key(base, index);

	/* Configure CRYPTOCFG_r_16 (mode/data-unit/enable) before key data */
	ice_configure_slot(base, index, cap_index, data_unit_size);

	/* Zero any unused key bytes in each 32-byte region */
	ice_write_key_to_regs(base, index, ICE_KEY_DATA_REG_START, key,
			      key_size, 0x0);
	/*
	 * Hardware expects the tweak (salt) key at the fixed register 8.
	 * CBC modes have no salt, so that region is zeroed instead.
	 */
	ice_write_key_to_regs(base, index, ICE_KEY_SALT_REG_START,
			      salt_size ? key + key_size : NULL, salt_size,
			      0x0);
	dsb();
}

/*
 * sw_cmd_ice_invalidate_key() - Invalidate an ICE key slot
 * @param_types: TEE_PARAM_TYPES(VALUE_INPUT, NONE, NONE, NONE)
 * @params: params[0].value.a: key slot index
 *
 * Port of tzbsp_es_invalidate_ice_key(). The slot is disabled, overwritten
 * with random data and re-armed with a fixed, non-secret configuration.
 */
TEE_Result sw_cmd_ice_invalidate_key(uint32_t param_types,
				     TEE_Param params[TEE_NUM_PARAMS])
{
	uint32_t exp_pt = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
					  TEE_PARAM_TYPE_NONE,
					  TEE_PARAM_TYPE_NONE,
					  TEE_PARAM_TYPE_NONE);
	uint32_t index;
	vaddr_t base;
	TEE_Result res;

	if (param_types != exp_pt) {
		EMSG("ICE invalidate: bad param types 0x%x", param_types);
		return TEE_ERROR_BAD_PARAMETERS;
	}

	index = params[0].value.a;
	if (index >= ICE_MAX_KEY_IDX) {
		EMSG("ICE invalidate: invalid slot %u (max %u)", index,
		     ICE_MAX_KEY_IDX - 1);
		return TEE_ERROR_BAD_PARAMETERS;
	}

	res = ice_get_base(&base);
	if (res != TEE_SUCCESS)
		return res;

	/* Disable the slot so ICE can't use stale key data while it is wiped */
	io_write32_off(base, ICE_CRYPTOCFG_r_16_OFF(index), 0x0);

	/*
	 * Security wipe: overwrite all 16 registers with random data. Leave
	 * the slot disabled with the wipe left incomplete if the RNG can't
	 * be read, rather than re-arming it below with a partially wiped key.
	 */
	if (ice_wipe_key_regs(base, index) != TEE_SUCCESS)
		return TEE_ERROR_BAD_STATE;

	/*
	 * Re-arm the slot with a fixed, non-secret placeholder config
	 * instead of leaving it disabled with stale configuration, so an
	 * invalidated slot ends up in a deterministic, non-secret state.
	 */
	ice_configure_slot(base, index, ICE_CIPHER_MODE_XTS_256,
			   ICE_DATA_UNIT_SIZE_512);
	dsb();

	return TEE_SUCCESS;
}

/*
 * sw_cmd_ice_set_config_key() - Program a raw key into an ICE key slot
 * @param_types: TEE_PARAM_TYPES(VALUE_INPUT, VALUE_INPUT, MEMREF_INPUT, NONE)
 * @params: params[0].value.a: key slot index
 *	    params[0].value.b: cipher mode (enum ice_capability_index_type)
 *	    params[1].value.a: data-unit size (enum ice_data_unit_type)
 *	    params[2].memref: key bytes followed by salt bytes
 *
 * Port of tzbsp_es_set_config_ice_key(). This platform only ever receives
 * raw plaintext key bytes from the kernel; there is no wrapped/hardware-key
 * variant to select between.
 */
TEE_Result sw_cmd_ice_set_config_key(uint32_t param_types,
				     TEE_Param params[TEE_NUM_PARAMS])
{
	uint32_t exp_pt = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
					  TEE_PARAM_TYPE_VALUE_INPUT,
					  TEE_PARAM_TYPE_MEMREF_INPUT,
					  TEE_PARAM_TYPE_NONE);
	uint8_t key_buf_local[ICE_AES256_KEY_SIZE * 2];
	uint32_t index;
	uint32_t cap_index;
	uint32_t data_unit_size;
	uint32_t key_size;
	uint32_t salt_size;
	const uint8_t *key_buf;
	uint32_t key_buf_len;
	vaddr_t base;
	TEE_Result res;

	if (param_types != exp_pt) {
		EMSG("ICE set_key: bad param types 0x%x", param_types);
		return TEE_ERROR_BAD_PARAMETERS;
	}

	index = params[0].value.a;
	cap_index = params[0].value.b;
	data_unit_size = params[1].value.a;
	key_buf = params[2].memref.buffer;
	key_buf_len = params[2].memref.size;

	if (index >= ICE_MAX_KEY_IDX) {
		EMSG("ICE set_key: invalid slot %u (max %u)", index,
		     ICE_MAX_KEY_IDX - 1);
		return TEE_ERROR_BAD_PARAMETERS;
	}
	if (!key_buf) {
		EMSG("ICE set_key: NULL key buffer");
		return TEE_ERROR_BAD_PARAMETERS;
	}

	res = ice_check_data_unit_size(data_unit_size);
	if (res != TEE_SUCCESS)
		return res;

	res = ice_get_key_layout(cap_index, &key_size, &salt_size);
	if (res != TEE_SUCCESS)
		return res;

	if (key_buf_len < key_size + salt_size) {
		EMSG("ICE set_key: key buf too small: got %u need %u",
		     key_buf_len, key_size + salt_size);
		return TEE_ERROR_BAD_PARAMETERS;
	}

	/*
	 * Copy the key/salt out of the shared normal-world buffer into a
	 * secure on-stack buffer before use, so validation and register
	 * programming below work on a copy the caller can no longer alter,
	 * then wipe the copy on every exit path.
	 */
	memcpy(key_buf_local, key_buf, key_size + salt_size);

	if (ice_key_is_all_zeros(key_buf_local, key_size)) {
		EMSG("ICE set_key: all-zero key rejected");
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}
	if (salt_size &&
	    ice_key_is_all_zeros(key_buf_local + key_size, salt_size)) {
		EMSG("ICE set_key: all-zero salt rejected");
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	res = ice_get_base(&base);
	if (res != TEE_SUCCESS)
		goto out;

	ice_program_slot(base, index, cap_index, data_unit_size, key_buf_local,
			 key_size, salt_size);
out:
	memzero_explicit(key_buf_local, sizeof(key_buf_local));
	return res;
}
