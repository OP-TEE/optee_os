// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

/*
 * Secure-boot state and device identity, read from the memory-mapped
 * security-control registers. The registers are mapped here, not through the
 * QFPROM fuse-blow driver, so this driver neither needs nor initializes it.
 */

#include <config.h>
#include <drivers/qcom/secboot/secboot.h>
#include <inttypes.h>
#include <io.h>
#include <mm/core_memprot.h>
#include <mm/core_mmu.h>
#include <secboot_target.h>
#include <string.h>
#include <trace.h>
#include <utee_defines.h>
#include <util.h>

#include "secboot_priv.h"

register_phys_mem_pgdir(MEM_AREA_IO_SEC, TCSR_SOC_HW_VERSION_ADDR,
			CORE_MMU_PGDIR_SIZE);
register_phys_mem_pgdir(MEM_AREA_IO_SEC, SECURITY_CONTROL_BASE,
			CORE_MMU_PGDIR_SIZE);

static TEE_Result read_sense_reg(uint32_t offset, uint32_t *out)
{
	vaddr_t virt_addr = (vaddr_t)phys_to_virt(SECURITY_CONTROL_BASE +
			offset, MEM_AREA_IO_SEC, sizeof(uint32_t));

	if (!virt_addr)
		return TEE_ERROR_BAD_STATE;

	*out = io_read32(virt_addr);

	return TEE_SUCCESS;
}

TEE_Result qcom_secboot_is_enabled(bool *enabled)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t val = 0;

	if (!enabled)
		return TEE_ERROR_BAD_PARAMETERS;

	res = read_sense_reg(SECURE_BOOT_APPS_OFFSET, &val);
	if (res)
		return res;

	*enabled = (val & SECURE_BOOT_AUTH_EN_BMSK) != 0;

	return TEE_SUCCESS;
}

TEE_Result qcom_secboot_is_use_serial_num_enabled(bool *enabled)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t val = 0;

	if (!enabled)
		return TEE_ERROR_BAD_PARAMETERS;

	res = read_sense_reg(SECURE_BOOT_APPS_OFFSET, &val);
	if (res)
		return res;

	*enabled = (val & SECURE_BOOT_USE_SERIAL_NUM_BMSK) != 0;

	return TEE_SUCCESS;
}

#ifdef CFG_QCOM_PAS_ARB_SEP_BANK
TEE_Result secboot_image_arb_enabled(bool *enabled)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t val = 0;

	res = read_sense_reg(OEM_CONFIG5_OFFSET, &val);
	if (res)
		return res;

	*enabled = (val & PIL_ANTI_ROLL_EN_BMSK) == PIL_ANTI_ROLL_EN_BMSK;

	return TEE_SUCCESS;
}
#endif

#ifdef SECBOOT_ROOT_OF_TRUST_SENSE_OFFSET
/*
 * The root-of-trust hash is spread over SECBOOT_ROOT_OF_TRUST_SENSE_REG_COUNT
 * consecutive registers which alternately hold 32 and 24 bits of it, least
 * significant bit first.
 */
static TEE_Result read_root_of_trust(uint8_t *hash, size_t len)
{
	size_t bit_pos = 0;
	size_t reg = 0;

	memset(hash, 0, len);

	for (reg = 0; reg < SECBOOT_ROOT_OF_TRUST_SENSE_REG_COUNT; reg++) {
		uint32_t width = (reg % 2) ? 24 : 32;
		uint32_t value = 0;
		uint32_t bit = 0;
		TEE_Result res = TEE_ERROR_GENERIC;

		res = read_sense_reg(SECBOOT_ROOT_OF_TRUST_SENSE_OFFSET +
				     reg * sizeof(uint32_t), &value);
		if (res)
			return res;

		for (bit = 0; bit < width && bit_pos < len * 8;
		     bit++, bit_pos++) {
			if (value & BIT32(bit))
				hash[bit_pos / 8] |= U(1) << (bit_pos % 8);
		}
	}

	return bit_pos == len * 8 ? TEE_SUCCESS : TEE_ERROR_BAD_FORMAT;
}
#else
static TEE_Result read_root_of_trust(uint8_t *hash, size_t len)
{
	size_t off = 0;

	for (off = 0; off < len; off += sizeof(uint32_t)) {
		TEE_Result res = TEE_ERROR_GENERIC;
		uint32_t word = 0;

		res = read_sense_reg(PK_HASH0_OFFSET + off, &word);
		if (res)
			return res;

		memcpy(hash + off, &word, sizeof(word));
	}

	return TEE_SUCCESS;
}
#endif

TEE_Result qcom_secboot_get_root_of_trust(uint8_t *hash, size_t len)
{
	if (!hash)
		return TEE_ERROR_BAD_PARAMETERS;

	if (len != SECBOOT_ROOT_OF_TRUST_BYTE_SIZE)
		return TEE_ERROR_BAD_PARAMETERS;

	return read_root_of_trust(hash, len);
}

TEE_Result qcom_secboot_get_device_ids(struct qcom_secboot_device_ids *ids)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t val = 0;

	if (!ids)
		return TEE_ERROR_BAD_PARAMETERS;

	res = read_sense_reg(OEM_ID_OFFSET, &val);
	if (res)
		return res;
	ids->oem_id = (val & OEM_ID_BMSK) >> OEM_ID_SHFT;
	ids->model_id = (val & MODEL_ID_BMSK) >> MODEL_ID_SHFT;

	res = read_sense_reg(JTAG_ID_OFFSET, &val);
	if (res)
		return res;
	ids->jtag_id = (val & JTAG_ID_AUTH_BMSK) >> JTAG_ID_AUTH_SHFT;

	res = read_sense_reg(SERIAL_NUM_OFFSET, &ids->serial_num);
	if (res)
		return res;

	return TEE_SUCCESS;
}

#define SEGMENT_HASH_ROOT_CERT_SEL_MAX	3U

/*
 * Return the hash algorithm's digest size (SHA-256 or SHA-384) selected
 * for the root cert at @root_cert_sel, per the OEM_CONFIG2 fuse row.
 */
TEE_Result qcom_secboot_get_segment_hash_len(uint32_t root_cert_sel,
					     uint32_t *hash_len)
{
	if (!hash_len)
		return TEE_ERROR_BAD_PARAMETERS;

	if (root_cert_sel > SEGMENT_HASH_ROOT_CERT_SEL_MAX)
		return TEE_ERROR_BAD_PARAMETERS;

	if (IS_ENABLED(CFG_QCOM_SEGMENT_HASH_SELECT)) {
		TEE_Result res = TEE_ERROR_GENERIC;
		uint32_t val = 0;

		res = read_sense_reg(OEM_CONFIG2_OFFSET, &val);
		if (res)
			return res;

		if (val & BIT32(SEGMENT_HASH_FUNCTION_SELECT0_SHFT +
				root_cert_sel))
			*hash_len = TEE_SHA256_HASH_SIZE;
		else
			*hash_len = TEE_SHA384_HASH_SIZE;
	} else {
		*hash_len = TEE_SHA384_HASH_SIZE;
	}

	return TEE_SUCCESS;
}

TEE_Result qcom_secboot_get_eku_enforcement_en(bool *enabled)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t val = 0;

	if (!enabled)
		return TEE_ERROR_BAD_PARAMETERS;

	res = read_sense_reg(OEM_CONFIG2_OFFSET, &val);
	if (res)
		return res;

	*enabled = val & BIT32(EKU_ENFORCEMENT_EN_SHFT);

	return TEE_SUCCESS;
}

TEE_Result qcom_secboot_get_soc_hw_version(uint32_t *fam_dev)
{
	static vaddr_t soc_hw_version_addr;
	uint32_t val = 0;

	if (!fam_dev)
		return TEE_ERROR_BAD_PARAMETERS;

	if (!soc_hw_version_addr) {
		soc_hw_version_addr =
			(vaddr_t)phys_to_virt(TCSR_SOC_HW_VERSION_ADDR,
					      MEM_AREA_IO_SEC,
					      sizeof(uint32_t));
		if (!soc_hw_version_addr)
			return TEE_ERROR_GENERIC;
	}

	val = io_read32(soc_hw_version_addr);
	*fam_dev = (val & SOC_HW_VERSION_FAM_DEV_BMSK) >>
		   SOC_HW_VERSION_FAM_DEV_SHFT;

	return TEE_SUCCESS;
}
