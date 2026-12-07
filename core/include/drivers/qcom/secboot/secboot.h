/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __DRIVERS_QCOM_SECBOOT_SECBOOT_H
#define __DRIVERS_QCOM_SECBOOT_SECBOOT_H

#include <compiler.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>

struct qcom_secboot_device_ids {
	uint32_t oem_id;
	uint32_t model_id;
	uint32_t jtag_id;
	uint32_t serial_num;
};

/* Is secure boot (authentication) enabled on this device? */
TEE_Result qcom_secboot_is_enabled(bool *enabled);

/* Is the serial-number fuse used as part of device binding? */
TEE_Result qcom_secboot_is_use_serial_num_enabled(bool *enabled);

/* Read the OEM root-of-trust anchor hash (PK_HASH0). */
TEE_Result qcom_secboot_get_root_of_trust(uint8_t *hash, size_t len);

/* Read the OEM/model/JTAG/serial device-identity fuses. */
TEE_Result qcom_secboot_get_device_ids(struct qcom_secboot_device_ids *ids);

/* Read the SoC family/device word from TCSR_SOC_HW_VERSION. */
TEE_Result qcom_secboot_get_soc_hw_version(uint32_t *fam_dev);

/*
 * Segment/hash-table digest size for @root_cert_sel; unrelated to
 * cert-chain or root-of-trust hashing.
 */
TEE_Result qcom_secboot_get_segment_hash_len(uint32_t root_cert_sel,
					     uint32_t *hash_len);

/* Is code-signing EKU enforcement required for this device? */
TEE_Result qcom_secboot_get_eku_enforcement_en(bool *enabled);

#ifdef CFG_QCOM_PAS_ARB_SEP_BANK
/*
 * Read the anti-rollback version of the fuse bank of the image with @sw_id.
 * @valid is false, and @version 0, when the image has no fuse bank or
 * anti-rollback is not enabled: there is then no floor to enforce. The floor
 * only applies with secure boot, which callers check.
 */
TEE_Result qcom_secboot_get_image_arb_version(uint32_t sw_id,
					      uint32_t *version, bool *valid);

/*
 * Advance the fuse bank of the image with @sw_id to @version, saturating at
 * the capacity of the bank, if the image has a bank and anti-rollback is
 * enabled. Fails if the bank is already above @version. Irreversible.
 */
TEE_Result qcom_secboot_blow_image_arb_version(uint32_t sw_id,
					       uint32_t version);
#else
static inline TEE_Result
qcom_secboot_get_image_arb_version(uint32_t sw_id __unused,
				   uint32_t *version __unused,
				   bool *valid __unused)
{
	return TEE_ERROR_NOT_SUPPORTED;
}

static inline TEE_Result
qcom_secboot_blow_image_arb_version(uint32_t sw_id __unused,
				    uint32_t version __unused)
{
	return TEE_ERROR_NOT_SUPPORTED;
}
#endif

#endif /* __DRIVERS_QCOM_SECBOOT_SECBOOT_H */
