/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __PTA_QCOM_FUSE_H
#define __PTA_QCOM_FUSE_H

/*
 * Interface to the pseudo TA which exposes Qualcomm fuse state to
 * user-mode TAs that cannot access the fuse driver directly.
 */

#define PTA_QCOM_FUSE_UUID { 0x6b46384c, 0x4a3e, 0x4b9d, \
		{ 0xa8, 0x2f, 0x1c, 0x3d, 0xe5, 0x9f, 0xa2, 0x11 } }

/*
 * Query whether secure boot is enabled.
 *
 * [out] params[0].value.a:	1 if secure boot is enabled, 0 otherwise
 */
#define PTA_QCOM_FUSE_GET_SECBOOT_STATE		1

#define PTA_QCOM_FUSE_ROOT_OF_TRUST_SIZE	48

/*
 * Read the OEM root-of-trust digest.
 *
 * [out] params[0].memref:	buffer receiving the digest; must be at least
 *				PTA_QCOM_FUSE_ROOT_OF_TRUST_SIZE bytes
 */
#define PTA_QCOM_FUSE_GET_ROOT_OF_TRUST		2

/*
 * Read device-identity fields.
 *
 * [out] params[0].value.a:	OEM_ID
 * [out] params[0].value.b:	MODEL_ID
 * [out] params[1].value.a:	JTAG_ID (masked to authentication bits)
 * [out] params[1].value.b:	serial number
 */
#define PTA_QCOM_FUSE_GET_DEVICE_IDS		3

/*
 * Read the SOC hardware version family|device field.
 *
 * [out] params[0].value.a:	family|device number
 */
#define PTA_QCOM_FUSE_GET_SOC_HW_VERSION	4

/*
 * Read the firmware-segment hash digest size for a root_cert_sel index.
 *
 * [in]  params[0].value.a:	root_cert_sel (0-3)
 * [out] params[0].value.b:	digest size in bytes (32=SHA-256, 48=SHA-384)
 */
#define PTA_QCOM_FUSE_GET_SEGMENT_HASH_LEN	5

/*
 * Query whether Extended Key Usage enforcement is fused on.
 *
 * [out] params[0].value.a:	1 if EKU enforcement is enabled, 0 otherwise
 */
#define PTA_QCOM_FUSE_GET_EKU_ENFORCEMENT_EN	6

/*
 * Query the APPS serial-number binding override fuse.
 *
 * [out] params[0].value.a:	1 if the override is blown, 0 otherwise
 */
#define PTA_QCOM_FUSE_GET_USE_SERIAL_NUM	7

/*
 * Read the PIL subsystem anti-rollback device version.
 *
 * [out] params[0].value.a:	device version (0 if anti-rollback is off)
 */
#define PTA_QCOM_FUSE_GET_PIL_ROLLBACK_VERSION	8

/*
 * Advance the PIL subsystem anti-rollback fuse to a new device version.
 *
 * [in] params[0].value.a:	image version to record as the new floor
 */
#define PTA_QCOM_FUSE_BLOW_PIL_ROLLBACK_VERSION	9

/*
 * Read the multiple-root-certificate (MRC) provisioning state.
 *
 * [out] params[0].value.a:	number of provisioned roots (1 when disabled)
 * [out] params[1].value.a:	per-index activation bitmap
 * [out] params[1].value.b:	per-index revocation bitmap
 */
#define PTA_QCOM_FUSE_GET_MRC_INFO		10

/*
 * Read the anti-rollback (ARB) version TME holds for a software image.
 * Only available when the platform keeps image ARB in TME
 * (CFG_QCOM_PAS_ARB_TME), TEE_ERROR_NOT_SUPPORTED otherwise.
 *
 * [in/out] params[0].value.a:	in: SW_ID of the image
 * [in/out] params[0].value.b:	out: OEM ARB version
 * [out]    params[1].value.a:	1 if the version is valid, 0 otherwise
 */
#define PTA_QCOM_FUSE_GET_ARB_VERSION		11

/*
 * Ask TME to commit the image ARB versions it recorded while authenticating
 * images. The fuses are one-time-programmable, so this is irreversible.
 * Only available when the platform keeps image ARB in TME
 * (CFG_QCOM_PAS_ARB_TME), TEE_ERROR_NOT_SUPPORTED otherwise.
 *
 * No parameters.
 */
#define PTA_QCOM_FUSE_UPDATE_ROLLBACK_VERSION	12

/*
 * Read the anti-rollback version of the fuse bank of a software image. Only
 * available when the platform keeps the ARB of some images in
 * fuse banks (CFG_QCOM_PAS_ARB_SEP_BANK), TEE_ERROR_NOT_SUPPORTED otherwise.
 *
 * [in/out] params[0].value.a:	in: SW_ID of the image
 * [in/out] params[0].value.b:	out: ARB version of the bank
 * [out]    params[1].value.a:	1 if the image has a bank and anti-rollback
 *				is enabled, 0 otherwise
 */
#define PTA_QCOM_FUSE_GET_IMAGE_ARB_VERSION	13

/*
 * Advance the anti-rollback fuse bank of a software image to a new version.
 * The fuses are one-time-programmable, so this is irreversible. Only
 * available when the platform keeps the ARB of some images in
 * fuse banks (CFG_QCOM_PAS_ARB_SEP_BANK), TEE_ERROR_NOT_SUPPORTED otherwise.
 *
 * [in] params[0].value.a:	SW_ID of the image
 * [in] params[0].value.b:	image version to record as the new floor
 */
#define PTA_QCOM_FUSE_BLOW_IMAGE_ARB_VERSION	14

#endif /* __PTA_QCOM_FUSE_H */
