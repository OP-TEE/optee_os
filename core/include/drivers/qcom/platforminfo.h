/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __DRIVERS_QCOM_PLATFORMINFO_H
#define __DRIVERS_QCOM_PLATFORMINFO_H

#include <stdint.h>
#include <tee_api_types.h>

/*
 * Known types of the board the SoC is running on, as reported by the boot
 * firmware. Values must not be changed; new types are added at the end.
 */
enum platforminfo_type {
	PLATFORMINFO_TYPE_UNKNOWN = 0x00,
	PLATFORMINFO_TYPE_SURF = 0x01,
	PLATFORMINFO_TYPE_FFA = 0x02,
	PLATFORMINFO_TYPE_FLUID = 0x03,
	PLATFORMINFO_TYPE_FUSION = 0x04,
	PLATFORMINFO_TYPE_OEM = 0x05,
	PLATFORMINFO_TYPE_QT = 0x06,
	PLATFORMINFO_TYPE_CDP = PLATFORMINFO_TYPE_SURF,
	PLATFORMINFO_TYPE_MTP = 0x08,
	PLATFORMINFO_TYPE_LIQUID = 0x09,
	PLATFORMINFO_TYPE_DRAGONBOARD = 0x0A,
	PLATFORMINFO_TYPE_QRD = 0x0B,
	PLATFORMINFO_TYPE_EVB = 0x0C,
	PLATFORMINFO_TYPE_HRD = 0x0D,
	PLATFORMINFO_TYPE_DTV = 0x0E,
	PLATFORMINFO_TYPE_RUMI = 0x0F,
	PLATFORMINFO_TYPE_VIRTIO = 0x10,
	PLATFORMINFO_TYPE_GOBI = 0x11,
	PLATFORMINFO_TYPE_CBH = 0x12,
	PLATFORMINFO_TYPE_BTS = 0x13,
	PLATFORMINFO_TYPE_XPM = 0x14,
	PLATFORMINFO_TYPE_RCM = 0x15,
	PLATFORMINFO_TYPE_DMA = 0x16,
	PLATFORMINFO_TYPE_STP = 0x17,
	PLATFORMINFO_TYPE_SBC = 0x18,
	PLATFORMINFO_TYPE_ADP = 0x19,
	PLATFORMINFO_TYPE_CHI = 0x1A,
	PLATFORMINFO_TYPE_SDP = 0x1B,
	PLATFORMINFO_TYPE_RRP = 0x1C,
	PLATFORMINFO_TYPE_CLS = 0x1D,
	PLATFORMINFO_TYPE_TTP = 0x1E,
	PLATFORMINFO_TYPE_HDK = 0x1F,
	PLATFORMINFO_TYPE_IOT = 0x20,
	PLATFORMINFO_TYPE_ATP = 0x21,
	PLATFORMINFO_TYPE_IDP = 0x22,
	PLATFORMINFO_TYPE_AEDK = 0x23,
	PLATFORMINFO_TYPE_WDP = 0x24,
	PLATFORMINFO_TYPE_QAM = 0x25,
	PLATFORMINFO_TYPE_QXR = 0x26,
	PLATFORMINFO_TYPE_X100 = 0x27,
	PLATFORMINFO_TYPE_CRD = 0x28,
	PLATFORMINFO_TYPE_QQVP = 0x29,
	PLATFORMINFO_TYPE_DCP = 0x2A,
	PLATFORMINFO_TYPE_QCB = 0x2B,
	PLATFORMINFO_TYPE_QAR = 0x2C,
	PLATFORMINFO_TYPE_WRD = 0x2D,
	PLATFORMINFO_TYPE_COME = 0x2E,
	PLATFORMINFO_TYPE_EVK = 0x2F,
	PLATFORMINFO_TYPE_TDP = 0x30,
	PLATFORMINFO_TYPE_OMTP = 0x31,
	PLATFORMINFO_TYPE_ITPS = 0x32,
	PLATFORMINFO_TYPE_ITP = 0x33,
	PLATFORMINFO_TYPE_EITP = 0x34,

	PLATFORMINFO_NUM_TYPES,
	PLATFORMINFO_TYPE_32BITS = 0x7FFFFFFF
};

/*
 * Board identification
 */
struct platforminfo {
	/* Type of the board, see enum platforminfo_type */
	uint32_t type;
	/* Version, major in the upper 16 bits and minor in the lower */
	uint32_t version;
	/* Board-specific variant of the type */
	uint32_t subtype;
};

/*
 * platforminfo_get_info() - Get the board identification.
 * @info: [out] board identification
 *
 * Return:
 *   TEE_SUCCESS               @info is filled
 *   TEE_ERROR_BAD_STATE       socinfo is not initialized (not available in
 *                             SMEM, or not read yet)
 *   TEE_ERROR_ITEM_NOT_FOUND  the boot firmware does not report them
 *   TEE_ERROR_BAD_PARAMETERS  @info is NULL
 */
TEE_Result platforminfo_get_info(struct platforminfo *info);

#endif /* __DRIVERS_QCOM_PLATFORMINFO_H */
