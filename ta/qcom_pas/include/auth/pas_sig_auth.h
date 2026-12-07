/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __AUTH_PAS_SIG_AUTH_H
#define __AUTH_PAS_SIG_AUTH_H

#include <tee_internal_api.h>

#include "pas_fuse.h"
#include "pas_mbn.h"
#include "pas_meta.h"

/*
 * Pick the firmware-segment hash-table digest size for @slot's signed
 * root cert, so the caller can size the hash table before parsing it.
 */
TEE_Result pas_sig_auth_segment_hash_len(const struct pas_md_slot *slot,
					 uint32_t *segment_hash_len);

/*
 * Authenticate @hs's signing chain, root-of-trust, and device bindings,
 * then check the metadata against its ELF-header hash-table entry.
 */
TEE_Result pas_sig_auth_verify_image(const struct pas_mbn *hs,
				     const uint8_t *meta_data,
				     size_t meta_data_size,
				     uint32_t pas_id,
				     uint32_t segment_hash_len,
				     const uint8_t *anchor);

/*
 * Advance the device's PIL anti-rollback floor to @hs's OEM metadata
 * version, once the image it belongs to has been verified. Another image
 * sharing the counter may have raised the floor since INIT_IMAGE checked
 * this one, so an image now below the floor is refused with
 * TEE_ERROR_SECURITY. The floor only applies with secure boot, so nothing
 * changes when @secboot_state is PAS_SECBOOT_OFF. Nothing is checked or
 * advanced either unless CFG_QCOM_PAS_ARB is enabled. With
 * CFG_QCOM_PAS_ARB_TME the floor is the per-SW_ID version TME tracks, and
 * advancing it asks TME to commit the recorded versions. With
 * CFG_QCOM_PAS_ARB_SEP_BANK an image the policy gives a separate fuse bank
 * has the floor of that bank, which images may share, and
 * advancing it programs the bank.
 */
TEE_Result pas_sig_auth_commit_rollback(const struct pas_mbn *hs,
					uint32_t pas_id,
					enum pas_secboot_state secboot_state);

#endif /* __AUTH_PAS_SIG_AUTH_H */
