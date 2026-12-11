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
 * Verify @hs's OEM certificate chain against the root-of-trust @anchor,
 * with root certificate @root_cert_sel when the device has several, and
 * its OEM signature.
 */
TEE_Result pas_sig_auth_verify_image(const struct pas_hash_segment_info *hs,
				     uint32_t root_cert_sel,
				     const uint8_t *anchor);

/*
 * Refuse @hs with TEE_ERROR_SECURITY if its OEM metadata version is below
 * the device's PIL anti-rollback floor. The floor only applies with secure
 * boot, so no image is refused for its version when @secboot_state is
 * PAS_SECBOOT_OFF or anti-rollback is not enabled.
 */
TEE_Result pas_sig_auth_check_rollback(const struct pas_hash_segment_info *hs,
				       uint32_t pas_id,
				       enum pas_secboot_state secboot_state);

/*
 * Advance the device's PIL anti-rollback floor to @hs's OEM metadata
 * version, once the image it belongs to has been verified. Another image
 * sharing the counter may have raised the floor since INIT_IMAGE checked
 * this one, so an image now below the floor is refused with
 * TEE_ERROR_SECURITY. The floor only applies with secure boot, so nothing
 * changes when @secboot_state is PAS_SECBOOT_OFF or anti-rollback is not
 * enabled.
 */
TEE_Result pas_sig_auth_commit_rollback(const struct pas_hash_segment_info *hs,
					uint32_t pas_id,
					enum pas_secboot_state secboot_state);

#endif /* __AUTH_PAS_SIG_AUTH_H */
