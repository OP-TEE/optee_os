/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __PROVISION_H__
#define __PROVISION_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>
#include <util.h>

#include "provision_backend.h"

/* Value of fuse_entry::operation that programs the given values */
#define PROVISION_OP_BLOW	0x00

/*
 * One fuse list entry. The layout is shared by all data formats, the numeric
 * values of @region and @operation (other than PROVISION_OP_BLOW) are defined
 * by the format and are interpreted through struct provision_policy.
 */
struct fuse_entry {
	uint32_t region;
	uint32_t addr;
	uint32_t lsb_val;
	uint32_t msb_val;
	uint32_t operation;
} __packed;

/* Programming groups, a format maps its region values onto these */
enum provision_category {
	PROV_CAT_NONE = 0,	/* Not a valid region: never programmed */
	PROV_CAT_GENERAL,
	PROV_CAT_SECBOOT,
	PROV_CAT_SHK,
	PROV_CAT_OEM_CONFIG,
	PROV_CAT_FEC_EN,
	PROV_CAT_RW_PERM,
	PROV_CAT_READ_PERM,
	PROV_CAT_WRITE_PERM,
	PROV_CAT_OEM_SPARE,
	PROV_CAT_PRODUCT_SEED,
};

struct provision_policy;

/* One programming step. @category is passed to @fn unchanged. */
struct provision_pass {
	TEE_Result (*fn)(const struct provision_backend *be,
			 const struct provision_policy *pol,
			 enum provision_category category,
			 const struct fuse_entry *entries, uint32_t count,
			 bool *fuses_blown);
	enum provision_category category;
};

/* What differs between data formats */
struct provision_policy {
	/* Group of the entries of @region */
	enum provision_category (*category)(uint32_t region);
	/* Whether the row of @entry has FEC bits */
	TEE_Result (*row_has_fec)(const struct provision_backend *be,
				  const struct fuse_entry *entry,
				  bool *has_fec);
	/* Whether the row, currently holding @cur, already has @entry's bits */
	bool (*row_programmed)(const uint32_t cur[2],
			       const struct fuse_entry *entry, bool has_fec);
	/* Value to program for @entry */
	void (*row_value)(const struct fuse_entry *entry, bool has_fec,
			  uint32_t data[2]);
	/*
	 * Bits of the permission rows that guard @region, 0 if the region is
	 * not checked. Optional.
	 */
	uint64_t (*perm_mask)(uint32_t region);
	/* Steps in the order they are run */
	const struct provision_pass *passes;
	size_t num_passes;
};

/*
 * Check the read and write permission fuses of the region of @entry before
 * its rows are accessed. Both are expected to be disabled together:
 * - both disabled: @locked is set, the region is already provisioned and its
 *   rows must neither be read nor written
 * - both enabled: @locked is cleared, the region can be programmed
 * - only one disabled: TEE_ERROR_SECURITY
 * A region without permission bits, or a backend that cannot read the
 * permission rows, is not checked.
 */
TEE_Result provision_check_perm(const struct provision_backend *be,
				const struct provision_policy *pol,
				const struct fuse_entry *entry, bool *locked);

/* Program the BLOW entries of @category, one row at a time */
TEE_Result provision_blow_category(const struct provision_backend *be,
				   const struct provision_policy *pol,
				   enum provision_category category,
				   const struct fuse_entry *entries,
				   uint32_t count, bool *fuses_blown);

/*
 * Run the passes of @pol over @entries between be->begin() and be->end().
 * @fuses_blown reports confirmed row writes, including on error. A false
 * value does not exclude partial programming by a failed row operation.
 */
TEE_Result provision_run(const struct provision_backend *be,
			 const struct provision_policy *pol,
			 const struct fuse_entry *entries, uint32_t count,
			 bool *fuses_blown);

/*
 * Program the fuses described by the rev 3 image in @data, @fuses_blown as for
 * provision_run(). An absent image is not an error.
 */
TEE_Result provision_execute_v3(const struct provision_backend *be,
				const uint8_t *data, size_t len,
				bool *fuses_blown);

/* Commit the recorded image versions to the anti-rollback fuses */
TEE_Result provision_commit_rollback(void);

void provision_reset_device(void);

#endif /* __PROVISION_H__ */
