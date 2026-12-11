// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <inttypes.h>
#include <kernel/panic.h>
#include <string.h>
#include <string_ext.h>
#include <trace.h>
#include <util.h>

#include "provision.h"

TEE_Result provision_check_perm(const struct provision_backend *be,
				const struct provision_policy *pol,
				const struct fuse_entry *entry, bool *locked)
{
	uint64_t write_disable = 0;
	uint64_t read_disable = 0;
	TEE_Result res = TEE_SUCCESS;
	uint64_t mask = 0;
	bool read_off = false;
	bool write_off = false;

	*locked = false;
	if (!pol->perm_mask || !be->read_perm)
		return TEE_SUCCESS;

	mask = pol->perm_mask(entry->region);
	if (!mask) {
		IMSG("TMPDBG: perm check 0x%08"PRIx32": region %"PRIu32
		     " has no mask", entry->addr, (uint32_t)entry->region); /* TEMP, remove */
		return TEE_SUCCESS;
	}

	res = be->read_perm(&read_disable, &write_disable);
	if (res != TEE_SUCCESS) {
		EMSG("Failed to read the permission fuses: %#"PRIx32, res);
		return res;
	}

	read_off = read_disable & mask;
	write_off = write_disable & mask;
	if (read_off != write_off) {
		EMSG("Read and write permissions do not match for 0x%08"PRIx32,
		     entry->addr);
		return TEE_ERROR_SECURITY;
	}

	IMSG("TMPDBG: perm check 0x%08"PRIx32": read_off %d write_off %d",
	     entry->addr, read_off, write_off); /* TEMP, remove */
	*locked = read_off;
	return TEE_SUCCESS;
}

TEE_Result provision_blow_category(const struct provision_backend *be,
				   const struct provision_policy *pol,
				   enum provision_category category,
				   const struct fuse_entry *entries,
				   uint32_t count, bool *fuses_blown)
{
	TEE_Result res = TEE_SUCCESS;
	uint32_t current_data[2] = {0};
	uint32_t fuse_data[2] = {0};
	bool has_fec = false;
	bool locked = false;
	uint32_t i = 0;

	for (i = 0; i < count; i++) {
		const struct fuse_entry *entry = &entries[i];

		if (pol->category(entry->region) != category ||
		    entry->operation != PROVISION_OP_BLOW ||
		    (entry->lsb_val == 0 && entry->msb_val == 0))
			continue;

		IMSG("TMPDBG: blow cat %d: entry %"PRIu32" addr 0x%08"PRIx32,
		     (int)category, i, entry->addr); /* TEMP, remove */
		res = provision_check_perm(be, pol, entry, &locked);
		if (res != TEE_SUCCESS)
			goto out;
		if (locked) {
			IMSG("Fuse at 0x%08"PRIx32" is locked, skipping",
			     entry->addr);
			continue;
		}

		res = pol->row_has_fec(be, entry, &has_fec);
		IMSG("TMPDBG: blow addr 0x%08"PRIx32": has_fec %d res %#"PRIx32,
		     entry->addr, has_fec, res); /* TEMP, remove */
		if (res != TEE_SUCCESS) {
			EMSG("Failed to check FEC for addr 0x%08"PRIx32
			     ": error=%#"PRIx32, entry->addr, res);
			res = TEE_ERROR_GENERIC;
			goto out;
		}

		res = be->read_row(entry->addr, current_data);
		if (res != TEE_SUCCESS) {
			EMSG("Failed to read fuse at 0x%08"PRIx32
			     ": error=%#"PRIx32, entry->addr, res);
			res = TEE_ERROR_GENERIC;
			goto out;
		}

		/* Check if fuse bits are already blown */
		if (pol->row_programmed(current_data, entry, has_fec)) {
			IMSG("Fuse at 0x%08"PRIx32 " already provisioned",
			     entry->addr);
			continue;
		}

		pol->row_value(entry, has_fec, fuse_data);

		IMSG("TMPDBG: blow addr 0x%08"PRIx32": writing row",
		     entry->addr); /* TEMP, remove */
		res = be->write_row(entry->addr, fuse_data);
		IMSG("TMPDBG: blow addr 0x%08"PRIx32": write res %#"PRIx32,
		     entry->addr, res); /* TEMP, remove */
		if (res != TEE_SUCCESS) {
			EMSG("Failed to write fuse at 0x%08"PRIx32
			     ": error=%#"PRIx32, entry->addr, res);
			res = TEE_ERROR_GENERIC;
			goto out;
		}

		if (fuses_blown)
			*fuses_blown = true;
	}

out:
	memzero_explicit(current_data, sizeof(current_data));
	memzero_explicit(fuse_data, sizeof(fuse_data));
	return res;
}

TEE_Result provision_run(const struct provision_backend *be,
			 const struct provision_policy *pol,
			 const struct fuse_entry *entries, uint32_t count,
			 bool *fuses_blown)
{
	TEE_Result cleanup_res = TEE_SUCCESS;
	TEE_Result res = TEE_ERROR_GENERIC;
	bool any_blown = false;
	size_t n = 0;

	IMSG("TMPDBG: run: %"PRIu32" entries, %zu passes", count,
	     pol->num_passes); /* TEMP, remove */
	res = be->begin();
	IMSG("TMPDBG: run: backend begin res %#"PRIx32, res); /* TEMP, remove */
	if (res != TEE_SUCCESS) {
		EMSG("Failed to initialize the fuse backend: 0x%"PRIx32, res);
		return res;
	}

	for (n = 0; n < pol->num_passes; n++) {
		const struct provision_pass *pass = &pol->passes[n];

		IMSG("TMPDBG: run: pass %zu category %d start", n,
		     (int)pass->category); /* TEMP, remove */
		res = pass->fn(be, pol, pass->category, entries, count,
			       &any_blown);
		IMSG("TMPDBG: run: pass %zu res %#"PRIx32" blown=%d", n, res,
		     any_blown); /* TEMP, remove */
		if (res != TEE_SUCCESS)
			break;
	}

	if (fuses_blown)
		*fuses_blown = any_blown;
	cleanup_res = be->end();
	IMSG("TMPDBG: run: backend end res %#"PRIx32, cleanup_res); /* TEMP, remove */
	return res != TEE_SUCCESS ? res : cleanup_res;
}

void provision_reset_device(void)
{
	IMSG("Fuse provisioning complete - manual reset required from U-Boot");
}
