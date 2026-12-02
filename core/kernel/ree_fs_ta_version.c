// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2017, 2019, Linaro Limited
 * Copyright (c) 2026, Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

/*
 * TA and subkey version databases ("ta_ver.db" and "subkey_ver.db"),
 * holding the anti-rollback version floor of TAs and subkeys. Used by the
 * REE FS TA store and by the secure storage TA management pseudo TA, so
 * this file is built when either is enabled.
 */

#include <config.h>
#include <kernel/mutex.h>
#include <kernel/ree_fs_ta.h>
#include <string.h>
#include <tee/tee_fs.h>
#include <tee/tee_pobj.h>
#include <tee_api_defines.h>
#include <tee_api_defines_extensions.h>
#include <tee_api_types.h>

struct ver_db_entry {
	uint8_t uuid[sizeof(TEE_UUID)];
	uint32_t version;
};

struct ver_db_hdr {
	uint32_t db_version;
	uint32_t nb_entries;
};

static const char ta_ver_db[] = "ta_ver.db";
static const char subkey_ver_db[] = "subkey_ver.db";
static struct mutex ver_db_mutex = MUTEX_INITIALIZER;

/*
 * The version floor these databases hold is only meaningful while it
 * cannot be lowered.
 * CFG_TA_VERSION_DB_RPMB keeps them in RPMB, out of reach of a normal world
 * which can otherwise delete the REE FS and drop the floor to zero.
 */
static uint32_t ver_db_storage_id(void)
{
	if (IS_ENABLED(CFG_TA_VERSION_DB_RPMB))
		return TEE_STORAGE_PRIVATE_RPMB;

	return TEE_STORAGE_PRIVATE;
}

static TEE_Result check_update_version(const char *db_name,
				       const uint8_t uuid[sizeof(TEE_UUID)],
				       uint32_t version)
{
	struct ver_db_entry db_entry = { };
	const struct tee_file_operations *ops = NULL;
	struct tee_file_handle *fh = NULL;
	TEE_Result res = TEE_SUCCESS;
	bool entry_found = false;
	size_t len = 0;
	unsigned int i = 0;
	struct ver_db_hdr db_hdr = { };
	struct tee_pobj pobj = {
		.obj_id = (void *)db_name,
		.obj_id_len = strlen(db_name) + 1,
	};

	ops = tee_svc_storage_file_ops(ver_db_storage_id());
	if (!ops)
		return TEE_SUCCESS; /* Compiled with no secure storage */

	mutex_lock(&ver_db_mutex);

	res = ops->open(&pobj, NULL, &fh);
	if (res != TEE_SUCCESS && res != TEE_ERROR_ITEM_NOT_FOUND)
		goto out;

	if (res == TEE_ERROR_ITEM_NOT_FOUND) {
		/* Database does not exist: create and initialize header */
		res = ops->create(&pobj, false, NULL, 0, NULL, 0, &db_hdr, NULL,
				   sizeof(db_hdr), &fh);
		if (res != TEE_SUCCESS)
			goto out;
	} else {
		len = sizeof(db_hdr);

		res = ops->read(fh, 0, &db_hdr, NULL, &len);
		if (res != TEE_SUCCESS)
			goto out;
		/*
		 * If a power loss occurred during database creation, the
		 * header may not have been written. Write the header to
		 * complete initialization.
		 */
		if (len == 0) {
			res = ops->write(fh, 0, &db_hdr, NULL, sizeof(db_hdr));
			if (res != TEE_SUCCESS)
				goto out;
		} else if (len != sizeof(db_hdr)) {
			res = TEE_ERROR_BAD_STATE;
			goto out;
		}
	}

	for (i = 0; i < db_hdr.nb_entries; i++) {
		len = sizeof(db_entry);

		res = ops->read(fh, sizeof(db_hdr) + (i * len), &db_entry,
				NULL, &len);
		if (res != TEE_SUCCESS) {
			goto out;
		} else if (len != sizeof(db_entry)) {
			res = TEE_ERROR_BAD_STATE;
			goto out;
		}

		if (!memcmp(uuid, db_entry.uuid, sizeof(TEE_UUID))) {
			entry_found = true;
			break;
		}
	}

	if (entry_found) {
		if (db_entry.version > version) {
			res = TEE_ERROR_ACCESS_CONFLICT;
			goto out;
		} else if (db_entry.version < version) {
			memcpy(db_entry.uuid, uuid, sizeof(TEE_UUID));
			db_entry.version = version;
			len = sizeof(db_entry);
			res = ops->write(fh, sizeof(db_hdr) + (i * len),
					 &db_entry, NULL, len);
			if (res != TEE_SUCCESS)
				goto out;
		}
	} else {
		memcpy(db_entry.uuid, uuid, sizeof(TEE_UUID));
		db_entry.version = version;
		len = sizeof(db_entry);
		res = ops->write(fh, sizeof(db_hdr) + (db_hdr.nb_entries * len),
				 &db_entry, NULL, len);
		if (res != TEE_SUCCESS)
			goto out;

		db_hdr.nb_entries++;
		res = ops->write(fh, 0, &db_hdr, NULL, sizeof(db_hdr));
		if (res != TEE_SUCCESS)
			goto out;
	}

out:
	ops->close(&fh);
	mutex_unlock(&ver_db_mutex);
	return res;
}

TEE_Result ree_fs_check_update_ta_version(const uint8_t uuid[sizeof(TEE_UUID)],
					  uint32_t version)
{
	return check_update_version(ta_ver_db, uuid, version);
}

TEE_Result ree_fs_check_update_subkey_version(const uint8_t *uuid,
					      uint32_t version)
{
	return check_update_version(subkey_ver_db, uuid, version);
}
