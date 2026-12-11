// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2014-2020, Linaro Limited
 */

#include <stdlib.h>
#include <tee_internal_api.h>

#include "handle.h"

/*
 * Define the initial capacity of the database. It should be a low number
 * multiple of 2 since some databases a likely to only use a few handles.
 * Since the algorithm is to doubles up when growing it shouldn't cause a
 * noticeable overhead on large databases.
 */
#define HANDLE_DB_INITIAL_MAX_ENTRIES	4

void handle_db_init(struct handle_db *db)
{
	TEE_MemFill(db, 0, sizeof(*db));
	db->next_handle = 1;
}

void handle_db_destroy(struct handle_db *db)
{
	if (db) {
		TEE_Free(db->entries);
		db->entries = NULL;
		db->max_entries = 0;
	}
}

static struct handle_db_entry *find_entry(struct handle_db *db,
					  uint32_t handle)
{
	uint32_t n = 0;

	if (!db || !handle)
		return NULL;

	for (n = 0; n < db->max_entries; n++)
		if (db->entries[n].ptr && db->entries[n].handle == handle)
			return db->entries + n;

	return NULL;
}

/*
 * Handle numbers come from a counter, so that a released handle does not
 * come back for another reference. Once the counter wrapped, skip the
 * numbers still in use. 0 is never used: it is the invalid handle.
 */
static uint32_t next_free_handle(struct handle_db *db)
{
	uint32_t handle = db->next_handle ? db->next_handle : 1;

	while (db->wrapped && find_entry(db, handle))
		handle = handle == UINT32_MAX ? 1 : handle + 1;

	if (handle == UINT32_MAX) {
		db->next_handle = 1;
		db->wrapped = true;
	} else {
		db->next_handle = handle + 1;
	}

	return handle;
}

uint32_t handle_get(struct handle_db *db, void *ptr)
{
	struct handle_db_entry *entry = NULL;
	uint32_t new_max_entries = 0;
	void *p = NULL;
	uint32_t n = 0;

	if (!db || !ptr)
		return 0;

	/* Try to find an empty location */
	for (n = 0; n < db->max_entries; n++) {
		if (!db->entries[n].ptr) {
			entry = db->entries + n;
			break;
		}
	}

	if (!entry) {
		/* No location available, grow the entries array */
		if (db->max_entries)
			new_max_entries = db->max_entries * 2;
		else
			new_max_entries = HANDLE_DB_INITIAL_MAX_ENTRIES;

		p = TEE_Realloc(db->entries,
				new_max_entries * sizeof(*db->entries));
		if (!p)
			return 0;
		db->entries = p;
		TEE_MemFill(db->entries + db->max_entries, 0,
			    (new_max_entries - db->max_entries) *
			    sizeof(*db->entries));

		/* n stopped at the former size: an empty location */
		entry = db->entries + n;
		db->max_entries = new_max_entries;
	}

	entry->handle = next_free_handle(db);
	entry->ptr = ptr;

	return entry->handle;
}

void *handle_put(struct handle_db *db, uint32_t handle)
{
	struct handle_db_entry *entry = find_entry(db, handle);
	void *p = NULL;

	if (!entry)
		return NULL;

	p = entry->ptr;
	entry->ptr = NULL;
	entry->handle = 0;

	return p;
}

void *handle_lookup(struct handle_db *db, uint32_t handle)
{
	struct handle_db_entry *entry = find_entry(db, handle);

	if (!entry)
		return NULL;

	return entry->ptr;
}

uint32_t handle_lookup_handle(struct handle_db *db, void *ptr)
{
	uint32_t n = 0;

	if (db && ptr) {
		for (n = 0; n < db->max_entries; n++)
			if (db->entries[n].ptr == ptr)
				return db->entries[n].handle;
	}

	return 0;
}
