/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2014-2020, Linaro Limited
 */

#ifndef PKCS11_TA_HANDLE_H
#define PKCS11_TA_HANDLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct handle_db_entry {
	uint32_t handle;
	void *ptr;
};

/*
 * @entries: allocated handles, a NULL ptr marks a free entry
 * @max_entries: size of @entries
 * @next_handle: the next handle number to try
 * @wrapped: true once @next_handle wrapped around: numbers can be in use
 */
struct handle_db {
	struct handle_db_entry *entries;
	uint32_t max_entries;
	uint32_t next_handle;
	bool wrapped;
};

/*
 * Initialize the handle database
 */
void handle_db_init(struct handle_db *db);

/*
 * Free all internal data structures of the database, but does not free
 * the db pointer. The database is safe to reuse after it's destroyed, it
 * just be empty again.
 */
void handle_db_destroy(struct handle_db *db);

/*
 * Allocate a new handle ID and assigns the supplied pointer to it,
 * The function returns > 0 on success and 0 on failure.
 * A released handle ID is not given out again before the 32-bit ID
 * counter wraps around, and never while it is still allocated.
 */
uint32_t handle_get(struct handle_db *db, void *ptr);

/*
 * Deallocate a handle. Returns the associated pointer of the handle
 * if the handle was valid or NULL if it's invalid.
 */
void *handle_put(struct handle_db *db, uint32_t handle);

/*
 * Return the associated pointer of the handle if the handle is a valid
 * handle.
 * Returns NULL on failure.
 */
void *handle_lookup(struct handle_db *db, uint32_t handle);

/* Return the handle associated to a pointer if found, else return 0 */
uint32_t handle_lookup_handle(struct handle_db *db, void *ptr);

#endif /*PKCS11_TA_HANDLE_H*/
