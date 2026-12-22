// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2015, Linaro Limited
 */

#include <assert.h>
#include <config.h>
#include <limits.h>
#include <kernel/mutex.h>
#include <kernel/nv_counter.h>
#include <kernel/panic.h>
#include <kernel/refcount.h>
#include <kernel/thread.h>
#include <kernel/user_access.h>
#include <mempool.h>
#include <mm/core_memprot.h>
#include <mm/tee_pager.h>
#include <optee_rpc_cmd.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/queue.h>
#include <tee/fs_dirfile.h>
#include <tee/fs_htree.h>
#include <tee/tee_fs.h>
#include <tee/tee_fs_rpc.h>
#include <tee/tee_pobj.h>
#include <trace.h>
#include <utee_defines.h>
#include <util.h>

#define BLOCK_SHIFT	12

#define BLOCK_SIZE	(1 << BLOCK_SHIFT)

struct ree_fs_object {
	/* All fields are protected by ree_fs_mutex. */
	/* One reference per open fh. */
	struct refcount refcount;
	/* Borrowed while this object is po->fs_private; NULL otherwise. */
	struct tee_pobj *po;
	/* NULL means this generation must not be reused. */
	struct tee_fs_htree *ht;
	int fd;
	struct tee_fs_dirfile_fileh dfh;
	const TEE_UUID *uuid;
};

struct tee_fs_dir {
	struct tee_fs_dirfile_dirh *dirh;
	int idx;
	struct tee_fs_dirent d;
	const TEE_UUID *uuid;
};

static size_t pos_to_block_num(size_t position)
{
	return position >> BLOCK_SHIFT;
}

static struct mutex ree_fs_mutex = MUTEX_INITIALIZER;

static void *get_tmp_block(void)
{
	return mempool_alloc(mempool_default, BLOCK_SIZE);
}

static void put_tmp_block(void *tmp_block)
{
	mempool_free(mempool_default, tmp_block);
}

static TEE_Result out_of_place_write(struct ree_fs_object *fdp, size_t pos,
				     const void *buf_core,
				     const void *buf_user, size_t len)
{
	TEE_Result res;
	size_t start_block_num = pos_to_block_num(pos);
	size_t end_block_num = pos_to_block_num(pos + len - 1);
	size_t remain_bytes = len;
	uint8_t *data_core_ptr = (uint8_t *)buf_core;
	uint8_t *data_user_ptr = (uint8_t *)buf_user;
	uint8_t *block;
	struct tee_fs_htree_meta *meta = tee_fs_htree_get_meta(fdp->ht);

	assert(meta);

	/*
	 * It doesn't make sense to call this function if nothing is to be
	 * written. This also guards against end_block_num getting an
	 * unexpected value when pos == 0 and len == 0.
	 */
	if (!len)
		return TEE_ERROR_BAD_PARAMETERS;

	block = get_tmp_block();
	if (!block)
		return TEE_ERROR_OUT_OF_MEMORY;

	while (start_block_num <= end_block_num) {
		size_t offset = pos % BLOCK_SIZE;
		size_t size_to_write = MIN(remain_bytes, (size_t)BLOCK_SIZE);

		if (size_to_write + offset > BLOCK_SIZE)
			size_to_write = BLOCK_SIZE - offset;

		if (start_block_num * BLOCK_SIZE <
		    ROUNDUP(meta->length, BLOCK_SIZE)) {
			res = tee_fs_htree_read_block(&fdp->ht,
						      start_block_num, block);
			if (res != TEE_SUCCESS)
				goto exit;
		} else {
			memset(block, 0, BLOCK_SIZE);
		}

		if (data_core_ptr) {
			memcpy(block + offset, data_core_ptr, size_to_write);
		} else if (data_user_ptr) {
			res = copy_from_user(block + offset, data_user_ptr,
					     size_to_write);
			if (res)
				goto exit;
		} else {
			memset(block + offset, 0, size_to_write);
		}

		res = tee_fs_htree_write_block(&fdp->ht, start_block_num,
					       block);
		if (res != TEE_SUCCESS)
			goto exit;

		if (data_core_ptr)
			data_core_ptr += size_to_write;
		if (data_user_ptr)
			data_user_ptr += size_to_write;
		remain_bytes -= size_to_write;
		start_block_num++;
		pos += size_to_write;
	}

	if (pos > meta->length) {
		meta->length = pos;
		tee_fs_htree_meta_set_dirty(fdp->ht);
	}

exit:
	/* Do not keep changes from an incomplete write. */
	if (res && remain_bytes != len)
		tee_fs_htree_close(&fdp->ht);
	if (block)
		put_tmp_block(block);
	return res;
}

static TEE_Result get_offs_size(enum tee_fs_htree_type type, size_t idx,
				uint8_t vers, tee_fs_off_t *offs, size_t *size)
{
	const size_t node_size = sizeof(struct tee_fs_htree_node_image);
	const size_t block_nodes = BLOCK_SIZE / (node_size * 2);
	const uint64_t idx64 = idx;
	uint64_t pbn = 0;
	uint64_t bidx = 0;

	assert(vers == 0 || vers == 1);

	/*
	 * File layout
	 * [demo with input:
	 * BLOCK_SIZE = 4096,
	 * node_size = 66,
	 * block_nodes = 4096/(66*2) = 31 ]
	 *
	 * phys block 0:
	 * tee_fs_htree_image vers 0 @ offs = 0
	 * tee_fs_htree_image vers 1 @ offs = sizeof(tee_fs_htree_image)
	 *
	 * phys block 1:
	 * tee_fs_htree_node_image 0  vers 0 @ offs = 0
	 * tee_fs_htree_node_image 0  vers 1 @ offs = node_size
	 * tee_fs_htree_node_image 1  vers 0 @ offs = node_size * 2
	 * tee_fs_htree_node_image 1  vers 1 @ offs = node_size * 3
	 * ...
	 * tee_fs_htree_node_image 30 vers 0 @ offs = node_size * 60
	 * tee_fs_htree_node_image 30 vers 1 @ offs = node_size * 61
	 *
	 * phys block 2:
	 * data block 0 vers 0
	 *
	 * phys block 3:
	 * data block 0 vers 1
	 *
	 * ...
	 * phys block 62:
	 * data block 30 vers 0
	 *
	 * phys block 63:
	 * data block 30 vers 1
	 *
	 * phys block 64:
	 * tee_fs_htree_node_image 31  vers 0 @ offs = 0
	 * tee_fs_htree_node_image 31  vers 1 @ offs = node_size
	 * tee_fs_htree_node_image 32  vers 0 @ offs = node_size * 2
	 * tee_fs_htree_node_image 32  vers 1 @ offs = node_size * 3
	 * ...
	 * tee_fs_htree_node_image 61 vers 0 @ offs = node_size * 60
	 * tee_fs_htree_node_image 61 vers 1 @ offs = node_size * 61
	 *
	 * phys block 65:
	 * data block 31 vers 0
	 *
	 * phys block 66:
	 * data block 31 vers 1
	 * ...
	 */

	switch (type) {
	case TEE_FS_HTREE_TYPE_HEAD:
		*offs = sizeof(struct tee_fs_htree_image) * vers;
		*size = sizeof(struct tee_fs_htree_image);
		return TEE_SUCCESS;
	case TEE_FS_HTREE_TYPE_NODE:
		pbn = 1 + (idx64 / block_nodes) * block_nodes * 2;
		*offs = pbn * BLOCK_SIZE +
			2 * node_size * (idx64 % block_nodes) +
			node_size * vers;
		*size = node_size;
		return TEE_SUCCESS;
	case TEE_FS_HTREE_TYPE_BLOCK:
		bidx = 2 * idx64 + vers;
		pbn = 2 + bidx + bidx / (block_nodes * 2 - 1);
		*offs = pbn * BLOCK_SIZE;
		*size = BLOCK_SIZE;
		return TEE_SUCCESS;
	default:
		return TEE_ERROR_GENERIC;
	}
}

static TEE_Result ree_fs_rpc_read_init(void *aux,
				       struct tee_fs_rpc_operation *op,
				       enum tee_fs_htree_type type, size_t idx,
				       uint8_t vers, void **data)
{
	struct ree_fs_object *fdp = aux;
	TEE_Result res;
	tee_fs_off_t offs = 0;
	size_t size;

	res = get_offs_size(type, idx, vers, &offs, &size);
	if (res != TEE_SUCCESS)
		return res;

	return tee_fs_rpc_read_init(op, OPTEE_RPC_CMD_FS, fdp->fd,
				    offs, size, data);
}

static TEE_Result ree_fs_rpc_write_init(void *aux,
					struct tee_fs_rpc_operation *op,
					enum tee_fs_htree_type type, size_t idx,
					uint8_t vers, void **data)
{
	struct ree_fs_object *fdp = aux;
	TEE_Result res;
	tee_fs_off_t offs = 0;
	size_t size;

	res = get_offs_size(type, idx, vers, &offs, &size);
	if (res != TEE_SUCCESS)
		return res;

	return tee_fs_rpc_write_init(op, OPTEE_RPC_CMD_FS, fdp->fd,
				     offs, size, data);
}

static const struct tee_fs_htree_storage ree_fs_storage_ops = {
	.block_size = BLOCK_SIZE,
	.rpc_read_init = ree_fs_rpc_read_init,
	.rpc_read_final = tee_fs_rpc_read_final,
	.rpc_write_init = ree_fs_rpc_write_init,
	.rpc_write_final = tee_fs_rpc_write_final,
};

static TEE_Result ree_fs_ftruncate_internal(struct ree_fs_object *fdp,
					    tee_fs_off_t new_file_len)
{
	TEE_Result res;
	struct tee_fs_htree_meta *meta = NULL;

	assert(fdp);
	meta = tee_fs_htree_get_meta(fdp->ht);
	if (!meta)
		return TEE_ERROR_CORRUPT_OBJECT;

	if ((size_t)new_file_len > meta->length) {
		size_t ext_len = new_file_len - meta->length;

		res = out_of_place_write(fdp, meta->length, NULL, NULL,
					 ext_len);
		if (res != TEE_SUCCESS)
			return res;
	} else {
		res = tee_fs_htree_truncate(&fdp->ht,
					    new_file_len / BLOCK_SIZE);
		if (res != TEE_SUCCESS)
			return res;

		meta->length = new_file_len;
		tee_fs_htree_meta_set_dirty(fdp->ht);
	}

	return TEE_SUCCESS;
}

static TEE_Result ree_fs_read_primitive(struct tee_file_handle *fh, size_t pos,
					void *buf_core, void *buf_user,
					size_t *len)
{
	TEE_Result res;
	size_t start_block_num = 0;
	size_t end_block_num = 0;
	size_t remain_bytes;
	uint8_t *data_core_ptr = buf_core;
	uint8_t *data_user_ptr = buf_user;
	uint8_t *block = NULL;
	struct ree_fs_object *fdp = (struct ree_fs_object *)fh;
	struct tee_fs_htree_meta *meta = NULL;

	/* One of buf_core and buf_user must be NULL */
	assert(!buf_core || !buf_user);

	assert(fdp);
	meta = tee_fs_htree_get_meta(fdp->ht);
	if (!meta)
		return TEE_ERROR_CORRUPT_OBJECT;

	remain_bytes = *len;
	if ((pos + remain_bytes) < remain_bytes || pos > meta->length)
		remain_bytes = 0;
	else if (pos + remain_bytes > meta->length)
		remain_bytes = meta->length - pos;

	*len = remain_bytes;

	if (!remain_bytes) {
		res = TEE_SUCCESS;
		goto exit;
	}

	start_block_num = pos_to_block_num(pos);
	end_block_num = pos_to_block_num(pos + remain_bytes - 1);

	block = get_tmp_block();
	if (!block) {
		res = TEE_ERROR_OUT_OF_MEMORY;
		goto exit;
	}

	while (start_block_num <= end_block_num) {
		size_t offset = pos % BLOCK_SIZE;
		size_t size_to_read = MIN(remain_bytes, (size_t)BLOCK_SIZE);

		if (size_to_read + offset > BLOCK_SIZE)
			size_to_read = BLOCK_SIZE - offset;

		res = tee_fs_htree_read_block(&fdp->ht, start_block_num, block);
		if (res != TEE_SUCCESS)
			goto exit;

		if (data_core_ptr) {
			memcpy(data_core_ptr, block + offset, size_to_read);
			data_core_ptr += size_to_read;
		} else if (data_user_ptr) {
			res = copy_to_user(data_user_ptr, block + offset,
					   size_to_read);
			if (res)
				goto exit;
			data_user_ptr += size_to_read;
		}

		remain_bytes -= size_to_read;
		pos += size_to_read;

		start_block_num++;
	}
	res = TEE_SUCCESS;
exit:
	if (block)
		put_tmp_block(block);
	return res;
}

static TEE_Result ree_fs_read(struct tee_file_handle *fh, size_t pos,
			      void *buf_core, void *buf_user, size_t *len)
{
	TEE_Result res;
	struct ree_fs_object *fdp = (struct ree_fs_object *)fh;

	mutex_lock(&ree_fs_mutex);
	if (!fdp->ht)
		res = TEE_ERROR_STORAGE_NOT_AVAILABLE;
	else
		res = ree_fs_read_primitive(fh, pos, buf_core, buf_user, len);
	mutex_unlock(&ree_fs_mutex);

	return res;
}

static TEE_Result ree_fs_write_primitive(struct tee_file_handle *fh, size_t pos,
					 const void *buf_core,
					 const void *buf_user, size_t len)
{
	TEE_Result res;
	struct ree_fs_object *fdp = (struct ree_fs_object *)fh;
	struct tee_fs_htree_meta *meta = NULL;
	size_t file_size;

	/* One of buf_core and buf_user must be NULL */
	assert(!buf_core || !buf_user);

	if (!len)
		return TEE_SUCCESS;

	assert(fdp);
	meta = tee_fs_htree_get_meta(fdp->ht);
	if (!meta)
		return TEE_ERROR_CORRUPT_OBJECT;

	file_size = meta->length;

	if ((pos + len) < len)
		return TEE_ERROR_BAD_PARAMETERS;

	if (file_size < pos) {
		res = ree_fs_ftruncate_internal(fdp, pos);
		if (res != TEE_SUCCESS)
			return res;
	}

	res = out_of_place_write(fdp, pos, buf_core, buf_user, len);
	if (res && file_size < pos)
		tee_fs_htree_close(&fdp->ht);
	return res;
}

static void ree_fs_object_get(struct ree_fs_object *obj)
{
	assert(obj);
	if (refcount_val(&obj->refcount) == UINT_MAX ||
	    !refcount_inc(&obj->refcount))
		panic();
}

/*
 * Stop sharing @obj through its tee_pobj. Existing handles keep their
 * references, but must not update a directory entry that may now refer
 * to another file.
 */
static void ree_fs_object_detach(struct ree_fs_object *obj)
{
	assert(obj->po && obj->po->fs_private == obj);
	obj->po->fs_private = NULL;
	obj->po = NULL;
	obj->dfh.idx = -1;
}

/* Is @obj usable and at the file and version selected by @dfh? */
static bool ree_fs_object_matches(struct ree_fs_object *obj,
				  const struct tee_fs_dirfile_fileh *dfh)
{
	return obj->ht && obj->dfh.idx == dfh->idx &&
	       obj->dfh.file_number == dfh->file_number &&
	       !memcmp(obj->dfh.hash, dfh->hash, sizeof(dfh->hash));
}

static void ree_fs_object_put(struct ree_fs_object *obj)
{
	if (!obj)
		return;

	if (!refcount_dec(&obj->refcount))
		return;

	if (obj->po)
		ree_fs_object_detach(obj);
	tee_fs_htree_close(&obj->ht);
	if (obj->fd != -1)
		tee_fs_rpc_close(OPTEE_RPC_CMD_FS, obj->fd);
	free(obj);
}

static TEE_Result ree_fs_open_primitive(bool create, uint8_t *hash,
					uint32_t min_counter,
					const TEE_UUID *uuid,
					struct tee_fs_dirfile_fileh *dfh,
					struct tee_file_handle **fh)
{
	TEE_Result res;
	struct ree_fs_object *fdp;

	fdp = calloc(1, sizeof(struct ree_fs_object));
	if (!fdp)
		return TEE_ERROR_OUT_OF_MEMORY;
	refcount_set(&fdp->refcount, 1);
	fdp->fd = -1;
	fdp->uuid = uuid;

	if (create)
		res = tee_fs_rpc_create_dfh(OPTEE_RPC_CMD_FS,
					    dfh, &fdp->fd);
	else
		res = tee_fs_rpc_open_dfh(OPTEE_RPC_CMD_FS, dfh, &fdp->fd);

	if (res != TEE_SUCCESS)
		goto out;

	res = tee_fs_htree_open(create, hash, min_counter, uuid,
				&ree_fs_storage_ops, fdp, &fdp->ht);
out:
	if (res == TEE_SUCCESS) {
		if (dfh)
			fdp->dfh = *dfh;
		else
			fdp->dfh.idx = -1;
		*fh = (struct tee_file_handle *)fdp;
	} else {
		if (res == TEE_ERROR_SECURITY)
			EMSG("Secure storage corruption detected");
		ree_fs_object_put(fdp);
		/*
		 * Remove the file if hash is NULL and min_counter is 0,
		 * as it is not yet rollback-protected, but only when it is
		 * found corrupt. A failed request says nothing about it.
		 */
		if (create || (!hash && !min_counter &&
			       (res == TEE_ERROR_CORRUPT_OBJECT ||
				res == TEE_ERROR_SECURITY))) {
			DMSG("Remove corrupt file");
			tee_fs_rpc_remove_dfh(OPTEE_RPC_CMD_FS, dfh);
		}
	}

	return res;
}

static void ree_fs_close_primitive(struct tee_file_handle *fh)
{
	ree_fs_object_put((struct ree_fs_object *)fh);
}

static TEE_Result ree_dirf_commit_writes(struct tee_file_handle *fh,
					 uint8_t *hash, uint32_t *counter)
{
	TEE_Result res;
	struct ree_fs_object *fdp = (struct ree_fs_object *)fh;

	res = tee_fs_htree_sync_to_storage(&fdp->ht, fdp->dfh.hash, counter);

	if (!res && hash)
		memcpy(hash, fdp->dfh.hash, sizeof(fdp->dfh.hash));

	return res;
}

static TEE_Result dirf_read(struct tee_file_handle *fh, size_t pos, void *buf,
			    size_t *len)
{
	return ree_fs_read_primitive(fh, pos, buf, NULL, len);
}

static TEE_Result dirf_write(struct tee_file_handle *fh, size_t pos,
			     const void *buf, size_t len)
{
	return ree_fs_write_primitive(fh, pos, buf, NULL, len);
}

static const struct tee_fs_dirfile_operations ree_dirf_ops = {
	.open = ree_fs_open_primitive,
	.close = ree_fs_close_primitive,
	.read = dirf_read,
	.write = dirf_write,
	.commit_writes = ree_dirf_commit_writes,
};

/*
 * ree_fs_dirh is caching the dirfile handle to avoid frequent opening and
 * closing of that handle. When ree_fs_dirh_refcount reaches 0, ree_fs_dirh
 * will be freed. However, ree_fs_dirh_refcount > 0 is not a guarantee that
 * ree_fs_dirh will not be freed, it may very well be freed earlier in an
 * error path. get_dirh() must be used to get the ree_fs_dirh pointer each
 * time it's needed if ree_fs_mutex has been unlocked in between.
 */
static struct tee_fs_dirfile_dirh *ree_fs_dirh;
static size_t ree_fs_dirh_refcount;

#ifdef CFG_REE_FS_INTEGRITY_RPMB
static struct tee_file_handle *ree_fs_rpmb_fh;

static TEE_Result open_dirh(struct tee_fs_dirfile_dirh **dirh)
{
	TEE_Result res;
	uint8_t hash[TEE_FS_HTREE_HASH_SIZE];
	uint8_t *hashp = NULL;
	const char fname[] = "dirfile.db.hash";

	res = tee_rpmb_fs_raw_open(fname, false, &ree_fs_rpmb_fh);
	if (!res) {
		size_t l = sizeof(hash);

		res = rpmb_fs_ops.read(ree_fs_rpmb_fh, 0, hash, NULL, &l);
		if (res)
			return res;
		if (l == sizeof(hash))
			hashp = hash;
	} else if (res == TEE_ERROR_ITEM_NOT_FOUND) {
		res = tee_rpmb_fs_raw_open(fname, true, &ree_fs_rpmb_fh);
	}
	if (res)
		return res;

	if (hashp) {
		res = tee_fs_dirfile_open(false, hashp, 0, &ree_dirf_ops, dirh);
		if (res != TEE_ERROR_ITEM_NOT_FOUND)
			goto out;

		if (!IS_ENABLED(CFG_REE_FS_ALLOW_RESET)) {
			EMSG("dirf.db file not found");
			res = TEE_ERROR_SECURITY;
			goto out;
		}

		/*
		 * Drop the anchor before creating the new dirf.db.
		 * An interruption from here on leaves the anchor empty, which
		 * is handled as uninitialized below and comes back to this
		 * path on the next boot.
		 */
		IMSG("dirf.db not found, resetting secure storage");
		res = rpmb_fs_ops.truncate(ree_fs_rpmb_fh, 0);
		if (res) {
			EMSG("Can't clear hash: %#"PRIx32, res);
			res = TEE_ERROR_SECURITY;
			goto out;
		}
	}

	/*
	 * Without an anchor no dirf.db can be authenticated, so secure
	 * storage is uninitialized.
	 * Create an empty dirf.db, overwriting anything left behind, and
	 * anchor it before use so that this is the only state which can
	 * be opened later.
	 */
	IMSG("Create dirf.db");
	res = tee_fs_dirfile_open(true, hash, 0, &ree_dirf_ops, dirh);
	if (res)
		goto out;

	res = rpmb_fs_ops.write(ree_fs_rpmb_fh, 0, hash, NULL, sizeof(hash));
	if (res) {
		EMSG("Can't anchor dirf.db: %#"PRIx32, res);
		tee_fs_dirfile_close(*dirh);
		*dirh = NULL;
		res = TEE_ERROR_SECURITY;
	}

out:
	if (res)
		rpmb_fs_ops.close(&ree_fs_rpmb_fh);

	return res;
}

static TEE_Result commit_dirh_writes(struct tee_fs_dirfile_dirh *dirh)
{
	TEE_Result res;
	uint8_t hash[TEE_FS_HTREE_HASH_SIZE];

	res = tee_fs_dirfile_commit_writes(dirh, hash, NULL);
	if (res)
		return res;
	return rpmb_fs_ops.write(ree_fs_rpmb_fh, 0, hash, NULL, sizeof(hash));
}

static void close_dirh(struct tee_fs_dirfile_dirh **dirh)
{
	tee_fs_dirfile_close(*dirh);
	*dirh = NULL;
	rpmb_fs_ops.close(&ree_fs_rpmb_fh);
}

#else /*!CFG_REE_FS_INTEGRITY_RPMB*/
static TEE_Result open_dirh(struct tee_fs_dirfile_dirh **dirh)
{
	TEE_Result res = TEE_SUCCESS;
	uint32_t min_counter = 0;

	res = nv_counter_get_ree_fs(&min_counter);
	if (res) {
		static bool once;

		if (res != TEE_ERROR_NOT_IMPLEMENTED ||
		    !IS_ENABLED(CFG_INSECURE))
			return res;

		if (!once) {
			IMSG("WARNING (insecure configuration): Failed to get monotonic counter for REE FS, using 0");
			once = true;
		}
		min_counter = 0;
	}
	res = tee_fs_dirfile_open(false, NULL, min_counter, &ree_dirf_ops,
				  dirh);
	if (res == TEE_ERROR_ITEM_NOT_FOUND) {
		if (min_counter) {
			if (!IS_ENABLED(CFG_REE_FS_ALLOW_RESET)) {
				EMSG("dirf.db file not found");
				return TEE_ERROR_SECURITY;
			}
			DMSG("dirf.db not found, initializing with a non-zero monotonic counter");
		}
		return tee_fs_dirfile_open(true, NULL, min_counter,
					   &ree_dirf_ops, dirh);
	}

	return res;
}

static TEE_Result commit_dirh_writes(struct tee_fs_dirfile_dirh *dirh)
{
	TEE_Result res = TEE_SUCCESS;
	uint32_t counter = 0;

	res = tee_fs_dirfile_commit_writes(dirh, NULL, &counter);
	if (res)
		return res;
	res = nv_counter_incr_ree_fs_to(counter);
	if (res == TEE_ERROR_NOT_IMPLEMENTED && IS_ENABLED(CFG_INSECURE)) {
		static bool once;

		if (!once) {
			IMSG("WARNING (insecure configuration): Failed to commit dirh counter %"PRIu32, counter);
			once = true;
		}
		return TEE_SUCCESS;
	}
	return res;
}

static void close_dirh(struct tee_fs_dirfile_dirh **dirh)
{
	tee_fs_dirfile_close(*dirh);
	*dirh = NULL;
}
#endif /*!CFG_REE_FS_INTEGRITY_RPMB*/

static TEE_Result get_dirh(struct tee_fs_dirfile_dirh **dirh)
{
	if (!ree_fs_dirh) {
		TEE_Result res = open_dirh(&ree_fs_dirh);

		if (res) {
			*dirh = NULL;
			return res;
		}
	}
	ree_fs_dirh_refcount++;
	assert(ree_fs_dirh);
	assert(ree_fs_dirh_refcount);
	*dirh = ree_fs_dirh;
	return TEE_SUCCESS;
}

static void put_dirh_primitive(bool close)
{
	assert(ree_fs_dirh_refcount);

	/*
	 * During the execution of one of the ree_fs_ops ree_fs_dirh is
	 * guareteed to be a valid pointer. But when the fop has returned
	 * another thread may get an error or something causing that fop
	 * to do a put with close=1.
	 *
	 * For all fops but ree_fs_close() and ree_fs_closedir_rpc() there's a
	 * call to get_dirh() to get a new dirh which will open it again if it
	 * was closed before. But in the ree_fs_close() and
	 * ree_fs_closedir_rpc() cases there's no call to get_dirh() only to
	 * this function, put_dirh_primitive(), and in this case
	 * ree_fs_dirh may actually be NULL.
	 */
	ree_fs_dirh_refcount--;
	if (ree_fs_dirh && (!ree_fs_dirh_refcount || close))
		close_dirh(&ree_fs_dirh);
}

static void put_dirh(struct tee_fs_dirfile_dirh *dirh, bool close)
{
	if (dirh) {
		assert(dirh == ree_fs_dirh);
		put_dirh_primitive(close);
	}
}

static bool recover_overwrite_entry(struct tee_fs_dirfile_dirh **dirh,
				    struct tee_pobj *po,
				    struct tee_fs_dirfile_fileh *old_dfh)
{
	struct tee_fs_dirfile_fileh selected = { };
	TEE_Result res = TEE_SUCCESS;

	/* Discard the directory state modified by the failed commit. */
	put_dirh(*dirh, true);
	*dirh = NULL;

	res = get_dirh(dirh);
	if (res)
		return false;

	res = tee_fs_dirfile_find(*dirh, &po->uuid, po->obj_id,
				  po->obj_id_len, &selected);
	if (res)
		return false;

	if (selected.idx == old_dfh->idx &&
	    selected.file_number == old_dfh->file_number &&
	    !memcmp(selected.hash, old_dfh->hash, sizeof(selected.hash)))
		return true;

	res = tee_fs_dirfile_rename(*dirh, &po->uuid, old_dfh,
				    po->obj_id, po->obj_id_len);
	if (res)
		return false;

	return !commit_dirh_writes(*dirh);
}

static TEE_Result recover_htree_after_update_failure(struct ree_fs_object *fdp,
						     TEE_Result error)
{
	if (!fdp->ht && error != TEE_ERROR_CORRUPT_OBJECT &&
	    error != TEE_ERROR_SECURITY &&
	    tee_fs_htree_open(false, fdp->dfh.hash, 0, fdp->uuid,
			      &ree_fs_storage_ops, fdp, &fdp->ht))
		return TEE_ERROR_STORAGE_NOT_AVAILABLE;

	return error;
}

static TEE_Result recover_dirh_update_failure(struct tee_fs_dirfile_dirh **dirh,
					      struct ree_fs_object *fdp,
					      const uint8_t *old_hash,
					      TEE_Result dir_error)
{
	struct tee_fs_dirfile_fileh dfh = { };
	TEE_Result res = TEE_SUCCESS;

	tee_fs_htree_close(&fdp->ht);
	/* No directory commit was attempted; only the old hash is valid. */
	put_dirh(*dirh, true);
	*dirh = NULL;
	res = get_dirh(dirh);
	if (res)
		return TEE_ERROR_STORAGE_NOT_AVAILABLE;
	res = tee_fs_dirfile_find(*dirh, &fdp->po->uuid, fdp->po->obj_id,
				  fdp->po->obj_id_len, &dfh);
	if (res || dfh.file_number != fdp->dfh.file_number ||
	    memcmp(dfh.hash, old_hash, sizeof(dfh.hash)))
		return TEE_ERROR_STORAGE_NOT_AVAILABLE;

	res = tee_fs_htree_open(false, dfh.hash, 0, fdp->uuid,
				&ree_fs_storage_ops, fdp, &fdp->ht);
	if (res)
		return TEE_ERROR_STORAGE_NOT_AVAILABLE;
	fdp->dfh = dfh;
	/* A directory failure does not prove the file is corrupt. */
	if (dir_error == TEE_ERROR_CORRUPT_OBJECT)
		return TEE_ERROR_STORAGE_NOT_AVAILABLE;

	return dir_error;
}

static TEE_Result recover_dirh_commit_failure(struct tee_fs_dirfile_dirh **dirh,
					      struct ree_fs_object *fdp,
					      const uint8_t *old_hash,
					      TEE_Result dir_error)
{
	struct tee_fs_dirfile_fileh dfh = { };
	TEE_Result res = TEE_SUCCESS;

	tee_fs_htree_close(&fdp->ht);
	/* A failed commit may have selected either file version. */
	put_dirh(*dirh, true);
	*dirh = NULL;
	res = get_dirh(dirh);
	if (res)
		return TEE_ERROR_STORAGE_NOT_AVAILABLE;
	res = tee_fs_dirfile_find(*dirh, &fdp->po->uuid, fdp->po->obj_id,
				  fdp->po->obj_id_len, &dfh);
	if (res || dfh.file_number != fdp->dfh.file_number)
		return TEE_ERROR_STORAGE_NOT_AVAILABLE;

	if (memcmp(dfh.hash, fdp->dfh.hash, sizeof(dfh.hash)) &&
	    memcmp(dfh.hash, old_hash, sizeof(dfh.hash)))
		return TEE_ERROR_STORAGE_NOT_AVAILABLE;

	res = tee_fs_htree_open(false, dfh.hash, 0, fdp->uuid,
				&ree_fs_storage_ops, fdp, &fdp->ht);
	if (res)
		return TEE_ERROR_STORAGE_NOT_AVAILABLE;
	fdp->dfh = dfh;
	/* A directory failure does not prove the file is corrupt. */
	if (dir_error == TEE_ERROR_CORRUPT_OBJECT)
		return TEE_ERROR_STORAGE_NOT_AVAILABLE;

	return dir_error;
}

static TEE_Result ree_fs_open(struct tee_pobj *po, size_t *size,
			      struct tee_file_handle **fh)
{
	TEE_Result res = TEE_SUCCESS;
	struct tee_fs_dirfile_dirh *dirh = NULL;
	struct tee_fs_dirfile_fileh dfh = { };
	struct ree_fs_object *fdp = NULL;

	*fh = NULL;
	mutex_lock(&ree_fs_mutex);
	res = get_dirh(&dirh);
	if (res != TEE_SUCCESS)
		goto out;

	res = tee_fs_dirfile_find(dirh, &po->uuid, po->obj_id, po->obj_id_len,
				  &dfh);
	if (res != TEE_SUCCESS)
		goto out;

	fdp = po->fs_private;
	if (fdp && !ree_fs_object_matches(fdp, &dfh)) {
		/*
		 * Existing handles retain this object but cannot reuse
		 * its tree.
		 */
		tee_fs_htree_close(&fdp->ht);
		ree_fs_object_detach(fdp);
		fdp = NULL;
	}
	if (fdp) {
		ree_fs_object_get(fdp);
		*fh = (struct tee_file_handle *)fdp;
	} else {
		res = ree_fs_open_primitive(false, dfh.hash, 0, &po->uuid,
					    &dfh, fh);
		if (res == TEE_ERROR_ITEM_NOT_FOUND) {
			/*
			 * A directory entry without its file indicates
			 * tampering.
			 */
			res = TEE_ERROR_CORRUPT_OBJECT;
		}
		if (res)
			goto out;
		fdp = (struct ree_fs_object *)*fh;
		fdp->po = po;
		po->fs_private = fdp;
	}
	if (size)
		*size = tee_fs_htree_get_meta(fdp->ht)->length;
out:
	if (res)
		put_dirh(dirh, true);
	mutex_unlock(&ree_fs_mutex);

	return res;
}

static TEE_Result set_name(struct tee_fs_dirfile_dirh *dirh,
			   struct ree_fs_object *fdp, struct tee_pobj *po,
			   bool overwrite,
			   struct tee_fs_dirfile_fileh *previous,
			   bool *commit_failed)
{
	TEE_Result res;
	bool have_old_dfh = false;
	struct tee_fs_dirfile_fileh old_dfh = { .idx = -1 };

	res = tee_fs_dirfile_find(dirh, &po->uuid, po->obj_id, po->obj_id_len,
				  &old_dfh);
	if (res && res != TEE_ERROR_ITEM_NOT_FOUND)
		return res;
	if (!overwrite && !res)
		return TEE_ERROR_ACCESS_CONFLICT;

	if (!res) {
		have_old_dfh = true;
		*previous = old_dfh;
	}

	/*
	 * If old_dfh wasn't found, the idx will be -1 and
	 * tee_fs_dirfile_rename() will allocate a new index.
	 */
	fdp->dfh.idx = old_dfh.idx;
	old_dfh.idx = -1;
	res = tee_fs_dirfile_rename(dirh, &po->uuid, &fdp->dfh,
				    po->obj_id, po->obj_id_len);
	if (res)
		return res;

	res = commit_dirh_writes(dirh);
	if (res) {
		*commit_failed = true;
		return res;
	}

	if (have_old_dfh)
		tee_fs_rpc_remove_dfh(OPTEE_RPC_CMD_FS, &old_dfh);

	return TEE_SUCCESS;
}

static void ree_fs_close(struct tee_file_handle **fh)
{
	if (*fh) {
		mutex_lock(&ree_fs_mutex);
		put_dirh_primitive(false);
		ree_fs_close_primitive(*fh);
		*fh = NULL;
		mutex_unlock(&ree_fs_mutex);

	}
}

static TEE_Result ree_fs_create(struct tee_pobj *po, bool overwrite,
				const void *head, size_t head_size,
				const void *attr, size_t attr_size,
				const void *data_core, const void *data_user,
				size_t data_size, struct tee_file_handle **fh)
{
	struct ree_fs_object *fdp;
	struct ree_fs_object *old = NULL;
	struct tee_fs_dirfile_dirh *dirh = NULL;
	struct tee_fs_dirfile_fileh dfh;
	struct tee_fs_dirfile_fileh previous = { .idx = -1 };
	TEE_Result res;
	size_t pos = 0;
	bool commit_failed = false;
	bool rollback_succeeded = false;

	/* One of data_core and data_user must be NULL */
	assert(!data_core || !data_user);

	*fh = NULL;
	mutex_lock(&ree_fs_mutex);

	res = get_dirh(&dirh);
	if (res)
		goto out;

	res = tee_fs_dirfile_get_tmp(dirh, &dfh);
	if (res)
		goto out;

	res = ree_fs_open_primitive(true, dfh.hash, 0, &po->uuid, &dfh, fh);
	if (res)
		goto out;

	if (head && head_size) {
		res = ree_fs_write_primitive(*fh, pos, head, NULL, head_size);
		if (res)
			goto out;
		pos += head_size;
	}

	if (attr && attr_size) {
		res = ree_fs_write_primitive(*fh, pos, attr, NULL, attr_size);
		if (res)
			goto out;
		pos += attr_size;
	}

	if ((data_core || data_user) && data_size) {
		res = ree_fs_write_primitive(*fh, pos, data_core, data_user,
					     data_size);
		if (res)
			goto out;
	}

	fdp = (struct ree_fs_object *)*fh;
	res = tee_fs_htree_sync_to_storage(&fdp->ht, fdp->dfh.hash, NULL);
	if (res)
		goto out;

	res = set_name(dirh, fdp, po, overwrite, &previous, &commit_failed);
	if (res)
		goto out;

	old = po->fs_private;
	/*
	 * Existing handles keep the old file, but must not update
	 * the directory entry now used by the replacement.
	 */
	if (old)
		ree_fs_object_detach(old);
	fdp->po = po;
	po->fs_private = fdp;
out:
	if (res) {
		bool failed_overwrite = commit_failed && previous.idx >= 0;

		if (failed_overwrite) {
			rollback_succeeded = recover_overwrite_entry(&dirh, po,
								     &previous);
			if (!rollback_succeeded && po->fs_private) {
				old = po->fs_private;
				/*
				 * Block old handles if the directory may select
				 * another file.
				 */
				tee_fs_htree_close(&old->ht);
			}
			/* The caller must not remove the old object by ID. */
			if (res == TEE_ERROR_CORRUPT_OBJECT ||
			    res == TEE_ERROR_NO_DATA ||
			    res == TEE_ERROR_BAD_FORMAT)
				res = TEE_ERROR_STORAGE_NOT_AVAILABLE;
		}
		put_dirh(dirh, true);
		if (*fh) {
			ree_fs_close_primitive(*fh);
			*fh = NULL;
			tee_fs_rpc_remove_dfh(OPTEE_RPC_CMD_FS, &dfh);
		}
	}
	mutex_unlock(&ree_fs_mutex);

	return res;
}

static TEE_Result ree_fs_write(struct tee_file_handle *fh, size_t pos,
			       const void *buf_core, const void *buf_user,
			       size_t len)
{
	TEE_Result res;
	uint8_t old_hash[TEE_FS_HTREE_HASH_SIZE] = { };
	struct tee_fs_dirfile_dirh *dirh = NULL;
	struct ree_fs_object *fdp = (struct ree_fs_object *)fh;

	/* One of buf_core and buf_user must be NULL */
	assert(!buf_core || !buf_user);

	mutex_lock(&ree_fs_mutex);
	if (!fdp->ht) {
		res = TEE_ERROR_STORAGE_NOT_AVAILABLE;
		goto out;
	}

	/* Files detached by overwrite don't use the directory handle. */
	if (fdp->dfh.idx != -1) {
		res = get_dirh(&dirh);
		if (res)
			goto out;
	}

	memcpy(old_hash, fdp->dfh.hash, sizeof(old_hash));
	res = ree_fs_write_primitive(fh, pos, buf_core, buf_user, len);
	if (res)
		goto recover_htree;

	res = tee_fs_htree_sync_to_storage(&fdp->ht, fdp->dfh.hash, NULL);
	if (res)
		goto recover_htree;

	/* An overwritten file is no longer part of the directory. */
	if (fdp->dfh.idx == -1)
		goto out;
	res = tee_fs_dirfile_update_hash(dirh, &fdp->dfh);
	if (res) {
		res = recover_dirh_update_failure(&dirh, fdp, old_hash, res);
		goto out;
	}
	res = commit_dirh_writes(dirh);
	if (res)
		res = recover_dirh_commit_failure(&dirh, fdp, old_hash, res);
	goto out;
recover_htree:
	res = recover_htree_after_update_failure(fdp, res);
out:
	put_dirh(dirh, res);
	mutex_unlock(&ree_fs_mutex);

	return res;
}

static TEE_Result ree_fs_rename(struct tee_pobj *old, struct tee_pobj *new,
				bool overwrite)
{
	TEE_Result res;
	struct tee_fs_dirfile_dirh *dirh = NULL;
	struct tee_fs_dirfile_fileh dfh;
	struct tee_fs_dirfile_fileh remove_dfh = { .idx = -1 };

	if (!new)
		return TEE_ERROR_BAD_PARAMETERS;

	mutex_lock(&ree_fs_mutex);
	res = get_dirh(&dirh);
	if (res)
		goto out;

	res = tee_fs_dirfile_find(dirh, &new->uuid, new->obj_id,
				  new->obj_id_len, &remove_dfh);
	if (res && res != TEE_ERROR_ITEM_NOT_FOUND)
		goto out;
	if (!res && !overwrite) {
		res = TEE_ERROR_ACCESS_CONFLICT;
		goto out;
	}

	res = tee_fs_dirfile_find(dirh, &old->uuid, old->obj_id,
				  old->obj_id_len, &dfh);
	if (res)
		goto out;

	res = tee_fs_dirfile_rename(dirh, &new->uuid, &dfh, new->obj_id,
				    new->obj_id_len);
	if (res)
		goto out;

	if (remove_dfh.idx != -1) {
		res = tee_fs_dirfile_remove(dirh, &remove_dfh);
		if (res)
			goto out;
	}

	res = commit_dirh_writes(dirh);
	if (res)
		goto out;

	if (remove_dfh.idx != -1)
		tee_fs_rpc_remove_dfh(OPTEE_RPC_CMD_FS, &remove_dfh);

out:
	put_dirh(dirh, res);
	mutex_unlock(&ree_fs_mutex);

	return res;

}

static TEE_Result ree_fs_remove(struct tee_pobj *po)
{
	TEE_Result res;
	struct tee_fs_dirfile_dirh *dirh = NULL;
	struct tee_fs_dirfile_fileh dfh;

	mutex_lock(&ree_fs_mutex);
	res = get_dirh(&dirh);
	if (res)
		goto out;

	res = tee_fs_dirfile_find(dirh, &po->uuid, po->obj_id, po->obj_id_len,
				  &dfh);
	if (res)
		goto out;

	res = tee_fs_dirfile_remove(dirh, &dfh);
	if (res)
		goto out;

	res = commit_dirh_writes(dirh);
	if (res)
		goto out;

	tee_fs_rpc_remove_dfh(OPTEE_RPC_CMD_FS, &dfh);

	assert(tee_fs_dirfile_find(dirh, &po->uuid, po->obj_id, po->obj_id_len,
				   &dfh));
out:
	put_dirh(dirh, res);
	mutex_unlock(&ree_fs_mutex);

	return res;
}

static TEE_Result ree_fs_truncate(struct tee_file_handle *fh, size_t len)
{
	TEE_Result res;
	uint8_t old_hash[TEE_FS_HTREE_HASH_SIZE] = { };
	struct tee_fs_dirfile_dirh *dirh = NULL;
	struct ree_fs_object *fdp = (struct ree_fs_object *)fh;
	size_t old_len = 0;
	tee_fs_off_t offs = 0;
	size_t sz = 0;

	mutex_lock(&ree_fs_mutex);
	if (!fdp->ht) {
		res = TEE_ERROR_STORAGE_NOT_AVAILABLE;
		goto out;
	}

	/* Files detached by overwrite don't use the directory handle. */
	if (fdp->dfh.idx != -1) {
		res = get_dirh(&dirh);
		if (res)
			goto out;
	}

	memcpy(old_hash, fdp->dfh.hash, sizeof(old_hash));
	old_len = tee_fs_htree_get_meta(fdp->ht)->length;
	if (len <= old_len) {
		res = get_offs_size(TEE_FS_HTREE_TYPE_BLOCK,
				    ROUNDUP_DIV(len, BLOCK_SIZE), 1,
				    &offs, &sz);
		if (res)
			goto out;
	}
	res = ree_fs_ftruncate_internal(fdp, len);
	if (res)
		goto recover_htree;

	res = tee_fs_htree_sync_to_storage(&fdp->ht, fdp->dfh.hash, NULL);
	if (res)
		goto recover_htree;

	/* An overwritten file is no longer part of the directory. */
	if (fdp->dfh.idx == -1)
		goto truncate_file;
	res = tee_fs_dirfile_update_hash(dirh, &fdp->dfh);
	if (res) {
		res = recover_dirh_update_failure(&dirh, fdp, old_hash, res);
		goto out;
	}
	res = commit_dirh_writes(dirh);
	if (res) {
		res = recover_dirh_commit_failure(&dirh, fdp, old_hash, res);
		if (res)
			goto out;
	}
truncate_file:
	/* The new length is committed; only unused space remains to reclaim. */
	if (len <= old_len) {
		TEE_Result cleanup_res = TEE_SUCCESS;

		cleanup_res = tee_fs_rpc_truncate(OPTEE_RPC_CMD_FS, fdp->fd,
						  offs + (tee_fs_off_t)sz);
		if (cleanup_res)
			EMSG("REE-FS physical truncate returned %#"PRIx32,
			     cleanup_res);
	}
	goto out;
recover_htree:
	res = recover_htree_after_update_failure(fdp, res);
out:
	put_dirh(dirh, res);
	mutex_unlock(&ree_fs_mutex);

	return res;
}

static TEE_Result ree_fs_opendir_rpc(const TEE_UUID *uuid,
				     struct tee_fs_dir **dir)

{
	TEE_Result res = TEE_SUCCESS;
	struct tee_fs_dirfile_dirh *dirh = NULL;
	struct tee_fs_dir *d = calloc(1, sizeof(*d));

	if (!d)
		return TEE_ERROR_OUT_OF_MEMORY;

	d->uuid = uuid;

	mutex_lock(&ree_fs_mutex);

	res = get_dirh(&dirh);
	if (res)
		goto out;

	/* See that there's at least one file */
	d->idx = -1;
	d->d.oidlen = sizeof(d->d.oid);
	res = tee_fs_dirfile_get_next(dirh, d->uuid, &d->idx, d->d.oid,
				      &d->d.oidlen);
	d->idx = -1;

out:
	if (!res) {
		*dir = d;
	} else {
		if (d)
			put_dirh(dirh, false);
		free(d);
	}
	mutex_unlock(&ree_fs_mutex);

	return res;
}

static void ree_fs_closedir_rpc(struct tee_fs_dir *d)
{
	if (d) {
		mutex_lock(&ree_fs_mutex);

		put_dirh_primitive(false);
		free(d);

		mutex_unlock(&ree_fs_mutex);
	}
}

static TEE_Result ree_fs_readdir_rpc(struct tee_fs_dir *d,
				     struct tee_fs_dirent **ent)
{
	struct tee_fs_dirfile_dirh *dirh = NULL;
	TEE_Result res = TEE_SUCCESS;
	bool close = false;

	mutex_lock(&ree_fs_mutex);

	res = get_dirh(&dirh);
	if (res)
		goto out;

	d->d.oidlen = sizeof(d->d.oid);
	res = tee_fs_dirfile_get_next(dirh, d->uuid, &d->idx, d->d.oid,
				      &d->d.oidlen);
	if (res == TEE_SUCCESS)
		*ent = &d->d;

	close = (res != TEE_SUCCESS && res != TEE_ERROR_ITEM_NOT_FOUND);

	put_dirh(dirh, close);
out:
	mutex_unlock(&ree_fs_mutex);

	return res;
}

const struct tee_file_operations ree_fs_ops = {
	.open = ree_fs_open,
	.create = ree_fs_create,
	.close = ree_fs_close,
	.read = ree_fs_read,
	.write = ree_fs_write,
	.truncate = ree_fs_truncate,
	.rename = ree_fs_rename,
	.remove = ree_fs_remove,
	.opendir = ree_fs_opendir_rpc,
	.closedir = ree_fs_closedir_rpc,
	.readdir = ree_fs_readdir_rpc,
};
