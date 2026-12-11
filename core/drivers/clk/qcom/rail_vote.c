// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <kernel/mutex.h>
#include <stdbool.h>
#include <tee_api_types.h>

#include "rail_vote.h"

#define RAIL_VOTE_MAX_CORNERS	32

static struct rail_vote_state {
	struct mutex lock;	/* Serializes rail vote state */
	uint16_t votes[RAIL_VOTE_MAX_CORNERS];
	size_t num_corners;
	bool ready;
} rail_vote_state = {
	.lock = MUTEX_INITIALIZER,
};

static uint16_t rail_vote_peak(void)
{
	struct rail_vote_state *r = &rail_vote_state;
	size_t i = r->num_corners;

	while (i--)
		if (r->votes[i])
			return rail_vote_backend_idx_to_corner(i);

	return rail_vote_backend_empty_corner();
}

static TEE_Result rail_vote_move(uint16_t old_corner, uint16_t new_corner)
{
	struct rail_vote_state *r = &rail_vote_state;
	size_t old_idx = 0;
	size_t new_idx = 0;
	TEE_Result res = TEE_SUCCESS;

	if (new_corner) {
		res = rail_vote_backend_corner_to_idx(new_corner, &new_idx);
		if (res)
			return res;
		if (new_idx >= r->num_corners)
			return TEE_ERROR_BAD_STATE;
	}

	if (old_corner) {
		res = rail_vote_backend_corner_to_idx(old_corner, &old_idx);
		if (res)
			return res;
		if (old_idx >= r->num_corners)
			return TEE_ERROR_BAD_STATE;

		if (!r->votes[old_idx])
			return TEE_ERROR_BAD_STATE;
	}

	if (new_corner)
		r->votes[new_idx]++;
	if (old_corner)
		r->votes[old_idx]--;

	res = rail_vote_backend_apply(rail_vote_peak());
	if (res) {
		if (new_corner)
			r->votes[new_idx]--;
		if (old_corner)
			r->votes[old_idx]++;
	}

	return res;
}

TEE_Result rail_vote_init(void)
{
	struct rail_vote_state *r = &rail_vote_state;
	TEE_Result res = TEE_SUCCESS;

	mutex_lock(&r->lock);
	if (!r->ready) {
		res = rail_vote_backend_init(&r->num_corners);
		if (!res) {
			if (!r->num_corners ||
			    r->num_corners > RAIL_VOTE_MAX_CORNERS)
				res = TEE_ERROR_BAD_STATE;
			else
				r->ready = true;
		}
	}
	mutex_unlock(&r->lock);

	return res;
}

TEE_Result rail_vote(uint16_t old_corner, uint16_t new_corner)
{
	struct rail_vote_state *r = &rail_vote_state;
	TEE_Result res = TEE_SUCCESS;

	if (old_corner == new_corner)
		return TEE_SUCCESS;

	mutex_lock(&r->lock);
	if (r->ready)
		res = rail_vote_move(old_corner, new_corner);
	else
		res = TEE_ERROR_BAD_STATE;
	mutex_unlock(&r->lock);

	return res;
}
