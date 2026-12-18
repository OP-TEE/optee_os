// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <drivers/qcom/cmd_db/cmd_db.h>
#include <drivers/qcom/rpmh/rpmh_client.h>
#include <tee_api_types.h>

#include "rail_vote.h"

#define RPMH_RAIL_HLVL_MAX	32

#define RPMH_RAIL_HLVL_INVALID	0xFFFFFFFF

/*
 * A rail's own hlvl table and last-applied hlvl -- cx and mx never
 * share a mapping.
 */
struct rpmh_rail_hlvl {
	uint32_t addr;
	uint16_t corners[RPMH_RAIL_HLVL_MAX];	/* ascending */
	size_t num_hlvls;
	uint32_t voted_hlvl;	/* hlvl applied; INVALID if unknown/partial */
};

struct rpmh_rail {
	struct rpmh_client *rpmh;
	struct rpmh_rail_hlvl cx;
	struct rpmh_rail_hlvl mx;	/* .addr stays 0 if none */
};

static struct rpmh_rail rpmh_rail;

/* Loads one rail's own hlvl table; @hlvl->addr stays 0 on any failure. */
static TEE_Result rpmh_hlvl_load(const char *res_id,
				 struct rpmh_rail_hlvl *hlvl)
{
	size_t len = sizeof(hlvl->corners);
	TEE_Result res = TEE_SUCCESS;

	hlvl->addr = 0;

	res = cmd_db_get_addr(res_id, &hlvl->addr);
	if (res)
		return res;

	res = cmd_db_get_aux(res_id, (uint8_t *)hlvl->corners, &len);
	if (res) {
		hlvl->addr = 0;
		return res;
	}

	hlvl->num_hlvls = len / sizeof(hlvl->corners[0]);

	while (hlvl->num_hlvls > 1 && hlvl->corners[hlvl->num_hlvls - 1] == 0)
		hlvl->num_hlvls--;

	if (!hlvl->num_hlvls) {
		hlvl->addr = 0;
		return TEE_ERROR_BAD_STATE;
	}

	hlvl->voted_hlvl = RPMH_RAIL_HLVL_INVALID;

	return TEE_SUCCESS;
}

/*
 * Called once from clocks_register(); early_init() has already
 * brought up cmd_db/rpmh by driver_init time.
 */
TEE_Result rail_vote_backend_init(size_t *num_corners)
{
	struct rpmh_rail *r = &rpmh_rail;
	TEE_Result res = TEE_SUCCESS;

	if (!r->rpmh) {
		r->rpmh = rpmh_create_handle(RSC_DRV_SECURE, "rail");
		if (!r->rpmh)
			return TEE_ERROR_GENERIC;
	}

	res = rpmh_hlvl_load("cx.lvl", &r->cx);
	if (res)
		return res;

	/* MX is optional; some chips have none. */
	rpmh_hlvl_load("mx.lvl", &r->mx);

	*num_corners = r->cx.num_hlvls;

	return TEE_SUCCESS;
}

/* Ceiling match against @hlvl's own table; requires corners[] ascending. */
static TEE_Result rpmh_vlvl_to_hlvl(struct rpmh_rail_hlvl *hlvl,
				    uint16_t corner, uint32_t *out)
{
	size_t i = 0;

	for (i = 0; i < hlvl->num_hlvls; i++) {
		if (hlvl->corners[i] >= corner) {
			*out = i;
			return TEE_SUCCESS;
		}
	}

	return TEE_ERROR_BAD_PARAMETERS;
}

/* Resolves @corner against this rail's own table and applies it if changed. */
static TEE_Result rpmh_hlvl_apply(struct rpmh_client *rpmh,
				  struct rpmh_rail_hlvl *hlvl,
				  uint16_t corner)
{
	uint32_t new_hlvl = 0;
	uint32_t req_id = 0;
	TEE_Result res = TEE_SUCCESS;

	if (!hlvl->addr)
		return TEE_SUCCESS;

	res = rpmh_vlvl_to_hlvl(hlvl, corner, &new_hlvl);
	if (res)
		return res;

	if (new_hlvl == hlvl->voted_hlvl)
		return TEE_SUCCESS;

	hlvl->voted_hlvl = RPMH_RAIL_HLVL_INVALID;

	res = rpmh_send_command(rpmh, RPMH_SET_ACTIVE, true, hlvl->addr,
				new_hlvl, &req_id);
	if (res)
		return res;

	hlvl->voted_hlvl = new_hlvl;

	return TEE_SUCCESS;
}

TEE_Result rail_vote_backend_corner_to_idx(uint16_t corner, size_t *idx)
{
	struct rpmh_rail *r = &rpmh_rail;
	uint32_t hlvl = 0;
	TEE_Result res = TEE_SUCCESS;

	res = rpmh_vlvl_to_hlvl(&r->cx, corner, &hlvl);
	if (res)
		return res;

	*idx = hlvl;

	return TEE_SUCCESS;
}

uint16_t rail_vote_backend_idx_to_corner(size_t idx)
{
	return rpmh_rail.cx.corners[idx];
}

uint16_t rail_vote_backend_empty_corner(void)
{
	return rpmh_rail.cx.corners[0];
}

TEE_Result rail_vote_backend_apply(uint16_t corner)
{
	struct rpmh_rail *r = &rpmh_rail;
	TEE_Result res = TEE_SUCCESS;

	res = rpmh_hlvl_apply(r->rpmh, &r->cx, corner);
	if (res)
		return res;

	return rpmh_hlvl_apply(r->rpmh, &r->mx, corner);
}
