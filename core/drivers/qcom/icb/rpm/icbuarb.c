// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <stdint.h>
#include <string.h>

#include <initcall.h>
#include <kernel/mutex.h>
#include <trace.h>
#include <util.h>

#include <drivers/qcom/icb/icbuarb.h>

#include "icb_client_pool.h"
#include "icb_rpm_types.h"
#include "icbuarbi.h"

#include <drivers/qcom/rpm/rpm_client.h>

static inline uint32_t bw_to_clk_freq_khz(uint64_t bw, uint32_t width)
{
	uint64_t khz;

	if (!width)
		return 0;

	khz = DIV_ROUND_UP(bw, (uint64_t)width * 1000);

	return (khz <= UINT32_MAX) ? (uint32_t)khz : UINT32_MAX;
}

static struct icb_info *info;
static struct mutex icb_lock = MUTEX_INITIALIZER;

static bool init_clocks(void)
{
	uint32_t i;

	for (i = 0; i < info->num_clocks; i++) {
		struct icb_clock *clock = info->clocks[i];

		if (qcom_clk_rpm_get_id(clock->name, &clock->id))
			return false;
	}

	return true;
}

static void issue_clock_request(struct icb_clock_handle *handle,
				uint32_t request)
{
	struct icb_clock *clock = handle->clock;

	clock->requests[handle->index] = request;
	clock->dirty = true;
}

static bool process_clocks(void)
{
	uint32_t clk;
	uint32_t i;
	bool ret = true;

	for (clk = 0; clk < info->num_clocks; clk++) {
		struct icb_clock *clock = info->clocks[clk];

		if (clock->dirty) {
			uint32_t max_req = 0;

			for (i = 0; i < clock->num_requests; i++)
				max_req = MAX(max_req, clock->requests[i]);
			clock->state = max_req;
			if (qcom_clk_rpm_request(clock->id, clock->state))
				ret = false;

			clock->dirty = false;
		}
	}

	return ret;
}

static TEE_Result qti_icbuarb_init(void)
{
	info = icbuarb_target_get_info();
	if (!info) {
		EMSG("ICB: no target info, micro-arbiter disabled");
		return TEE_SUCCESS;
	}

	if (!(init_clocks() && icbuarb_target_init(info))) {
		EMSG("ICB: clock/target init failed, micro-arbiter disabled");
		info = NULL;
	}

	return TEE_SUCCESS;
}
driver_init(qti_icbuarb_init);

struct icb_client *icbuarb_create_client(enum icbid_master master,
					 enum icbid_slave slave)
{
	struct icb_route *route;
	struct icb_client *handle = NULL;

	if (!info)
		return NULL;

	route = icb_route_lookup(info->routes, info->num_routes, master,
				 slave);
	if (!route)
		return NULL;

	mutex_lock(&icb_lock);

	handle = icb_client_pool_alloc();

	mutex_unlock(&icb_lock);

	if (!handle)
		return NULL;

	handle->master = master;
	handle->slave  = slave;
	handle->route  = route;
	memset(&handle->curr_req, 0, sizeof(struct icb_bw_req));

	return handle;
}

static bool rpm_post_bw(uint32_t resource, uint32_t id, uint32_t field,
			uint64_t bw)
{
	uint32_t bw32 = (bw <= UINT32_MAX) ? (uint32_t)bw : UINT32_MAX;
	struct qcom_rpm_kvp kvp = {
		.key  = field,
		.data = &bw32,
		.len  = sizeof(bw32),
	};
	uint32_t msg_id = 0;

	if (qcom_rpm_post_request(QCOM_RPM_ACTIVE_SET, resource, id, &kvp, 1,
				  &msg_id))
		return false;

	return !qcom_rpm_barrier(msg_id, 0);
}

/*
 * old_ab/new_ab are the caller's previous and newly requested average
 * bandwidth. Swapping them undoes a previously applied update, which
 * icbuarb_issue_request() relies on to roll back hops already committed
 * when a later hop in the same route fails.
 */
static void rpm_update_master(struct icb_master *master, uint64_t old_ab,
			      uint64_t new_ab, bool *ok)
{
	uint64_t updated_ab = master->curr_req.ab - old_ab + new_ab;

	if (master->remote &&
	    !rpm_post_bw(QCOM_RPM_BUS_MASTER_REQ, master->id,
			 ICB_FIELD_BW, updated_ab)) {
		*ok = false;
		return;
	}

	master->curr_req.ab = updated_ab;

	if (master->num_clocks > 0) {
		uint32_t request = bw_to_clk_freq_khz(master->curr_req.ab,
						       master->width);
		uint32_t clk;

		for (clk = 0; clk < master->num_clocks; clk++)
			issue_clock_request(&master->clocks[clk], request);
	}
}

static void rpm_update_slave(struct icb_slave *slave, uint64_t old_ab,
			     uint64_t new_ab, bool *ok)
{
	uint64_t updated_ab = slave->curr_req.ab - old_ab + new_ab;

	if (slave->remote &&
	    !rpm_post_bw(QCOM_RPM_BUS_SLAVE_REQ, slave->id,
			 ICB_FIELD_BW, updated_ab)) {
		*ok = false;
		return;
	}

	slave->curr_req.ab = updated_ab;

	if (slave->num_clocks > 0) {
		uint32_t request = bw_to_clk_freq_khz(slave->curr_req.ab,
						       slave->width);
		uint32_t clk;

		for (clk = 0; clk < slave->num_clocks; clk++)
			issue_clock_request(&slave->clocks[clk], request);
	}
}

bool icbuarb_issue_request(struct icb_client *handle, struct icb_bw_req *req)
{
	bool ret = false;
	struct icb_client *client = handle;
	struct icb_route *route;

	if (!info || !handle || !req)
		return false;

	mutex_lock(&icb_lock);

	route = client->route;

	if (route) {
		uint32_t i;
		uint32_t committed = 0;
		bool master_committed = false;
		bool ok = true;

		for (i = 0; i < route->num_hops; i++) {
			master_committed = false;

			if (route->hops[i].master) {
				rpm_update_master(route->hops[i].master,
						  client->curr_req.ab,
						  req->ab, &ok);
				master_committed = ok;
			}

			if (ok && route->hops[i].slave)
				rpm_update_slave(route->hops[i].slave,
						 client->curr_req.ab,
						 req->ab, &ok);

			if (!ok)
				break;

			committed = i + 1;
		}

		if (ok && !process_clocks())
			ok = false;

		if (ok) {
			client->curr_req = *req;
		} else {
			bool rollback_ok = true;

			/* Undo a master whose slave failed in this hop. */
			if (i < route->num_hops && master_committed &&
			    route->hops[i].master)
				rpm_update_master(route->hops[i].master,
						  req->ab,
						  client->curr_req.ab,
						  &rollback_ok);

			for (i = 0; i < committed; i++) {
				if (route->hops[i].master)
					rpm_update_master(route->hops[i].master,
							  req->ab,
							  client->curr_req.ab,
							  &rollback_ok);
				if (route->hops[i].slave)
					rpm_update_slave(route->hops[i].slave,
							 req->ab,
							 client->curr_req.ab,
							 &rollback_ok);
			}

			if (!rollback_ok)
				EMSG("ICB: bandwidth rollback failed");
		}

		ret = ok;
	}

	mutex_unlock(&icb_lock);

	return ret;
}

bool icbuarb_destroy_client(struct icb_client *handle)
{
	struct icb_bw_req req;
	bool ret;

	if (!handle)
		return false;

	memset(&req, 0, sizeof(req));
	ret = icbuarb_issue_request(handle, &req);

	mutex_lock(&icb_lock);
	handle->in_use = false;
	mutex_unlock(&icb_lock);

	return ret;
}
