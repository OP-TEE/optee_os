// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include "icbuarbi.h"
#include "icb_client_pool.h"

#ifndef ICB_MAX_CLIENTS
#define ICB_MAX_CLIENTS		CFG_QCOM_ICB_MAX_CLIENTS
#endif

static struct icb_client icb_client_backing[ICB_MAX_CLIENTS];

struct icb_client *icb_client_pool_alloc(void)
{
	uint32_t i;

	for (i = 0; i < ICB_MAX_CLIENTS; i++) {
		if (!icb_client_backing[i].in_use) {
			icb_client_backing[i].in_use = true;
			return &icb_client_backing[i];
		}
	}

	return NULL;
}

struct icb_route *icb_route_lookup(struct icb_route **routes,
				   uint32_t num_routes,
				   enum icbid_master master,
				   enum icbid_slave slave)
{
	uint32_t i;

	for (i = 0; i < num_routes; i++) {
		if (routes[i] && routes[i]->master == master &&
		    routes[i]->slave == slave)
			return routes[i];
	}

	return NULL;
}
