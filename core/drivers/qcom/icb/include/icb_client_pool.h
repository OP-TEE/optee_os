/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef QTI_ICB_CLIENT_POOL_H
#define QTI_ICB_CLIENT_POOL_H

#include <stdint.h>

#include <drivers/qcom/icb/icbid.h>

struct icb_client;
struct icb_route;

struct icb_client *icb_client_pool_alloc(void);
struct icb_route *icb_route_lookup(struct icb_route **routes,
				   uint32_t num_routes,
				   enum icbid_master master,
				   enum icbid_slave slave);

#endif /* QTI_ICB_CLIENT_POOL_H */
