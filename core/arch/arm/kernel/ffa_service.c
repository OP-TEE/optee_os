// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <assert.h>
#include <ffa.h>
#include <kernel/ffa_service.h>
#include <kernel/thread_spmc.h>
#include <string.h>
#include <util.h>

static bool uuid_is_nil(const uint32_t uuid[4])
{
	return !(uuid[0] | uuid[1] | uuid[2] | uuid[3]);
}

void ffa_service_handle_request(struct thread_smc_1_2_regs *args)
{
	const struct ffa_service *service = NULL;
	uint32_t uuid[4] = {
		low32_from_64(args->a2), high32_from_64(args->a2),
		low32_from_64(args->a3), high32_from_64(args->a3),
	};
	uint32_t src_dst = args->a1;
	uint16_t source = FFA_SRC(src_dst);

	assert(args->a0 == FFA_MSG_SEND_DIRECT_REQ2);

	if (source >= FFA_SWD_ID_MIN && !uuid_is_nil(uuid)) {
		SCATTERED_ARRAY_FOREACH(service, ffa_services,
					struct ffa_service) {
			if (memcmp(service->uuid, uuid, sizeof(uuid)))
				continue;

			service->direct_req(source, args->a + 4);
			args->a0 = FFA_MSG_SEND_DIRECT_RESP2;
			args->a1 = swap_src_dst(src_dst);
			args->a2 = 0;
			args->a3 = 0;

			return;
		}
	}

	/* An unhandled service completes without side effects or payload. */
	spmc_set_args(args, FFA_MSG_SEND_DIRECT_RESP2, swap_src_dst(src_dst),
		      0, 0, 0, 0);
}
