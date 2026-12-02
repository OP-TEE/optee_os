// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <assert.h>
#include <ffa.h>
#include <kernel/delay.h>
#include <kernel/ffa_service.h>
#include <kernel/thread_spmc.h>
#include <string.h>
#include <util.h>

#include "ffa_private.h"

#define FFA_SERVICE_RUN_RETRY_US	50U

#define FFA_PART_INFO_DESC_WORDS	3U
#define FFA_PART_INFO_EXPECTED_DESC_SIZE \
	(FFA_PART_INFO_DESC_WORDS * sizeof(uint64_t))
#define FFA_PART_INFO_FIRST_REG	3U
#define FFA_PART_INFO_PER_CALL(regs) \
	((ARRAY_SIZE(regs) - FFA_PART_INFO_FIRST_REG) / \
	 FFA_PART_INFO_DESC_WORDS)

/* First register of descriptor @n, counting from zero in this reply. */
#define FFA_PART_INFO_ENTRY_REG(n) \
	(FFA_PART_INFO_FIRST_REG + (n) * FFA_PART_INFO_DESC_WORDS)

/* FFA_PARTITION_INFO_GET_REGS request in x3. */
#define FFA_PART_INFO_START_TAG(start, tag) \
	((uint16_t)(start) | SHIFT_U32(tag, 16))

/* x2[63:48] size, [47:32] tag, [31:16] current, [15:0] last. */
#define FFA_PART_INFO_LAST_INDEX(x2)	((uint16_t)(x2))
#define FFA_PART_INFO_CURRENT_INDEX(x2)	((uint16_t)((x2) >> 16))
#define FFA_PART_INFO_TAG(x2)		((uint16_t)((x2) >> 32))
#define FFA_PART_INFO_DESC_SIZE(x2)	((uint16_t)((x2) >> 48))

/* First word of a partition descriptor. */
#define FFA_PART_INFO_ID(entry)			((uint16_t)(entry))
#define FFA_PART_INFO_CONTEXT_COUNT(entry)	((uint16_t)((entry) >> 16))

static bool uuid_is_nil(const uint32_t uuid[4])
{
	return !(uuid[0] | uuid[1] | uuid[2] | uuid[3]);
}

TEE_Result ffa_service_discover(const uint32_t uuid[4],
				struct ffa_service_partition *partitions,
				size_t *count)
{
	size_t max_partitions = 0;
	size_t start = 0;
	size_t total = 0;
	uint16_t tag = 0;

	if (uuid_is_nil(uuid))
		return TEE_ERROR_BAD_PARAMETERS;

	max_partitions = *count;
	*count = 0;

	if (thread_spmc_get_ffa_version() < FFA_VERSION_1_2)
		return TEE_ERROR_NOT_SUPPORTED;

	do {
		struct thread_smc_1_2_regs args = {
			.a0 = FFA_PARTITION_INFO_GET_REGS,
			.a1 = reg_pair_to_64(uuid[1], uuid[0]),
			.a2 = reg_pair_to_64(uuid[3], uuid[2]),
			.a3 = FFA_PART_INFO_START_TAG(start, tag),
		};
		size_t last = 0;
		size_t current = 0;
		uint16_t reply_tag = 0;
		size_t n = 0;

		thread_smccc_1_2(&args);

		if (args.a0 == FFA_ERROR) {
			switch ((int32_t)args.a2) {
			case FFA_NOT_SUPPORTED:
				return TEE_ERROR_NOT_SUPPORTED;
			case FFA_INVALID_PARAMETERS:
				/* Restart at index 0 if the list shrank. */
				if (start)
					return TEE_ERROR_BUSY;
				return TEE_ERROR_ITEM_NOT_FOUND;
			case FFA_BUSY:
			case FFA_RETRY:
				return TEE_ERROR_BUSY;
			default:
				return TEE_ERROR_GENERIC;
			}
		}

		if (args.a0 != FFA_SUCCESS_64 ||
		    FFA_PART_INFO_DESC_SIZE(args.a2) !=
		    FFA_PART_INFO_EXPECTED_DESC_SIZE)
			return TEE_ERROR_BAD_FORMAT;

		last = FFA_PART_INFO_LAST_INDEX(args.a2);
		current = FFA_PART_INFO_CURRENT_INDEX(args.a2);
		reply_tag = FFA_PART_INFO_TAG(args.a2);
		if (current < start || current > last ||
		    current - start >= FFA_PART_INFO_PER_CALL(args.a))
			return TEE_ERROR_BAD_FORMAT;

		if (!start) {
			total = last + 1;
			tag = reply_tag;
			if (max_partitions < total) {
				*count = total;
				return TEE_ERROR_SHORT_BUFFER;
			}
		} else if (last + 1 != total || tag != reply_tag) {
			return TEE_ERROR_BUSY;
		}

		for (n = start; n <= current; n++) {
			uint64_t entry =
				args.a[FFA_PART_INFO_ENTRY_REG(n - start)];

			partitions[n] = (struct ffa_service_partition){
				.id = FFA_PART_INFO_ID(entry),
				.execution_context =
					FFA_PART_INFO_CONTEXT_COUNT(entry),
				.properties = high32_from_64(entry),
			};
		}

		start = current + 1;
	} while (start < total);

	*count = total;

	return TEE_SUCCESS;
}

TEE_Result ffa_service_call(uint16_t destination, const uint32_t uuid[4],
			    struct thread_smc_1_2_regs *args)
{
	uint16_t source = thread_spmc_get_endpoint_id();
	uint32_t target = 0;

	args->a0 = FFA_MSG_SEND_DIRECT_REQ2;
	args->a1 = SHIFT_U32(source, 16) | destination;
	args->a2 = reg_pair_to_64(uuid[1], uuid[0]);
	args->a3 = reg_pair_to_64(uuid[3], uuid[2]);

	for (;;) {
		thread_smccc_1_2(args);

		if (args->a0 == FFA_INTERRUPT ||
		    args->a0 == FFA_MSG_YIELD) {
			/* Resume the interrupted or yielding context. */
			target = args->a1;
			if (!target)
				return TEE_ERROR_COMMUNICATION;
		} else if (args->a0 == FFA_ERROR) {
			TEE_Result res = TEE_SUCCESS;

			res = ffa_call_result(&args->arg11);
			/* Retry only FFA_RUN while the target is busy. */
			if (!target || res != TEE_ERROR_BUSY)
				return res;

			udelay(FFA_SERVICE_RUN_RETRY_US);
		} else {
			break;
		}

		*args = (struct thread_smc_1_2_regs){
			.a0 = FFA_RUN,
			.a1 = target,
		};
	}

	if (args->a0 != FFA_MSG_SEND_DIRECT_RESP2 ||
	    FFA_SRC(args->a1) != destination || FFA_DST(args->a1) != source)
		return TEE_ERROR_COMMUNICATION;

	return TEE_SUCCESS;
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
