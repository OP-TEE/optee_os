// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <kernel/ffa_service.h>
#include <kernel/mutex.h>
#include <kernel/thread_spmc.h>
#include <pta_invoke_tests.h>
#include <string.h>
#include <trace.h>

#include "ffa_test.h"
#include "misc.h"

#define FFA_TEST_UUID \
	{ 0xb33c84d7, 0x764a542a, 0xda46099a, 0xfe72cb89 }

static const uint32_t test_uuid[4] = FFA_TEST_UUID;
static struct mutex test_lock = MUTEX_INITIALIZER;

static void receive_request(uint16_t source,
			    uint64_t data[FFA_DIRECT_MSG_WORDS])
{
	TEE_Result res = TEE_ERROR_ACCESS_DENIED;
	uint64_t tag = data[1];

	if (spmc_is_reserved_id(source))
		goto reply;

	switch (tag) {
#ifdef CFG_FFA_MEMORY_TEST
	case FFA_TEST_MEMORY_TAG:
		res = ffa_test_receive_memory(source, data[0], data[2]);
		break;
#endif
#ifdef CFG_FFA_NOTIF_TEST
	case FFA_TEST_NOTIF_TAG:
		res = ffa_test_send_notifications(source, data[0]);
		break;
#endif
	default:
		res = TEE_ERROR_BAD_PARAMETERS;
	}

reply:
	memset(data, 0, sizeof(*data) * FFA_DIRECT_MSG_WORDS);
	data[0] = tag; /* a4. */
	data[1] = res; /* a5. */
}

ffa_service_register(.uuid = FFA_TEST_UUID, .direct_req = receive_request);

TEE_Result ffa_test_call(struct ffa_test_peer *peer, uint64_t arg0,
			 uint64_t arg1)
{
	struct thread_smc_1_2_regs args = {
		.a4 = arg0, .a5 = peer->tag, .a6 = arg1,
	};
	TEE_Result res = TEE_SUCCESS;

	res = ffa_service_call(peer->id, test_uuid, &args,
			       &peer->resume_target);
	if (res)
		return res;

	if (args.a4 != peer->tag)
		return TEE_ERROR_COMMUNICATION;
	if (args.a5 > UINT32_MAX)
		return TEE_ERROR_BAD_FORMAT;

	return args.a5;
}

TEE_Result core_ffa_test(uint32_t cmd)
{
	static struct ffa_test_peer peer;
	TEE_Result (*run)(struct ffa_test_peer *) = NULL;
	struct ffa_service_partition part = { };
	size_t count = 1;
	uint64_t tag = 0;
	TEE_Result res = TEE_SUCCESS;

	switch (cmd) {
#ifdef CFG_FFA_MEMORY_TEST
	case PTA_INVOKE_TESTS_CMD_FFA_MEMORY:
		tag = FFA_TEST_MEMORY_TAG;
		run = ffa_test_memory;
		break;
#endif
#ifdef CFG_FFA_NOTIF_TEST
	case PTA_INVOKE_TESTS_CMD_FFA_NOTIF:
		tag = FFA_TEST_NOTIF_TAG;
		run = ffa_test_notifications;
		break;
#endif
	default:
		return TEE_ERROR_BAD_PARAMETERS;
	}

	/* Find test partition to run the tests. */
	res = ffa_service_discover(test_uuid, &part, &count);
	if (res)
		return res;

	if (count != 1 || part.id == thread_spmc_get_endpoint_id())
		return TEE_ERROR_BAD_STATE;

	if (!mutex_trylock(&test_lock))
		return TEE_ERROR_BUSY;

	/* A previous direct request is still outstanding. */
	if (peer.resume_target) {
		res = TEE_ERROR_BAD_STATE;
		goto out;
	}

	peer.id = part.id;
	peer.tag = tag;
	res = run(&peer);

	if (peer.resume_target)
		EMSG("FF-A request still pending on target %#"PRIx32
		     " (error %#"PRIx32")", peer.resume_target, res);

out:
	mutex_unlock(&test_lock);

	return res;
}
