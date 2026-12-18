// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2024, STMicroelectronics
 */
#include <drivers/mailbox.h>
#include <drivers/mailbox_controller.h>
#include <inttypes.h>
#include <kernel/mutex.h>
#include <kernel/spinlock.h>
#include <pta_invoke_tests.h>
#include <string.h>
#include <trace.h>
#include <util.h>

#include "mbox_test.h"
#include "mbox_virt.h"

#define MBOX_TEST_MSG(...)	EMSG("(mailbox-test) " __VA_ARGS__)

/* Check an API result against the expected one, abort the test case if not */
#define EXPECT_RES(_expr, _expected) \
	do { \
		TEE_Result __res = (_expr); \
		if (__res != (_expected)) { \
			MBOX_TEST_MSG("%s:%d: expected %#" PRIx32 ", got %#" \
				      PRIx32, __func__, __LINE__, \
				      (uint32_t)(_expected), (uint32_t)__res); \
			return TEE_ERROR_GENERIC; \
		} \
	} while (0)

#define EXPECT_TRUE(_cond) \
	do { \
		if (!(_cond)) { \
			MBOX_TEST_MSG("%s:%d: check failed: %s", __func__, \
				      __LINE__, #_cond); \
			return TEE_ERROR_GENERIC; \
		} \
	} while (0)

struct mbox_test_case {
	const char *name;
	unsigned int group;
	TEE_Result (*run)(void);
};

static const struct mbox_virt_msg tx_msg = {
	.data = { 0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7 },
};

/* Get a fresh controller of @flavor and its channel 0 */
static TEE_Result get_chan(enum mbox_virt_flavor flavor,
			   struct mbox_controller **ctrl,
			   struct mbox_chan **chan)
{
	TEE_Result res = mbox_virt_get(flavor, ctrl);

	if (res)
		return res;

	mbox_virt_reset(*ctrl);

	return mbox_acquire_channel(*ctrl, NULL, 0, chan);
}

/*
 * Controller registration
 */

static TEE_Result test_register_bad_desc(void)
{
	struct mbox_controller_desc desc = { };
	struct mbox_controller *ctrl = NULL;

	EXPECT_RES(mbox_controller_register(&ctrl, NULL),
		   TEE_ERROR_BAD_PARAMETERS);
	EXPECT_RES(mbox_controller_register(&ctrl, &desc),
		   TEE_ERROR_BAD_PARAMETERS);

	return TEE_SUCCESS;
}

static TEE_Result test_register_missing_mandatory_ops(void)
{
	struct mbox_controller_desc desc = { };
	struct mbox_controller_ops ops = { };
	struct mbox_controller *ctrl = NULL;

	desc.ops = &ops;

	/* No acquire_channel and no send_sync */
	EXPECT_RES(mbox_controller_register(&ctrl, &desc),
		   TEE_ERROR_BAD_PARAMETERS);

	ops.acquire_channel = (void *)test_register_missing_mandatory_ops;
	EXPECT_RES(mbox_controller_register(&ctrl, &desc),
		   TEE_ERROR_BAD_PARAMETERS);

	ops.acquire_channel = NULL;
	ops.send_sync = (void *)test_register_missing_mandatory_ops;
	EXPECT_RES(mbox_controller_register(&ctrl, &desc),
		   TEE_ERROR_BAD_PARAMETERS);

	return TEE_SUCCESS;
}

static TEE_Result test_register_optional_ops(void)
{
	struct mbox_controller *ctrl = NULL;

	/* recv_sync and release_channel are optional */
	EXPECT_RES(mbox_virt_get(MBOX_VIRT_NO_RECV, &ctrl), TEE_SUCCESS);
	EXPECT_TRUE(ctrl);
	EXPECT_RES(mbox_virt_get(MBOX_VIRT_NO_FREE, &ctrl), TEE_SUCCESS);
	EXPECT_TRUE(ctrl);

	return TEE_SUCCESS;
}

/*
 * Channel acquisition and release
 */

static TEE_Result test_channel_acquire(void)
{
	struct mbox_controller *ctrl = NULL;
	struct mbox_chan *chan = NULL;
	struct mbox_chan *chan1 = NULL;
	struct mbox_virt_stats *stats = NULL;
	uint32_t args[] = { 1 };

	EXPECT_RES(mbox_virt_get(MBOX_VIRT_FULL, &ctrl), TEE_SUCCESS);
	mbox_virt_reset(ctrl);
	stats = mbox_virt_stats(ctrl);

	EXPECT_RES(mbox_acquire_channel(ctrl, NULL, 0, &chan), TEE_SUCCESS);
	EXPECT_TRUE(chan && chan->controller == ctrl);
	EXPECT_TRUE(stats->acquired == 1 && !stats->last_args_count);

	EXPECT_RES(mbox_acquire_channel(ctrl, args, ARRAY_SIZE(args), &chan1),
		   TEE_SUCCESS);
	EXPECT_TRUE(chan1 && chan1 != chan && chan1->controller == ctrl);
	EXPECT_TRUE(stats->last_args_count == ARRAY_SIZE(args));
	EXPECT_TRUE(stats->last_arg0 == args[0]);

	mbox_release_channel(chan);
	mbox_release_channel(chan1);

	return TEE_SUCCESS;
}

static TEE_Result test_channel_exclusive(void)
{
	struct mbox_controller *ctrl = NULL;
	struct mbox_chan *chan = NULL;
	struct mbox_chan *other = NULL;
	struct mbox_virt_stats *stats = NULL;

	EXPECT_RES(get_chan(MBOX_VIRT_FULL, &ctrl, &chan), TEE_SUCCESS);
	stats = mbox_virt_stats(ctrl);

	/* An acquired channel cannot be acquired again */
	other = chan;
	EXPECT_RES(mbox_acquire_channel(ctrl, NULL, 0, &other),
		   TEE_ERROR_BUSY);
	EXPECT_TRUE(!other);
	EXPECT_TRUE(stats->acquired == 2 && !stats->released);

	/* Once released, it can be acquired again */
	mbox_release_channel(chan);
	EXPECT_RES(mbox_acquire_channel(ctrl, NULL, 0, &other), TEE_SUCCESS);
	EXPECT_TRUE(other == chan);
	mbox_release_channel(other);

	return TEE_SUCCESS;
}

static TEE_Result test_channel_acquire_bad_params(void)
{
	struct mbox_controller *ctrl = NULL;
	struct mbox_chan *chan = NULL;
	struct mbox_virt_stats *stats = NULL;

	EXPECT_RES(mbox_virt_get(MBOX_VIRT_FULL, &ctrl), TEE_SUCCESS);
	mbox_virt_reset(ctrl);
	stats = mbox_virt_stats(ctrl);

	EXPECT_RES(mbox_acquire_channel(NULL, NULL, 0, &chan),
		   TEE_ERROR_BAD_PARAMETERS);
	EXPECT_RES(mbox_acquire_channel(ctrl, NULL, 0, NULL),
		   TEE_ERROR_BAD_PARAMETERS);
	/* Specifier cells announced but no specifier */
	EXPECT_RES(mbox_acquire_channel(ctrl, NULL, 1, &chan),
		   TEE_ERROR_BAD_PARAMETERS);
	/* The driver must not have been reached */
	EXPECT_TRUE(!stats->acquired);

	return TEE_SUCCESS;
}

static TEE_Result test_channel_acquire_invalid_result(void)
{
	struct mbox_controller *ctrl = NULL;
	struct mbox_chan *chan = NULL;
	struct mbox_chan sentinel = { };

	/* The driver reports success but returns no channel */
	EXPECT_RES(mbox_virt_get(MBOX_VIRT_NULL_CHAN, &ctrl), TEE_SUCCESS);
	chan = &sentinel;
	EXPECT_RES(mbox_acquire_channel(ctrl, NULL, 0, &chan),
		   TEE_ERROR_BAD_STATE);
	EXPECT_TRUE(!chan);

	return TEE_SUCCESS;
}

static TEE_Result test_channel_acquire_driver_error(void)
{
	struct mbox_controller *ctrl = NULL;
	struct mbox_chan *chan = NULL;
	struct mbox_chan sentinel = { };

	EXPECT_RES(mbox_virt_get(MBOX_VIRT_FAILING, &ctrl), TEE_SUCCESS);
	mbox_virt_reset(ctrl);
	mbox_virt_set_error(ctrl, TEE_ERROR_ITEM_NOT_FOUND);

	chan = &sentinel;
	EXPECT_RES(mbox_acquire_channel(ctrl, NULL, 0, &chan),
		   TEE_ERROR_ITEM_NOT_FOUND);
	EXPECT_TRUE(!chan);
	mbox_virt_reset(ctrl);

	return TEE_SUCCESS;
}

static TEE_Result test_channel_free(void)
{
	struct mbox_controller *ctrl = NULL;
	struct mbox_chan *chan = NULL;
	struct mbox_chan invalid = { };
	struct mbox_virt_stats *stats = NULL;

	EXPECT_RES(get_chan(MBOX_VIRT_FULL, &ctrl, &chan), TEE_SUCCESS);
	stats = mbox_virt_stats(ctrl);

	mbox_release_channel(chan);
	EXPECT_TRUE(stats->released == 1);

	/* A channel no longer granted is not released again */
	mbox_release_channel(chan);
	EXPECT_TRUE(stats->released == 1);

	/* Invalid handles are ignored */
	mbox_release_channel(NULL);
	mbox_release_channel(&invalid);
	EXPECT_TRUE(stats->released == 1);

	/* release_channel is optional */
	EXPECT_RES(get_chan(MBOX_VIRT_NO_FREE, &ctrl, &chan), TEE_SUCCESS);
	mbox_release_channel(chan);

	return TEE_SUCCESS;
}

/*
 * Synchronous send and receive
 */

static TEE_Result test_sync_send_recv(void)
{
	struct mbox_controller *ctrl = NULL;
	struct mbox_chan *chan = NULL;
	struct mbox_virt_msg msg = tx_msg;
	struct mbox_virt_msg rx = { };
	struct mbox_virt_stats *stats = NULL;

	EXPECT_RES(get_chan(MBOX_VIRT_FULL, &ctrl, &chan), TEE_SUCCESS);
	stats = mbox_virt_stats(ctrl);

	EXPECT_RES(mbox_send_sync(chan, &msg), TEE_SUCCESS);
	EXPECT_RES(mbox_recv_sync(chan, &rx), TEE_SUCCESS);
	EXPECT_TRUE(!memcmp(&rx, &tx_msg, sizeof(rx)));
	EXPECT_TRUE(stats->sent == 1 && stats->received == 1);

	return TEE_SUCCESS;
}

static TEE_Result test_sync_recv_then_send(void)
{
	struct mbox_controller *ctrl = NULL;
	struct mbox_chan *chan = NULL;
	struct mbox_virt_msg msg = tx_msg;
	struct mbox_virt_msg rx = { };

	EXPECT_RES(get_chan(MBOX_VIRT_FULL, &ctrl, &chan), TEE_SUCCESS);

	/* Nothing to receive yet */
	EXPECT_RES(mbox_recv_sync(chan, &rx), TEE_ERROR_NO_DATA);

	EXPECT_RES(mbox_send_sync(chan, &msg), TEE_SUCCESS);
	EXPECT_RES(mbox_recv_sync(chan, &rx), TEE_SUCCESS);
	EXPECT_TRUE(!memcmp(&rx, &tx_msg, sizeof(rx)));

	/* The message is consumed */
	EXPECT_RES(mbox_recv_sync(chan, &rx), TEE_ERROR_NO_DATA);

	return TEE_SUCCESS;
}

static TEE_Result test_sync_send_busy(void)
{
	struct mbox_controller *ctrl = NULL;
	struct mbox_chan *chan = NULL;
	struct mbox_virt_msg msg = tx_msg;
	struct mbox_virt_msg rx = { };

	EXPECT_RES(get_chan(MBOX_VIRT_FULL, &ctrl, &chan), TEE_SUCCESS);

	EXPECT_RES(mbox_send_sync(chan, &msg), TEE_SUCCESS);
	EXPECT_RES(mbox_send_sync(chan, &msg), TEE_ERROR_BUSY);
	EXPECT_RES(mbox_recv_sync(chan, &rx), TEE_SUCCESS);
	EXPECT_RES(mbox_send_sync(chan, &msg), TEE_SUCCESS);

	return TEE_SUCCESS;
}

static TEE_Result test_sync_bad_params(void)
{
	struct mbox_controller *ctrl = NULL;
	struct mbox_chan *chan = NULL;
	struct mbox_chan invalid = { };
	struct mbox_virt_msg msg = tx_msg;
	struct mbox_virt_stats *stats = NULL;

	EXPECT_RES(get_chan(MBOX_VIRT_FULL, &ctrl, &chan), TEE_SUCCESS);
	stats = mbox_virt_stats(ctrl);

	EXPECT_RES(mbox_send_sync(NULL, &msg), TEE_ERROR_BAD_PARAMETERS);
	EXPECT_RES(mbox_send_sync(chan, NULL), TEE_ERROR_BAD_PARAMETERS);
	EXPECT_RES(mbox_send_sync(&invalid, &msg), TEE_ERROR_BAD_PARAMETERS);
	EXPECT_RES(mbox_recv_sync(NULL, &msg), TEE_ERROR_BAD_PARAMETERS);
	EXPECT_RES(mbox_recv_sync(chan, NULL), TEE_ERROR_BAD_PARAMETERS);
	EXPECT_RES(mbox_recv_sync(&invalid, &msg), TEE_ERROR_BAD_PARAMETERS);

	/* The driver must not have been reached */
	EXPECT_TRUE(!stats->sent && !stats->received);

	return TEE_SUCCESS;
}

static TEE_Result test_sync_not_acquired(void)
{
	struct mbox_controller *ctrl = NULL;
	struct mbox_chan *chan = NULL;
	struct mbox_virt_msg msg = tx_msg;
	struct mbox_virt_stats *stats = NULL;

	EXPECT_RES(get_chan(MBOX_VIRT_FULL, &ctrl, &chan), TEE_SUCCESS);
	stats = mbox_virt_stats(ctrl);

	/* A released channel is no longer usable */
	mbox_release_channel(chan);
	EXPECT_RES(mbox_send_sync(chan, &msg), TEE_ERROR_BAD_STATE);
	EXPECT_RES(mbox_recv_sync(chan, &msg), TEE_ERROR_BAD_STATE);
	EXPECT_TRUE(!stats->sent && !stats->received);

	/* It is usable again once acquired */
	EXPECT_RES(mbox_acquire_channel(ctrl, NULL, 0, &chan), TEE_SUCCESS);
	EXPECT_RES(mbox_send_sync(chan, &msg), TEE_SUCCESS);
	EXPECT_TRUE(stats->sent == 1);

	return TEE_SUCCESS;
}

static TEE_Result test_sync_recv_not_supported(void)
{
	struct mbox_controller *ctrl = NULL;
	struct mbox_chan *chan = NULL;
	struct mbox_virt_msg msg = tx_msg;

	EXPECT_RES(get_chan(MBOX_VIRT_NO_RECV, &ctrl, &chan), TEE_SUCCESS);

	EXPECT_RES(mbox_send_sync(chan, &msg), TEE_SUCCESS);
	EXPECT_RES(mbox_recv_sync(chan, &msg), TEE_ERROR_NOT_SUPPORTED);

	return TEE_SUCCESS;
}

static TEE_Result test_sync_driver_error(void)
{
	struct mbox_controller *ctrl = NULL;
	struct mbox_chan *chan = NULL;
	struct mbox_virt_msg msg = tx_msg;

	EXPECT_RES(mbox_virt_get(MBOX_VIRT_FAILING, &ctrl), TEE_SUCCESS);
	mbox_virt_reset(ctrl);
	EXPECT_RES(mbox_acquire_channel(ctrl, NULL, 0, &chan), TEE_SUCCESS);

	mbox_virt_set_error(ctrl, TEE_ERROR_TIMEOUT);
	EXPECT_RES(mbox_send_sync(chan, &msg), TEE_ERROR_TIMEOUT);
	EXPECT_RES(mbox_recv_sync(chan, &msg), TEE_ERROR_TIMEOUT);
	mbox_virt_reset(ctrl);

	return TEE_SUCCESS;
}

/*
 * Send and receive must not need thread context: the framework takes no lock
 * and a controller which does not wait reports a full or empty slot at once.
 * Holding a spinlock masks the exceptions and, with CFG_TEE_CORE_DEBUG, makes
 * any mutex taken or interrupt unmasked on the way trigger an assertion.
 */
static TEE_Result test_sync_exceptions_masked(void)
{
	static unsigned int test_lock = SPINLOCK_UNLOCK;
	struct mbox_controller *ctrl = NULL;
	struct mbox_chan *chan = NULL;
	struct mbox_virt_msg msg = tx_msg;
	struct mbox_virt_msg rx = { };
	TEE_Result res[4] = { };
	uint32_t exceptions = 0;

	EXPECT_RES(get_chan(MBOX_VIRT_FULL, &ctrl, &chan), TEE_SUCCESS);

	exceptions = cpu_spin_lock_xsave(&test_lock);
	res[0] = mbox_send_sync(chan, &msg);
	res[1] = mbox_send_sync(chan, &msg);
	res[2] = mbox_recv_sync(chan, &rx);
	res[3] = mbox_recv_sync(chan, &rx);
	cpu_spin_unlock_xrestore(&test_lock, exceptions);

	EXPECT_RES(res[0], TEE_SUCCESS);
	EXPECT_RES(res[1], TEE_ERROR_BUSY);
	EXPECT_RES(res[2], TEE_SUCCESS);
	EXPECT_RES(res[3], TEE_ERROR_NO_DATA);
	EXPECT_TRUE(!memcmp(&rx, &tx_msg, sizeof(rx)));

	return TEE_SUCCESS;
}

static const struct mbox_test_case test_cases[] = {
#define TEST_CASE(_group, _fn) { .name = #_fn, .group = _group, .run = _fn }
	TEST_CASE(PTA_MBOX_TEST_REGISTER, test_register_bad_desc),
	TEST_CASE(PTA_MBOX_TEST_REGISTER,
		  test_register_missing_mandatory_ops),
	TEST_CASE(PTA_MBOX_TEST_REGISTER, test_register_optional_ops),
	TEST_CASE(PTA_MBOX_TEST_CHANNEL, test_channel_acquire),
	TEST_CASE(PTA_MBOX_TEST_CHANNEL, test_channel_exclusive),
	TEST_CASE(PTA_MBOX_TEST_CHANNEL, test_channel_acquire_bad_params),
	TEST_CASE(PTA_MBOX_TEST_CHANNEL, test_channel_acquire_invalid_result),
	TEST_CASE(PTA_MBOX_TEST_CHANNEL, test_channel_acquire_driver_error),
	TEST_CASE(PTA_MBOX_TEST_CHANNEL, test_channel_free),
	TEST_CASE(PTA_MBOX_TEST_SYNC, test_sync_send_recv),
	TEST_CASE(PTA_MBOX_TEST_SYNC, test_sync_recv_then_send),
	TEST_CASE(PTA_MBOX_TEST_SYNC, test_sync_send_busy),
	TEST_CASE(PTA_MBOX_TEST_SYNC, test_sync_bad_params),
	TEST_CASE(PTA_MBOX_TEST_SYNC, test_sync_not_acquired),
	TEST_CASE(PTA_MBOX_TEST_SYNC, test_sync_recv_not_supported),
	TEST_CASE(PTA_MBOX_TEST_SYNC, test_sync_driver_error),
	TEST_CASE(PTA_MBOX_TEST_SYNC, test_sync_exceptions_masked),
#undef TEST_CASE
};

static struct mutex test_mutex = MUTEX_INITIALIZER;

/* Exported entrypoint for mbox tests */
TEE_Result core_mbox_tests(uint32_t ptypes,
			   TEE_Param params[TEE_NUM_PARAMS])
{
	TEE_Result res = TEE_SUCCESS;
	unsigned int failed = 0;
	unsigned int run = 0;
	uint32_t group = 0;
	size_t n = 0;

	if (ptypes != TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE)) {
		MBOX_TEST_MSG("bad parameters types: 0x%" PRIx32, ptypes);
		return TEE_ERROR_BAD_PARAMETERS;
	}

	group = params[0].value.a;
	if (group > PTA_MBOX_TEST_SYNC)
		return TEE_ERROR_BAD_PARAMETERS;

	mutex_lock(&test_mutex);
	for (n = 0; n < ARRAY_SIZE(test_cases); n++) {
		if (group != PTA_MBOX_TEST_ALL && group != test_cases[n].group)
			continue;

		run++;
		res = test_cases[n].run();
		if (res) {
			failed++;
			MBOX_TEST_MSG("%s: KO", test_cases[n].name);
		} else {
			MBOX_TEST_MSG("%s: OK", test_cases[n].name);
		}
	}
	mutex_unlock(&test_mutex);

	MBOX_TEST_MSG("%u test(s) run, %u failed", run, failed);

	return failed ? TEE_ERROR_GENERIC : TEE_SUCCESS;
}
