// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <ffa.h>
#include <kernel/ffa_notif.h>
#include <kernel/mutex.h>
#include <kernel/tee_time.h>
#include <kernel/thread.h>
#include <kernel/thread_spmc.h>
#include <trace.h>
#include <util.h>

#include "ffa_test.h"

/*
 * Test FF-A notification delivery between two OP-TEE partitions.
 *
 * Partition A binds bits 63 and 0 to partition B, then sends B a direct
 * request to set bit 63. Hafnium signals Linux with a schedule receiver
 * interrupt (SRI). Linux schedules a yielding call into A, where OP-TEE
 * retrieves the pending bits and runs the callback on a separate thread.
 *
 * The callback for bit 63 wakes A's test thread and waits. The test
 * thread asks B to set bit 0 twice before letting the callback return.
 * OP-TEE waits for the callback to return before retrieving notifications
 * again, so it cannot read and clear bit 0 between the two sends.
 *
 * The first send sets bit 0 in A's notification bitmap. The second
 * send leaves the same bit set. Once the callback for bit 63 returns,
 * the test verifies that OP-TEE invokes the callback for bit 0 only once.
 *
 * A unbinds both bits and verifies that B can no longer set bit 0.
 */

#define NOTIF_TIMEOUT_MS	2000
#define UNBIND_RETRIES		100
#define FIRST_BIT		(FFA_NOTIF_BITMAP_BITS - 1)
#define REPEATED_BIT		0

static struct mutex delivery_lock = MUTEX_INITIALIZER;
static struct condvar delivery_cv = CONDVAR_INITIALIZER;
static int test_thread = THREAD_ID_INVALID;
static bool sending;

struct test_binding {
	unsigned int bit;
	uint16_t notif_sender;
	/* Number of callback invocations for this notification bit. */
	unsigned int calls;
	TEE_Result result;
	bool bound;
};

static struct test_binding bindings[] = {
	{ .bit = FIRST_BIT },
	{ .bit = REPEATED_BIT },
};

/* Entry for Partition B: */
TEE_Result ffa_test_send_notifications(uint16_t receiver, uint64_t bit)
{
	TEE_Result res = TEE_SUCCESS;

	if (bit != FIRST_BIT && bit != REPEATED_BIT)
		return TEE_ERROR_BAD_PARAMETERS;

	res = ffa_notif_send(receiver, bit);
	if (!res && bit == REPEATED_BIT)
		res = ffa_notif_send(receiver, bit);

	return res;
}

static void receive_notification(uint16_t sender, unsigned int bit, void *data)
{
	struct test_binding *binding = data;
	/* This is a SRI initiated thread. */
	int thread = thread_get_id();

	mutex_lock(&delivery_lock);
	binding->calls++;

	if (sender != binding->notif_sender || bit != binding->bit)
		binding->result = TEE_ERROR_BAD_STATE;

	if (thread == test_thread)
		binding->result = TEE_ERROR_BAD_STATE;

	/* A callback must not be able to unbind itself while it is running. */
	if (!binding->result &&
	    ffa_notif_unbind(sender, bit) != TEE_ERROR_BUSY)
		binding->result = TEE_ERROR_BAD_STATE;

	/* Wake the test thread waiting for notification delivery. */
	condvar_signal(&delivery_cv);

	/* Hold off the next GET until B has set bit 0 twice. */
	if (!binding->result && bit == FIRST_BIT && sending)
		binding->result = condvar_wait_timeout(&delivery_cv,
						       &delivery_lock,
						       NOTIF_TIMEOUT_MS);
	mutex_unlock(&delivery_lock);
}

static TEE_Result wait_for_delivery(struct test_binding *binding)
{
	TEE_Result res = TEE_SUCCESS;

	if (!binding->calls)
		res = condvar_wait_timeout(&delivery_cv, &delivery_lock,
					   NOTIF_TIMEOUT_MS);
	if (res || !binding->calls) {
		EMSG("Missing FF-A notification for bit %u", binding->bit);
		return TEE_ERROR_TIMEOUT;
	}

	return binding->result;
}

static TEE_Result check_delivery(struct ffa_test_peer *peer)
{
	TEE_Result res = TEE_SUCCESS;

	mutex_lock(&delivery_lock);
	test_thread = thread_get_id();

	sending = true;
	res = ffa_test_call(peer, FIRST_BIT, 0);
	if (!res)
		res = wait_for_delivery(&bindings[0]);
	if (!res)
		res = ffa_test_call(peer, REPEATED_BIT, 0);

	sending = false;
	/* Let the first callback return after B sets bit 0 twice. */
	condvar_signal(&delivery_cv);
	if (!res)
		res = wait_for_delivery(&bindings[1]);

	mutex_unlock(&delivery_lock);

	return res;
}

static TEE_Result unbind_notification(struct test_binding *binding)
{
	TEE_Result res = TEE_SUCCESS;
	unsigned int retries = 0;

	if (!binding->bound)
		return TEE_SUCCESS;

	/* The callback may still be returning after waking the test. */
	for (retries = 0; retries <= UNBIND_RETRIES; retries++) {
		res = ffa_notif_unbind(binding->notif_sender, binding->bit);
		if (res != TEE_ERROR_BUSY || retries == UNBIND_RETRIES)
			break;

		tee_time_wait(1);
	}

	if (!res)
		binding->bound = false;

	return res;
}

static TEE_Result check_notification(const struct test_binding *binding)
{
	if (binding->result || binding->calls != 1) {
		EMSG("Bit %u: %u callbacks, result %#"PRIx32,
		     binding->bit, binding->calls, binding->result);
		return TEE_ERROR_BAD_STATE;
	}

	/* Verify that the binding has been removed. */
	if (ffa_notif_unbind(binding->notif_sender, binding->bit) !=
	    TEE_ERROR_ITEM_NOT_FOUND)
		return TEE_ERROR_BAD_STATE;

	return TEE_SUCCESS;
}

/* Entry for Partition A: */
TEE_Result ffa_test_notifications(struct ffa_test_peer *peer)
{
	TEE_Result res = TEE_SUCCESS;
	size_t n = 0;

	/* The test and the Linux-scheduled dispatcher need separate threads. */
	if (CFG_NUM_THREADS < 2)
		return TEE_ERROR_NOT_SUPPORTED;

	for (n = 0; n < ARRAY_SIZE(bindings); n++) {
		if (bindings[n].bound)
			return TEE_ERROR_BAD_STATE;
	}

	/* Reject notifications sent to the local partition. */
	res = ffa_notif_send(thread_spmc_get_endpoint_id(), 0);
	if (res != TEE_ERROR_BAD_PARAMETERS)
		return TEE_ERROR_BAD_STATE;
	/* Reject notification bits outside the bitmap. */
	res = ffa_notif_bind(peer->id, FFA_NOTIF_BITMAP_BITS,
			     receive_notification, bindings);
	if (res != TEE_ERROR_BAD_PARAMETERS)
		return TEE_ERROR_BAD_STATE;

	for (n = 0; n < ARRAY_SIZE(bindings); n++) {
		struct test_binding *binding = &bindings[n];

		binding->notif_sender = peer->id;
		binding->calls = 0;
		binding->result = TEE_SUCCESS;
		res = ffa_notif_bind(peer->id, binding->bit,
				     receive_notification, binding);
		if (res)
			goto out;
		binding->bound = true;

		/* Reject duplicate notification bindings. */
		res = ffa_notif_bind(peer->id, binding->bit,
				     receive_notification, binding);
		if (res != TEE_ERROR_BUSY) {
			res = TEE_ERROR_BAD_STATE;
			goto out;
		}
	}

	res = check_delivery(peer);
	if (peer->resume_target)
		return res;

out:
	for (n = 0; n < ARRAY_SIZE(bindings); n++) {
		struct test_binding *binding = &bindings[n];
		TEE_Result cleanup = unbind_notification(binding);

		if (!res)
			res = cleanup;
		if (!res)
			res = check_notification(binding);
	}

	if (res)
		return res;

	/* Verify that B cannot signal bit 0 after unbinding. */
	res = ffa_test_call(peer, REPEATED_BIT, 0);
	if (peer->resume_target)
		return res;
	if (res != TEE_ERROR_ACCESS_DENIED)
		return TEE_ERROR_BAD_STATE;

	return TEE_SUCCESS;
}
